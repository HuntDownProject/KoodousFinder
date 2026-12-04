"""This is the main module for koodousfinder application."""

import argparse
import getpass
import json
import math
import os
import sys

import keyring
from keyring.errors import KeyringError
from stix2 import Bundle, File, Grouping, Indicator, Relationship

from . import __version__
from .client import PAGE_SIZE, AuthenticationError, Client, KoodousError
from .response import Response

KEYRING_SERVICE = "koodousfinder"
KEYRING_USER = "api_key"
API_KEY_ENV = "KOODOUS_API_KEY"

BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
RED = "\033[31m"
RESET = "\033[0m"

WEB_ENDPOINT = "https://koodous.com/apks/"
CARD_WIDTH = 76
LABEL_WIDTH = 10
MAX_TAGS = 5


def get_api_key() -> str:
    """Get the api-key for koodous service.

    Looks at the KOODOUS_API_KEY environment variable first, then at the
    system keyring and, as a last resort, asks for it.
    """
    api_key = os.environ.get(API_KEY_ENV, "").strip()
    if api_key:
        return api_key

    try:
        api_key = keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
    except KeyringError:
        # No usable keyring backend (headless server, container, CI...).
        api_key = None
    if api_key:
        return api_key

    if not sys.stdin.isatty():
        raise KoodousError(
            f"Koodous api-key not found, set the {API_KEY_ENV} environment variable."
        )

    api_key = getpass.getpass("Koodous api-key not found, entry one to continue: ").strip()
    if not api_key:
        raise KoodousError(
            "An api-key is required, get yours at https://koodous.com/settings/developers"
        )

    try:
        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, api_key)
    except KeyringError as ex:
        print(f"Warning: the api-key could not be saved in the keyring: {ex}", file=sys.stderr)
    return api_key


def reset_api_key() -> None:
    """Remove the api-key stored in the system keyring."""
    try:
        keyring.delete_password(KEYRING_SERVICE, KEYRING_USER)
        print("Stored api-key removed.")
    except KeyringError:
        print("There is no api-key stored in the keyring.")


def positive_int(value: str) -> int:
    """Argparse type for integers greater than zero."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Set up command line arguments."""
    parser = argparse.ArgumentParser(
        prog="koodousfinder",
        description="Search for an APK on Koodous.",
        epilog=f"The api-key is read from the {API_KEY_ENV} environment variable "
        "or from the system keyring.",
    )
    query = parser.add_mutually_exclusive_group()
    query.add_argument(
        "-s",
        "--search",
        type=str,
        help='Query using the Koodous search syntax, e.g. "app: Brata AND detected: true"',
    )
    query.add_argument(
        "-p", "--package-name", type=str, help="Package name of the APK to search for"
    )
    query.add_argument("-a", "--app-name", type=str, help="Name of the app to search for")
    query.add_argument("--hash", type=str, help="sha256, sha1 or md5 of the APK to search for")
    query.add_argument(
        "--reset-api-key",
        action="store_true",
        help="Remove the api-key stored in the system keyring and exit",
    )
    parser.add_argument(
        "-l",
        "--limit",
        type=positive_int,
        default=PAGE_SIZE,
        help=f"Maximum number of results to fetch (default: {PAGE_SIZE})",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--stix",
        help="Show the output as bundle to share the results using Stix2",
        action="store_true",
        default=False,
    )
    output.add_argument(
        "--json", help="Show the output as JSON", action="store_true", default=False
    )
    parser.add_argument("--no-color", action="store_true", help="Do not colorize the output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def run(argv: list[str] | None = None) -> int:
    """Main method that run the application, returns the exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # App names come in any alphabet, never crash on a console that can not show them.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    if args.reset_api_key:
        reset_api_key()
        return 0

    if not (args.search or args.package_name or args.app_name or args.hash):
        parser.error("one of --search, --package-name, --app-name or --hash is required")

    try:
        client = Client(api_key=get_api_key())
        if args.package_name:
            search_used = args.package_name
            response = client.get_package_name(package_name=args.package_name, limit=args.limit)
        elif args.app_name:
            search_used = args.app_name
            response = client.get_app_name(app_name=args.app_name, limit=args.limit)
        elif args.hash:
            search_used = args.hash
            response = client.get_hash(file_hash=args.hash, limit=args.limit)
        else:
            search_used = args.search
            response = client.search(query=args.search, limit=args.limit)
    except AuthenticationError as ex:
        print(ex, file=sys.stderr)
        print(
            f"Check {API_KEY_ENV} or run 'koodousfinder --reset-api-key' to enter a new one.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as ex:  # pylint: disable=broad-exception-caught
        print(ex, file=sys.stderr)
        return 1

    if args.stix:
        show_stix_results(search_used=search_used, response=response)
    elif args.json:
        show_json_results(response=response)
    elif response:
        show_results(response=response, color=use_color(args.no_color))
        show_summary(response=response)
    else:
        print("No results found.", file=sys.stderr)

    return 0


def use_color(no_color: bool = False) -> bool:
    """Colors are used only on terminals, honoring https://no-color.org."""
    if no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape sequences on the Windows console
    return True


def show_stix_results(search_used: str, response: list[Response]):
    """Show results in Stix format."""
    list_indicators = []
    for result in response:
        if not result.sha256:
            continue
        description = f"{result.app} => {result.package_name}"
        hashes = {"SHA-256": result.sha256}
        if result.sha1:
            hashes["SHA-1"] = result.sha1
        if result.md5:
            hashes["MD5"] = result.md5
        file_properties = {"name": description, "hashes": hashes}
        if result.size is not None:
            file_properties["size"] = result.size
        stix_file = File(**file_properties)
        list_indicators.append(stix_file)

        indicator_properties = {
            "name": description,
            "pattern": f"[file:hashes.'SHA-256' = '{result.sha256}']",
            "pattern_type": "stix",
        }
        if result.url:
            indicator_properties["external_references"] = [
                {
                    "url": result.url,
                    "source_name": "koodous.com",
                }
            ]
        if result.is_detected:
            indicator_properties["indicator_types"] = ["malicious-activity"]
        indicator = Indicator(**indicator_properties)
        list_indicators.append(indicator)
        relationship = Relationship(
            source_ref=indicator.id, relationship_type="based-on", target_ref=stix_file.id
        )
        list_indicators.append(relationship)

    if not list_indicators:
        # A grouping can not be empty, so there is nothing but the bundle to show.
        print(Bundle().serialize(indent=2))
        return

    grouping = Grouping(
        name=f"Hunting for {search_used}",
        context=f"Koodous search used: {search_used}",
        object_refs=list_indicators,
    )
    bundle = Bundle(list_indicators, grouping)
    print(bundle.serialize(indent=2))


def show_json_results(response: list[Response]):
    """Show results as a JSON list."""
    print(json.dumps([result.model_dump() for result in response], indent=2, ensure_ascii=False))


def show_results(response: list[Response], color: bool = True):
    """Show results in console, one card per APK."""
    bold, dim, green, red, reset = (BOLD, DIM, GREEN, RED, RESET) if color else ("",) * 5
    bullet = _symbol("\u25cf", "*")
    seen = set()
    for index, result in enumerate(response):
        if index:
            print()

        title = result.app or "(no name)"
        version = f"  {result.version}" if result.version else ""
        if result.is_detected:
            mark, badge = red, f"{red}{bold}DETECTED{reset}"
            badge_width = len("DETECTED")
        elif result.is_trusted:
            mark, badge, badge_width = green, f"{green}trusted{reset}", len("trusted")
        elif result.is_detected is None:
            mark, badge, badge_width = dim, "", 0
        else:
            mark, badge, badge_width = green, f"{green}clean{reset}", len("clean")
        gap = max(2, CARD_WIDTH - len(bullet) - 1 - len(title) - len(version) - badge_width)
        header = f"{mark}{bullet}{reset} {bold}{title}{reset}{dim}{version}{reset}"
        print(f"{header}{' ' * gap}{badge}".rstrip())

        sha256 = result.sha256
        rows = [
            ("Package", result.package_name),
            ("Company", result.company),
            ("Size", get_mb_size(result.size) if result.size else None),
            ("Added", result.created_at[:10] if result.created_at else None),
            ("Tags", _format_tags(result.tags)),
        ]
        if sha256:
            # A sha256 seen more than once in the same search is flagged.
            duplicate = f"  {red}(duplicate){reset}" if sha256 in seen else ""
            seen.add(sha256)
            rows.append(("SHA256", f"{sha256}{duplicate}"))
            rows.append(("Link", f"{WEB_ENDPOINT}{sha256}"))
        elif result.url:
            rows.append(("Link", result.url))

        for label, value in rows:
            if value:
                print(f"  {dim}{label:<{LABEL_WIDTH}}{reset}{value}")


def show_summary(response: list[Response]):
    """Show, in stderr, how many results were found and detected."""
    total = len(response)
    summary = f"{total} result" if total == 1 else f"{total} results"
    detected = sum(1 for result in response if result.is_detected)
    if detected:
        summary += f" {_symbol('·', '-', sys.stderr)} {detected} detected"
    print(f"\n{summary}", file=sys.stderr)


def _format_tags(tags: list) -> str | None:
    """The first tags, plus how many were left out."""
    if not tags:
        return None
    shown = ", ".join(str(tag) for tag in tags[:MAX_TAGS])
    if len(tags) > MAX_TAGS:
        shown += f" (+{len(tags) - MAX_TAGS})"
    return shown


def _symbol(preferred: str, fallback: str, stream=None) -> str:
    """Use a unicode symbol only when the output can encode it."""
    encoding = getattr(stream or sys.stdout, "encoding", None) or "ascii"
    try:
        preferred.encode(encoding)
    except (UnicodeError, LookupError):
        return fallback
    return preferred


def get_mb_size(app_size: int | None) -> str:
    """Human readable size, in megabytes."""
    if app_size:
        return f"{round(app_size / math.pow(1024, 2), 2)} MB"

    return "N/A"
