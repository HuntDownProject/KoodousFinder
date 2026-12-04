"""This is the main module for koodousfinder application."""

import argparse
import getpass
import json
import math
import os
import sys
import unicodedata

import keyring
from keyring.errors import KeyringError
from stix2 import Bundle, File, Grouping, Indicator, Relationship

from . import __version__
from .client import PAGE_SIZE, AuthenticationError, Client, KoodousError
from .response import Match, Response, Ruleset

KEYRING_SERVICE = "koodousfinder"
KEYRING_USER = "api_key"
API_KEY_ENV = "KOODOUS_API_KEY"

BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
BLUE = "\033[36m"
RED = "\033[31m"
RESET = "\033[0m"

WEB_ENDPOINT = "https://koodous.com/apks/"
MAX_COLUMN_WIDTH = 32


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
        description="Search for APKs and YARA rulesets on Koodous.",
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
        "--rulesets",
        type=str,
        metavar="NAME",
        help="List the YARA rulesets whose name contains NAME",
    )
    query.add_argument(
        "--ruleset", type=str, metavar="ID", help="Show a YARA ruleset and its rules"
    )
    query.add_argument(
        "--reset-api-key",
        action="store_true",
        help="Remove the api-key stored in the system keyring and exit",
    )
    parser.add_argument(
        "-m",
        "--matches",
        action="store_true",
        help="With --hash (a sha256), list the rulesets that matched the APK. "
        "With --ruleset, list the APKs it matched",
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
    parser.add_argument(
        "-w",
        "--wide",
        action="store_true",
        help="Do not shorten anything and show more columns",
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

    apk_search = (
        args.search or args.package_name or args.app_name or (args.hash and not args.matches)
    )
    if not (apk_search or args.hash or args.rulesets is not None or args.ruleset):
        parser.error(
            "one of --search, --package-name, --app-name, --hash, --rulesets "
            "or --ruleset is required"
        )
    if args.matches and not (args.hash or args.ruleset):
        parser.error("--matches needs --hash or --ruleset")
    if args.stix and not apk_search:
        parser.error("--stix is available only for APK searches")

    color = use_color(args.no_color)
    try:
        client = Client(api_key=get_api_key())
        if apk_search:
            return run_apk_search(client, args, color)
        if args.hash:
            matches = client.get_apk_matches(sha256=args.hash, limit=args.limit)
            return show(matches, args, lambda: show_apk_matches(matches, color, args.wide), "match")
        if args.rulesets is not None:
            rulesets = client.get_rulesets(name=args.rulesets, limit=args.limit)
            return show(
                rulesets, args, lambda: show_rulesets(rulesets, color, args.wide), "ruleset"
            )
        if args.matches:
            matches = client.get_ruleset_matches(ruleset_id=args.ruleset, limit=args.limit)
            return show(
                matches, args, lambda: show_ruleset_matches(matches, color, args.wide), "match"
            )
        ruleset = client.get_ruleset(ruleset_id=args.ruleset)
        if args.json:
            print(json.dumps(ruleset.model_dump(), indent=2, ensure_ascii=False))
        else:
            show_ruleset(ruleset, color)
        return 0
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


def run_apk_search(client: Client, args: argparse.Namespace, color: bool) -> int:
    """Search for APKs and show them in the requested format."""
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

    if args.stix:
        show_stix_results(search_used=search_used, response=response)
    elif args.json:
        show_json_results(response=response)
    elif response:
        show_results(response=response, color=color, wide=args.wide)
        show_summary(response=response, wide=args.wide)
    else:
        print("No results found.", file=sys.stderr)
    return 0


def show(items: list, args: argparse.Namespace, table, noun: str) -> int:
    """Show a list of rulesets or matches as JSON or as a table."""
    if args.json:
        show_json_results(response=items)
    elif items:
        table()
        count = len(items)
        plural = "" if count == 1 else ("es" if noun.endswith("ch") else "s")
        print(f"\n{count} {noun}{plural}", file=sys.stderr)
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


def show_json_results(response: list):
    """Show results as a JSON list."""
    print(json.dumps([result.model_dump() for result in response], indent=2, ensure_ascii=False))


class Cell:
    """A table cell: its text, how to paint it and where it links to."""

    def __init__(self, text, style: str = "", link: str | None = None, shorten: bool = True):
        self.text = "-" if text is None or text == "" else str(text)
        self.style = style
        self.link = link
        self.shorten = shorten


def show_results(response: list[Response], color: bool = True, wide: bool = False):
    """Show the APKs in console, as a table."""
    headers = ["STATUS", "APP", "PACKAGE", "VERSION", "SIZE"]
    if wide:
        headers += ["COMPANY", "ADDED", "TAGS"]
    headers.append("SHA256")

    rows = []
    for result in response:
        row = [
            _status_cell(result),
            Cell(result.app, BOLD),
            Cell(result.package_name),
            Cell(result.version),
            Cell(get_mb_size(result.size) if result.size else None),
        ]
        if wide:
            row += [
                Cell(result.company),
                Cell(_date(result.created_at)),
                Cell(", ".join(result.tags), RED if result.is_detected else ""),
            ]
        row.append(_sha256_cell(result.sha256, wide))
        rows.append(row)
    print_table(headers, rows, color, wide)


def show_summary(response: list[Response], wide: bool = False):
    """Show, in stderr, how many results were found and detected."""
    dot = _symbol("·", "-", sys.stderr)
    total = len(response)
    summary = f"{total} result" if total == 1 else f"{total} results"
    detected = sum(1 for result in response if result.is_detected)
    if detected:
        summary += f" {dot} {detected} detected"
    if not wide:
        summary += f" {dot} --wide shows the full sha256"
    print(f"\n{summary}", file=sys.stderr)


def show_rulesets(rulesets: list[Ruleset], color: bool = True, wide: bool = False):
    """Show the YARA rulesets in console, as a table."""
    headers = ["STATUS", "NAME", "AUTHOR", "MATCHES", "UPDATED", "ID"]
    rows = [
        [
            _ruleset_status_cell(ruleset),
            Cell(ruleset.name, BOLD),
            Cell(ruleset.author),
            Cell(ruleset.matches_count),
            Cell(_date(ruleset.updated_at)),
            Cell(ruleset.id, shorten=False),
        ]
        for ruleset in rulesets
    ]
    print_table(headers, rows, color, wide)


def show_ruleset(ruleset: Ruleset, color: bool = True):
    """Show one YARA ruleset and its rules."""
    bold, dim, reset = (BOLD, DIM, RESET) if color else ("", "", "")
    status = _ruleset_status_cell(ruleset)
    visibility = {True: "public", False: "private"}.get(ruleset.is_public)
    print(f"{bold}{ruleset.name}{reset}  {status.style if color else ''}{status.text}{reset}")
    for label, value in [
        ("Author", ruleset.author),
        ("Visibility", visibility),
        ("Matches", ruleset.matches_count),
        ("Created", _date(ruleset.created_at)),
        ("Updated", _date(ruleset.updated_at)),
        ("ID", ruleset.id),
    ]:
        if value is not None:
            print(f"{dim}{label:<12}{reset}{value}")
    if ruleset.rules:
        print()
        print(ruleset.rules.replace("\r\n", "\n").strip())


def show_ruleset_matches(matches: list[Match], color: bool = True, wide: bool = False):
    """Show the APKs matched by a ruleset."""
    headers = ["APP", "PACKAGE", "RULES", "MATCHED", "SHA256"]
    rows = []
    for match in matches:
        apk = match.apk or Response()
        rows.append(
            [
                Cell(apk.app, BOLD),
                Cell(apk.package_name),
                Cell(", ".join(match.rules_names)),
                Cell(_date(match.created_at)),
                _sha256_cell(apk.sha256, wide),
            ]
        )
    print_table(headers, rows, color, wide)


def show_apk_matches(matches: list[Match], color: bool = True, wide: bool = False):
    """Show the rulesets that matched an APK."""
    headers = ["STATUS", "RULESET", "AUTHOR", "RULES", "MATCHED", "ID"]
    rows = []
    for match in matches:
        ruleset = match.ruleset or Ruleset()
        rows.append(
            [
                _ruleset_status_cell(ruleset),
                Cell(ruleset.name, BOLD),
                Cell(ruleset.author),
                Cell(", ".join(match.rules_names)),
                Cell(_date(match.created_at)),
                Cell(ruleset.id, shorten=False),
            ]
        )
    print_table(headers, rows, color, wide)


def print_table(headers: list[str], rows: list[list[Cell]], color: bool = True, wide: bool = False):
    """Print aligned columns; long cells are shortened unless ``wide``."""
    ellipsis = _symbol("…", "~")
    for row in rows:
        for cell in row:
            if not wide and cell.shorten and _width(cell.text) > MAX_COLUMN_WIDTH:
                cell.text = _cut(cell.text, MAX_COLUMN_WIDTH - 1) + ellipsis

    widths = [
        max([len(header)] + [_width(row[index].text) for row in rows])
        for index, header in enumerate(headers)
    ]
    dim, reset = (DIM, RESET) if color else ("", "")
    gap = "  "
    header_line = gap.join(
        header.ljust(width) for header, width in zip(headers, widths, strict=True)
    )
    print(f"{dim}{header_line.rstrip()}{reset}")
    for row in rows:
        parts = []
        for index, (cell, width) in enumerate(zip(row, widths, strict=True)):
            text = cell.text
            if color and cell.link:
                # OSC 8, a clickable link on the terminals that support it.
                text = f"\033]8;;{cell.link}\033\\{text}\033]8;;\033\\"
            if color and cell.style:
                text = f"{cell.style}{text}{RESET}"
            padding = "" if index == len(row) - 1 else " " * (width - _width(cell.text))
            parts.append(text + padding)
        print(gap.join(parts))


def _status_cell(result: Response) -> Cell:
    if result.is_detected:
        return Cell("DETECTED", RED + BOLD)
    if result.is_trusted:
        return Cell("trusted", GREEN)
    if result.is_detected is None:
        return Cell(None, DIM)
    return Cell("clean", GREEN)


def _ruleset_status_cell(ruleset: Ruleset) -> Cell:
    return Cell(ruleset.status, GREEN if ruleset.status == "enabled" else DIM)


def _sha256_cell(sha256: str | None, wide: bool) -> Cell:
    """The sha256, shortened unless ``wide``, linking to the APK page."""
    if not sha256:
        return Cell(None, DIM)
    text = sha256
    if not wide:
        text = f"{sha256[:12]}{_symbol(chr(0x2026), '~')}{sha256[-8:]}"
    return Cell(text, BLUE, link=f"{WEB_ENDPOINT}{sha256}", shorten=False)


def _date(value: str | None) -> str | None:
    """The day of an ISO timestamp."""
    return value[:10] if value else None


def _width(text: str) -> int:
    """Columns taken by a text on the terminal, wide characters take two."""
    return sum(
        0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in "WF" else 1
        for char in text
    )


def _cut(text: str, width: int) -> str:
    """The start of a text that fits in ``width`` columns."""
    output, used = "", 0
    for char in text:
        used += _width(char)
        if used > width:
            break
        output += char
    return output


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
