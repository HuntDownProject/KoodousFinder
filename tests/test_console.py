"""Unit test for the console module."""

import json
from unittest.mock import patch

import pytest
from keyring.errors import NoKeyringError

from koodousfinder.client import AuthenticationError
from koodousfinder.console import (
    get_api_key,
    get_mb_size,
    run,
    show_apk_matches,
    show_json_results,
    show_results,
    show_ruleset,
    show_ruleset_matches,
    show_rulesets,
    show_stix_results,
)
from koodousfinder.response import Match, Response, Ruleset

SHA256 = "2efc944bf9a52f3096acb26307904e8a27d8f4c79b62a18e8e41aa99ddae505a"


def get_data() -> tuple[str, dict]:
    """Craft data to use in tests."""
    search_used = "com.app.guardiao30h"
    raw = {
        "app": "Modulo Guardião",
        "package_name": search_used,
        "version": "",
        "size": 1,
        "sha256": SHA256,
        "url": "http://test/",
    }
    return search_used, raw


@patch("builtins.print")
def test_show_stix_results(mocked_print) -> None:
    """Test the stix output."""
    search_used, raw = get_data()
    response = Response(**raw, md5="8487f26240b475ab5800033dd8ca2f2a", is_detected=True)
    show_stix_results(search_used=search_used, response=[response])
    output = json.loads(mocked_print.call_args.args[0])
    assert output.get("id")
    assert output.get("type") == "bundle"
    assert [obj["type"] for obj in output["objects"]] == [
        "file",
        "indicator",
        "relationship",
        "grouping",
    ]
    for obj in output.get("objects"):
        assert obj.get("id")
        # relationship object doesn't has name
        if obj.get("name"):
            assert search_used in obj.get("name")
    stix_file, indicator = output["objects"][0], output["objects"][1]
    assert stix_file["hashes"] == {"SHA-256": SHA256, "MD5": "8487f26240b475ab5800033dd8ca2f2a"}
    assert indicator["pattern"] == f"[file:hashes.'SHA-256' = '{SHA256}']"
    assert indicator["indicator_types"] == ["malicious-activity"]


@patch("builtins.print")
def test_show_stix_results_empty(mocked_print) -> None:
    """Without results the bundle is empty, instead of crashing."""
    show_stix_results(search_used="nothing", response=[])
    output = json.loads(mocked_print.call_args.args[0])
    assert output.get("type") == "bundle"
    assert not output.get("objects")


@patch("builtins.print")
def test_show_json_results(mocked_print) -> None:
    """Test the json output."""
    search_used, raw = get_data()
    show_json_results(response=[Response(**raw)])
    output = json.loads(mocked_print.call_args.args[0])
    assert len(output) == 1
    assert output[0]["package_name"] == search_used
    assert output[0]["sha256"] == SHA256


def printed(mocked_print) -> list[str]:
    """The lines sent to print."""
    return [mock_call.args[0] if mock_call.args else "" for mock_call in mocked_print.mock_calls]


@patch("builtins.print")
def test_show_results(mocked_print) -> None:
    """Test the console output, a table with one APK per line."""
    search_used, raw = get_data()
    raw["version"] = "1.2"
    detected = Response(**raw, is_detected=True)
    clean = Response(**{**raw, "app": "Other", "sha256": "ab" * 32}, is_detected=False)
    show_results(response=[detected, clean], color=False)
    assert printed(mocked_print) == [
        "STATUS    APP              PACKAGE              VERSION  SIZE    SHA256",
        f"DETECTED  Modulo Guardião  {search_used}  1.2      0.0 MB  2efc944bf9a5\u2026ddae505a",
        f"clean     Other            {search_used}  1.2      0.0 MB  abababababab\u2026abababab",
    ]


@patch("builtins.print")
def test_show_results_wide(mocked_print) -> None:
    """The wide table has more columns and nothing is shortened."""
    _, raw = get_data()
    raw["app"] = "A" * 40
    response = Response(
        **raw,
        company="Android",
        is_trusted=True,
        tags=["banker", "trojan"],
        created_at="2023-04-04T08:04:17.218370+02:00",
    )
    show_results(response=[response], color=False)
    header, line = printed(mocked_print)
    assert "COMPANY" not in header
    assert "A" * 31 + "\u2026 " in line and "A" * 32 not in line
    assert line.startswith("trusted ")

    mocked_print.reset_mock()
    show_results(response=[response], color=False, wide=True)
    header, line = printed(mocked_print)
    assert header.split() == [
        "STATUS",
        "APP",
        "PACKAGE",
        "VERSION",
        "SIZE",
        "COMPANY",
        "ADDED",
        "TAGS",
        "SHA256",
    ]
    assert "A" * 40 in line
    assert "Android  2023-04-04  banker, trojan" in line
    assert line.endswith(SHA256)


@patch("builtins.print")
def test_show_results_colors(mocked_print) -> None:
    """With colors the status is painted and the sha256 links to Koodous."""
    _, raw = get_data()
    show_results(response=[Response(**raw, is_detected=True)])
    header, line = printed(mocked_print)
    assert header.startswith("\x1b[2mSTATUS")
    assert "\x1b[31m\x1b[1mDETECTED\x1b[0m" in line
    assert f"\x1b]8;;https://koodous.com/apks/{SHA256}\x1b\\" in line

    mocked_print.reset_mock()
    show_results(response=[Response(**raw, is_detected=False)])
    assert "\x1b[32mclean\x1b[0m" in printed(mocked_print)[1]


@patch("builtins.print")
def test_table_alignment_with_wide_characters(mocked_print) -> None:
    """Characters that take two columns do not break the alignment."""
    _, raw = get_data()
    first = Response(**{**raw, "app": "\u5fae\u4fe1"}, is_detected=False)
    second = Response(**{**raw, "app": "abcd"}, is_detected=False)
    show_results(response=[first, second], color=False)
    _, line_a, line_b = printed(mocked_print)
    assert line_a.index("com.app") + 2 == line_b.index("com.app")


def get_ruleset() -> dict:
    """A ruleset, as Koodous sends it."""
    return {
        "id": "20R5aGAR7ZOZXLjy",
        "url": "https://developer.koodous.com/rulesets/20R5aGAR7ZOZXLjy/",
        "name": "MW_v2",
        "status": "enabled",
        "is_public": True,
        "author": {"id": "suassuna", "profile": {"avatar": None}},
        "rating": 0,
        "matches_count": 25677,
        "created_at": "2024-01-12T17:44:43.204383+01:00",
        "updated_at": "2026-10-16T19:47:26.847688+02:00",
    }


@patch("builtins.print")
def test_show_rulesets(mocked_print) -> None:
    """Test the list of rulesets."""
    disabled = Ruleset(**{**get_ruleset(), "name": "Old", "status": "disabled", "id": "abc"})
    show_rulesets([Ruleset(**get_ruleset()), disabled], color=False)
    assert printed(mocked_print) == [
        "STATUS    NAME   AUTHOR    MATCHES  UPDATED     ID",
        "enabled   MW_v2  suassuna  25677    2026-10-16  20R5aGAR7ZOZXLjy",
        "disabled  Old    suassuna  25677    2026-10-16  abc",
    ]


@patch("builtins.print")
def test_show_ruleset(mocked_print) -> None:
    """Test the details of a ruleset, with its rules."""
    ruleset = Ruleset(**get_ruleset(), rules='import "androguard"\r\n\r\nrule Test {}\r\n')
    show_ruleset(ruleset, color=False)
    assert printed(mocked_print) == [
        "MW_v2  enabled",
        "Author      suassuna",
        "Visibility  public",
        "Matches     25677",
        "Created     2024-01-12",
        "Updated     2026-10-16",
        "ID          20R5aGAR7ZOZXLjy",
        "",
        'import "androguard"\n\nrule Test {}',
    ]


@patch("builtins.print")
def test_show_matches(mocked_print) -> None:
    """Test both kinds of matches: by ruleset and by APK."""
    _, raw = get_data()
    by_ruleset = Match(apk=raw, rules_names="RuleA, RuleB", created_at="2026-12-04T15:30:20+01:00")
    show_ruleset_matches([by_ruleset], color=False, wide=True)
    assert printed(mocked_print) == [
        "APP              PACKAGE              RULES         MATCHED     SHA256",
        f"Modulo Guardião  com.app.guardiao30h  RuleA, RuleB  2026-12-04  {SHA256}",
    ]

    mocked_print.reset_mock()
    by_apk = Match(ruleset=get_ruleset(), rules_names=["RuleA"], created_at="2026-08-08T00:03:20")
    show_apk_matches([by_apk], color=False)
    assert printed(mocked_print) == [
        "STATUS   RULESET  AUTHOR    RULES  MATCHED     ID",
        "enabled  MW_v2    suassuna  RuleA  2026-08-08  20R5aGAR7ZOZXLjy",
    ]


def test_run_rulesets(monkeypatch, capsys) -> None:
    """Test the ruleset commands, end to end, with a mocked client."""
    _, raw = get_data()
    monkeypatch.setenv("KOODOUS_API_KEY", "key")
    ruleset = Ruleset(**get_ruleset(), rules="rule Test {}")

    with patch("koodousfinder.console.Client") as mocked_client:
        client = mocked_client.return_value

        client.get_rulesets.return_value = [ruleset]
        assert run(["--rulesets", "mw", "--limit", "5"]) == 0
        client.get_rulesets.assert_called_once_with(name="mw", limit=5)
        captured = capsys.readouterr()
        assert "MW_v2" in captured.out
        assert "1 ruleset\n" in captured.err

        client.get_ruleset.return_value = ruleset
        assert run(["--ruleset", "20R5aGAR7ZOZXLjy"]) == 0
        assert "rule Test {}" in capsys.readouterr().out
        assert run(["--ruleset", "20R5aGAR7ZOZXLjy", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["author"] == "suassuna"

        client.get_ruleset_matches.return_value = [Match(apk=raw, rules_names="RuleA")] * 2
        assert run(["--ruleset", "20R5aGAR7ZOZXLjy", "--matches"]) == 0
        client.get_ruleset_matches.assert_called_once_with(ruleset_id="20R5aGAR7ZOZXLjy", limit=50)
        captured = capsys.readouterr()
        assert "com.app.guardiao30h" in captured.out
        assert "2 matches" in captured.err

        client.get_apk_matches.return_value = [Match(ruleset=get_ruleset(), rules_names=["RuleA"])]
        assert run(["--hash", SHA256, "--matches", "--json"]) == 0
        client.get_apk_matches.assert_called_once_with(sha256=SHA256, limit=50)
        client.get_hash.assert_not_called()
        assert json.loads(capsys.readouterr().out)[0]["ruleset"]["name"] == "MW_v2"

        client.get_rulesets.return_value = []
        assert run(["--rulesets", "nothing"]) == 0
        assert "No results found." in capsys.readouterr().err

    # --matches needs something to match, and stix is only for APK searches
    for argv in (["--search", "x", "--matches"], ["--rulesets", "x", "--stix"]):
        with pytest.raises(SystemExit) as error:
            run(argv)
        assert error.value.code == 2
    capsys.readouterr()


def test_get_mb_size() -> None:
    """Test the size formatting."""
    assert get_mb_size(0) == "N/A"
    assert get_mb_size(None) == "N/A"
    assert get_mb_size(1024 * 1024 * 3) == "3.0 MB"


def test_get_api_key_from_environment(monkeypatch) -> None:
    """The environment variable wins over the keyring."""
    monkeypatch.setenv("KOODOUS_API_KEY", " from-env ")
    with patch("keyring.get_password") as mocked_keyring:
        assert get_api_key() == "from-env"
    mocked_keyring.assert_not_called()


def test_get_api_key_from_keyring(monkeypatch) -> None:
    """The keyring is used when there is no environment variable."""
    monkeypatch.delenv("KOODOUS_API_KEY", raising=False)
    with patch("keyring.get_password", return_value="from-keyring"):
        assert get_api_key() == "from-keyring"


def test_get_api_key_without_keyring(monkeypatch) -> None:
    """Without keyring backend and terminal, a clear error is raised."""
    monkeypatch.delenv("KOODOUS_API_KEY", raising=False)
    with (
        patch("keyring.get_password", side_effect=NoKeyringError()),
        patch("sys.stdin.isatty", return_value=False),
        pytest.raises(Exception, match="KOODOUS_API_KEY"),
    ):
        get_api_key()


def test_run(monkeypatch, capsys) -> None:
    """Test the command line, end to end, with a mocked client."""
    search_used, raw = get_data()
    monkeypatch.setenv("KOODOUS_API_KEY", "key")

    with patch("koodousfinder.console.Client") as mocked_client:
        client = mocked_client.return_value
        client.get_package_name.return_value = [Response(**raw)]
        assert run(["--package-name", search_used, "--limit", "3"]) == 0
        client.get_package_name.assert_called_once_with(package_name=search_used, limit=3)
        captured = capsys.readouterr()
        assert search_used in captured.out
        assert "\x1b" not in captured.out  # not a terminal, no colors
        assert "1 result" in captured.err

        client.search.return_value = [Response(**raw)]
        assert run(["--search", "app: Guardiao AND detected: true", "--json"]) == 0
        client.search.assert_called_once_with(query="app: Guardiao AND detected: true", limit=50)
        assert json.loads(capsys.readouterr().out)[0]["sha256"] == SHA256

        client.get_hash.return_value = [Response(**raw)]
        assert run(["--hash", SHA256, "--stix"]) == 0
        assert json.loads(capsys.readouterr().out)["type"] == "bundle"

        client.get_app_name.return_value = []
        assert run(["--app-name", "nothing"]) == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "No results found." in captured.err


def test_run_errors(monkeypatch, capsys) -> None:
    """Failures end with a non zero exit code."""
    monkeypatch.setenv("KOODOUS_API_KEY", "key")

    with patch("koodousfinder.console.Client") as mocked_client:
        mocked_client.return_value.search.side_effect = AuthenticationError("Invalid token.")
        assert run(["--search", "whatsapp"]) == 1
        assert "--reset-api-key" in capsys.readouterr().err

    # a query is required
    with pytest.raises(SystemExit) as error:
        run([])
    assert error.value.code == 2

    # and only one kind of query at a time
    with pytest.raises(SystemExit):
        run(["--app-name", "a", "--package-name", "b"])
    capsys.readouterr()


def test_reset_api_key(capsys) -> None:
    """Test the removal of the stored api-key."""
    with patch("keyring.delete_password") as mocked_delete:
        assert run(["--reset-api-key"]) == 0
    mocked_delete.assert_called_once_with("koodousfinder", "api_key")
    assert "removed" in capsys.readouterr().out
