"""Unit test for the console module."""

import json
from unittest.mock import call, patch

import pytest
from keyring.errors import NoKeyringError

from koodousfinder.client import AuthenticationError
from koodousfinder.console import (
    get_api_key,
    get_mb_size,
    run,
    show_json_results,
    show_results,
    show_stix_results,
)
from koodousfinder.response import Response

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


@patch("builtins.print")
def test_show_results(mocked_print) -> None:
    """Test the console output."""
    search_used, raw = get_data()
    response = Response(**raw)
    show_results(response=[response], color=False)
    assert mocked_print.mock_calls == [
        call("● Modulo Guardião"),
        call(f"  Package   {search_used}"),
        call("  Size      0.0 MB"),
        call(f"  SHA256    {SHA256}"),
        call(f"  Link      https://koodous.com/apks/{SHA256}"),
    ]


@patch("builtins.print")
def test_show_results_details(mocked_print) -> None:
    """Optional fields are shown when Koodous sends them."""
    _, raw = get_data()
    raw["version"] = "1.2"
    response = Response(
        **raw,
        company="Android",
        is_detected=True,
        tags=["a", "b", "c", "d", "e", "f", "g"],
        created_at="2023-04-04T08:04:17.218370+02:00",
    )
    show_results(response=[response, response], color=False)
    lines = [mock_call.args[0] if mock_call.args else "" for mock_call in mocked_print.mock_calls]
    # the badge is aligned to the right of the card
    assert lines[0].startswith("● Modulo Guardião  1.2 ")
    assert lines[0].endswith(" DETECTED")
    assert len(lines[0]) == 76
    assert "  Company   Android" in lines
    assert "  Added     2023-04-04" in lines
    assert "  Tags      a, b, c, d, e (+2)" in lines
    # cards are separated by an empty line and a repeated sha256 is flagged
    assert lines.count("") == 1
    assert f"  SHA256    {SHA256}" in lines
    assert f"  SHA256    {SHA256}  (duplicate)" in lines
    assert not any("" in line for line in lines)


@patch("builtins.print")
def test_show_results_colors(mocked_print) -> None:
    """Detected apps are red, the others green."""
    _, raw = get_data()
    show_results(response=[Response(**raw, is_detected=True)])
    assert "[31m" in mocked_print.mock_calls[0].args[0]
    mocked_print.reset_mock()
    show_results(response=[Response(**raw, is_detected=False)])
    header = mocked_print.mock_calls[0].args[0]
    assert "[32m" in header and "clean" in header
    mocked_print.reset_mock()
    show_results(response=[Response(**raw, is_trusted=True)])
    assert "trusted" in mocked_print.mock_calls[0].args[0]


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
        assert f"Package   {search_used}" in captured.out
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
