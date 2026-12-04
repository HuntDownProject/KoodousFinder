"""Unit test for the Koodous client implementation."""

import json
import os
from unittest.mock import MagicMock, patch

import pytest
import requests

from koodousfinder.client import API_ENDPOINT, AuthenticationError, Client, KoodousError
from koodousfinder.response import Response


def load_payload() -> dict:
    """Load a real payload, captured from Koodous."""
    file_path = os.path.join(os.path.dirname(__file__), "data", "payload.json")
    with open(file_path, encoding="utf-8") as handle:
        return json.load(handle)


def fake_response(payload, status_code: int = 200) -> MagicMock:
    """Craft a requests response."""
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = payload
    response.text = json.dumps(payload)
    return response


def test_build_client() -> None:
    """Test the query methods."""
    my_client = Client(api_key="")
    assert isinstance(my_client, Client)

    payload = load_payload()

    with patch("requests.get") as mock_get:
        mock_get.return_value = fake_response(payload)

        # test get_app_name method
        response = my_client.get_app_name(app_name="Modulo Guardiao")
        assert len(response) == len(payload["results"])
        for item in response:
            assert isinstance(item, Response)
        # compound names are quoted, so Koodous handle them as a single term
        assert mock_get.call_args.kwargs["params"]["search"] == 'app: "Modulo Guardiao"'

        # test get_package_name method
        response = my_client.get_package_name(package_name="net.droidjack.server")
        assert len(response) == len(payload["results"])
        for item in response:
            assert isinstance(item, Response)
        assert mock_get.call_args.kwargs["params"]["search"] == "package: net.droidjack.server"

        # test get_hash method
        my_client.get_hash(file_hash="8487f26240b475ab5800033dd8ca2f2a")
        assert (
            mock_get.call_args.kwargs["params"]["search"]
            == "hash: 8487f26240b475ab5800033dd8ca2f2a"
        )

        # test get_package_name method but raising exception
        mock_get.return_value = fake_response({})
        with pytest.raises(KeyError):
            response = my_client.get_package_name(package_name="net.droidjack.server")


def test_no_results() -> None:
    """A search without matches is not an error."""
    with patch("requests.get") as mock_get:
        mock_get.return_value = fake_response({"next": None, "previous": None, "results": []})
        assert Client(api_key="").search("package: does.not.exist") == []


def test_pagination() -> None:
    """The client follows the pagination until the limit is reached."""
    results = load_payload()["results"]
    next_url = f"{API_ENDPOINT}?cursor=abc&search=whatsapp"
    first = fake_response({"next": next_url, "results": results[:3]})
    second = fake_response({"next": f"{API_ENDPOINT}?cursor=def", "results": results[3:6]})

    with patch("requests.get") as mock_get:
        mock_get.side_effect = [first, second]
        response = Client(api_key="key").search("whatsapp", limit=5)

    assert [item.sha256 for item in response] == [item["sha256"] for item in results[:5]]
    assert mock_get.call_count == 2
    assert mock_get.call_args_list[0].kwargs["params"] == {"search": "whatsapp", "page_size": 5}
    assert mock_get.call_args_list[1].args[0] == next_url
    assert mock_get.call_args_list[1].kwargs["headers"]["Authorization"] == "Token key"


def test_pagination_never_leaves_koodous() -> None:
    """The api-key must not be sent to a host other than Koodous."""
    results = load_payload()["results"]
    first = fake_response({"next": "https://example.com/apks/?cursor=abc", "results": results[:1]})

    with patch("requests.get") as mock_get:
        mock_get.return_value = first
        with pytest.raises(KoodousError):
            Client(api_key="key").search("whatsapp", limit=5)

    assert mock_get.call_count == 1


def test_invalid_limit() -> None:
    """The limit must be a positive number."""
    with pytest.raises(ValueError):
        Client(api_key="").search("whatsapp", limit=0)


def test_errors() -> None:
    """Http and network failures are reported as KoodousError."""
    my_client = Client(api_key="wrong")

    with patch("requests.get") as mock_get:
        mock_get.return_value = fake_response({"detail": "Invalid token."}, status_code=401)
        with pytest.raises(AuthenticationError, match="Invalid token."):
            my_client.search("whatsapp")

        mock_get.return_value = fake_response({"detail": "Throttled."}, status_code=429)
        with pytest.raises(KoodousError, match="usage limit"):
            my_client.search("whatsapp")

        mock_get.return_value = fake_response({}, status_code=500)
        with pytest.raises(KoodousError, match="HTTP 500"):
            my_client.search("whatsapp")

        mock_get.side_effect = requests.ConnectionError("boom")
        with pytest.raises(KoodousError, match="Could not reach Koodous"):
            my_client.search("whatsapp")
