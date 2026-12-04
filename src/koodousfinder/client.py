"""Koodous client."""

from urllib.parse import urlsplit

import requests

from . import __version__
from .response import Response

API_ENDPOINT = "https://developer.koodous.com/apks/"
TIMEOUT = 60
# Koodous returns 50 results per page by default.
PAGE_SIZE = 50


class KoodousError(Exception):
    """An error reported by, or while talking to, the Koodous API."""


class AuthenticationError(KoodousError):
    """The api-key was rejected by Koodous."""


class Client:
    """A wrapper for Koodous endpoint."""

    def __init__(self, api_key: str, timeout: int = TIMEOUT) -> None:
        """Class constructor."""
        self.timeout = timeout
        self.headers = {
            "Authorization": f"Token {api_key}",
            "User-Agent": f"koodousfinder/{__version__}",
        }

    def get_app_name(self, app_name: str, limit: int = PAGE_SIZE) -> list[Response]:
        """Query based in an application name."""
        return self.search(f"app: {_quote(app_name)}", limit=limit)

    def get_package_name(self, package_name: str, limit: int = PAGE_SIZE) -> list[Response]:
        """Query based in an package name."""
        return self.search(f"package: {package_name}", limit=limit)

    def get_hash(self, file_hash: str, limit: int = PAGE_SIZE) -> list[Response]:
        """Query based in a sha256, sha1 or md5 hash."""
        return self.search(f"hash: {file_hash}", limit=limit)

    def search(self, query: str, limit: int = PAGE_SIZE) -> list[Response]:
        """Run a query written in the Koodous search syntax.

        Follows the pagination until ``limit`` results were collected or
        there is nothing else to fetch. An empty list means no match.
        """
        if limit < 1:
            raise ValueError("limit must be greater than zero")

        output: list[Response] = []
        url: str | None = API_ENDPOINT
        params: dict | None = {"search": query, "page_size": min(limit, PAGE_SIZE)}

        while url and len(output) < limit:
            payload = self._get(url, params)
            output.extend(Response(**result) for result in payload["results"])
            url = payload.get("next")
            # The "next" url already carries the whole query string.
            params = None
            if url and not _same_origin(url, API_ENDPOINT):
                # Never send the api-key anywhere but to Koodous.
                raise KoodousError(f"Unexpected pagination url: {url}")

        return output[:limit]

    def _get(self, url: str, params: dict | None) -> dict:
        """A wrapper method for requests get."""
        try:
            response = requests.get(url, params=params, headers=self.headers, timeout=self.timeout)
        except requests.RequestException as ex:
            raise KoodousError(f"Could not reach Koodous: {ex}") from ex

        if response.status_code in (401, 403):
            raise AuthenticationError(f"Koodous rejected the api-key: {_detail(response)}")
        if response.status_code == 429:
            raise KoodousError(f"Koodous usage limit reached: {_detail(response)}")
        if response.status_code >= 400:
            raise KoodousError(f"Koodous returned HTTP {response.status_code}: {_detail(response)}")

        try:
            payload = response.json()
        except ValueError as ex:
            raise KoodousError("Invalid payload, Koodous did not return JSON") from ex

        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise KeyError(f"Invalid payload, 'results' not found: {response.text}")

        return payload


def _quote(value: str) -> str:
    """Quote a compound value so Koodous treats it as a single term."""
    value = value.strip()
    if " " in value and not (value.startswith('"') and value.endswith('"')):
        return '"' + value.replace('"', "") + '"'
    return value


def _same_origin(url: str, other: str) -> bool:
    left, right = urlsplit(url), urlsplit(other)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def _detail(response: requests.Response) -> str:
    """Extract the error message of a Koodous error response."""
    try:
        return str(response.json()["detail"])
    except (ValueError, KeyError, TypeError):
        return response.text.strip()[:200] or response.reason or "no details"
