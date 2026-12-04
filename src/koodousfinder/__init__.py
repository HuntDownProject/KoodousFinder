"""KoodousFinder main module."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("koodousfinder")
except PackageNotFoundError:  # running from a source checkout that is not installed
    __version__ = "0.0.0"
