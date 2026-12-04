"""Allows running the application with ``python -m koodousfinder``."""

import sys

from .console import run

if __name__ == "__main__":
    sys.exit(run())
