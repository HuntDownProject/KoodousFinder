"""Response model."""

from pydantic import BaseModel, ConfigDict, Field


class Response(BaseModel):
    """One APK as returned by the Koodous ``/apks/`` endpoint."""

    # Koodous may add fields at any time; unknown ones are ignored.
    model_config = ConfigDict(extra="ignore")

    app: str | None = None
    package_name: str | None = None
    company: str | None = None
    url: str | None = None
    version: str | None = None
    size: int | None = None
    sha256: str | None = None
    sha1: str | None = None
    md5: str | None = None
    tags: list[str] = Field(default_factory=list)
    rating: int | None = None
    is_detected: bool | None = None
    is_trusted: bool | None = None
    is_installed: bool | None = None
    is_corrupted: bool | None = None
    created_at: str | None = None
