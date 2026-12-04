"""Response model."""

from pydantic import BaseModel, ConfigDict, Field, field_validator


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


class Ruleset(BaseModel):
    """One YARA ruleset as returned by the Koodous ``/rulesets/`` endpoint."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    author: str | None = None
    status: str | None = None
    is_public: bool | None = None
    rating: int | None = None
    matches_count: int | None = None
    created_at: str | None = None
    updated_at: str | None = None
    url: str | None = None
    # The YARA source, sent only by the detail endpoint.
    rules: str | None = None

    @field_validator("author", mode="before")
    @classmethod
    def _author_name(cls, value):
        """Koodous sends the whole analyst profile, the name is enough."""
        if isinstance(value, dict):
            return value.get("id")
        return value


class Match(BaseModel):
    """A ruleset that matched an APK."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    apk: Response | None = None
    ruleset: Ruleset | None = None
    rules_names: list[str] = Field(default_factory=list)
    created_at: str | None = None

    @field_validator("rules_names", mode="before")
    @classmethod
    def _rules_list(cls, value):
        """Depending on the endpoint this is a list or a comma separated string."""
        if value is None:
            return []
        if isinstance(value, str):
            return [name.strip() for name in value.split(",") if name.strip()]
        return value
