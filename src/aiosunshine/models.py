"""Models for Sunshine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from mashumaro import field_options
from mashumaro.mixins.orjson import DataClassORJSONMixin


@dataclass(frozen=True)
class ServerInfo:
    """State reported by the GameStream /serverinfo endpoint."""

    unique_id: str
    hostname: str
    current_app_id: int
    # Old NVIDIA GameStream hosts and some forks answer /serverinfo too.
    is_sunshine: bool

    @property
    def streaming(self) -> bool:
        """Return True if an app is streaming."""
        return self.current_app_id > 0


@dataclass(frozen=True)
class SystemInfo(DataClassORJSONMixin):
    """Version and platform of Sunshine, from the /api/config endpoint."""

    version: str
    platform: str


@dataclass(frozen=True)
class App:
    """An app that Sunshine can stream."""

    name: str
    # The ID that /serverinfo reports in currentgame while the app runs.
    id: int
    # The position in the app list. Sunshine finds the cover by this index.
    index: int
    # False when the app uses the default image of Sunshine.
    has_cover: bool
    # True when Sunshine added the index to the hash input, because an earlier
    # app has the same ID.
    id_uses_index: bool


@dataclass(frozen=True)
class AppConfig(DataClassORJSONMixin):
    """An app entry of apps.json."""

    name: str
    image_path: str | None = field(
        default=None, metadata=field_options(alias="image-path")
    )


@dataclass(frozen=True)
class AppsResponse(DataClassORJSONMixin):
    """Response of the /api/apps endpoint."""

    apps: list[AppConfig] = field(default_factory=list)


@dataclass(frozen=True)
class PairedClient(DataClassORJSONMixin):
    """A Moonlight client that is paired with Sunshine."""

    name: str
    uuid: str
    # Sunshine versions before client toggles do not send this field.
    enabled: bool = True


@dataclass(frozen=True)
class PairedClientsResponse(DataClassORJSONMixin):
    """Response of the /api/clients/list endpoint."""

    clients: list[PairedClient] = field(
        default_factory=list, metadata=field_options(alias="named_certs")
    )


@dataclass(frozen=True)
class StatusResponse(DataClassORJSONMixin):
    """Response of Web UI API endpoints that only report success."""

    status: bool


@dataclass(frozen=True)
class PendingPairing(DataClassORJSONMixin):
    """A Moonlight pairing request that waits for a PIN."""

    id: str
    name: str
    address: str


@dataclass(frozen=True)
class PendingPairingsResponse(DataClassORJSONMixin):
    """Response of the GET /api/pin endpoint."""

    pairings: list[PendingPairing] = field(default_factory=list)


@dataclass(frozen=True)
class Release(DataClassORJSONMixin):
    """A Sunshine release on GitHub.

    The version has the same format as SystemInfo.version, for example
    2026.914.233613. Compare the parts as numbers, not as strings.
    """

    version: str = field(metadata=field_options(alias="tag_name"))
    url: str = field(metadata=field_options(alias="html_url"))
    notes: str | None = field(default=None, metadata=field_options(alias="body"))

    @classmethod
    def __pre_deserialize__(cls, d: dict[Any, Any]) -> dict[Any, Any]:
        """Remove the v prefix of the tag, which Sunshine does not report."""
        return d | {"tag_name": d["tag_name"].removeprefix("v")}
