"""Models for Sunshine."""

from __future__ import annotations

from dataclasses import dataclass, field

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
