"""Models for Sunshine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import secrets
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mashumaro import field_options
from mashumaro.mixins.orjson import DataClassORJSONMixin


@dataclass(frozen=True)
class ServerInfo:
    """State reported by the GameStream /serverinfo endpoint."""

    unique_id: str
    hostname: str
    current_app_id: int
    # The port of the GameStream API over HTTPS, which paired clients use.
    https_port: int
    # Old NVIDIA GameStream hosts and some forks answer /serverinfo too.
    is_sunshine: bool
    # Sunshine sends the MAC address only to paired clients over HTTPS.
    mac_address: str | None = None
    # True only in the answer to a paired client over HTTPS.
    paired: bool = False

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
class GameStreamApp:
    """An app in the GameStream app list, which only paired clients get."""

    id: int
    title: str
    hdr_supported: bool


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


@dataclass(frozen=True)
class ClientIdentity:
    """The certificate and key that a GameStream client pairs with."""

    # Sunshine uses this value only to tell concurrent pairing sessions apart.
    unique_id: str
    certificate_pem: str
    private_key_pem: str

    @classmethod
    def generate(cls) -> ClientIdentity:
        """Generate a new identity with an RSA-2048 key.

        Key generation is CPU-bound and can take about a second on slow
        hardware. Run this method in an executor, not in the event loop.
        """
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        # Moonlight uses this name. Sunshine does not check it.
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA GameStream Client")]
        )
        now = datetime.now(UTC)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            # Moonlight uses serial 0, which cryptography does not allow.
            # Sunshine compares the full certificate, so the serial is free.
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365 * 20))
            .sign(key, hashes.SHA256())
        )
        return cls(
            unique_id=secrets.token_hex(8),
            certificate_pem=certificate.public_bytes(
                serialization.Encoding.PEM
            ).decode(),
            private_key_pem=key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode(),
        )


@dataclass(frozen=True)
class PairingResult:
    """The values that a client must store after pairing."""

    # Requests over HTTPS must trust only this certificate.
    server_certificate_pem: str
    # The UUID of the new client in get_paired_clients. None when the client
    # list has no new client with the name.
    client_uuid: str | None
