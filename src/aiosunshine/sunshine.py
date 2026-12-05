"""Asynchronous Python client for Sunshine."""

from __future__ import annotations

import asyncio
import base64
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
from http import HTTPStatus
from pathlib import Path
import secrets
import ssl
import tempfile
from typing import TYPE_CHECKING, Any, Self
from xml.etree.ElementTree import ParseError
import zlib

from aiohttp import (
    ClientConnectorCertificateError,
    ClientError,
    ClientSession,
    ServerDisconnectedError,
)
from aiohttp.hdrs import METH_DELETE, METH_GET, METH_POST
from defusedxml import ElementTree
from yarl import URL

from aiosunshine._pairing import (
    CHALLENGE_LENGTH,
    SALT_LENGTH,
    SECRET_LENGTH,
    client_pairing_secret,
    derive_key,
    encrypt_client_challenge,
    parse_challenge_response,
    server_challenge_response,
    verify_pairing_secret,
)
from aiosunshine.exceptions import (
    SunshineAppChangedError,
    SunshineAppRunningError,
    SunshineAuthenticationError,
    SunshineCertificateMismatchError,
    SunshineClientNotAuthorizedError,
    SunshineConnectionError,
    SunshineError,
    SunshineLaunchError,
    SunshinePairingError,
    SunshinePairingInProgressError,
    SunshinePairingNotGenuineError,
    SunshinePairingTimeoutError,
    SunshinePairingUnsupportedError,
)
from aiosunshine.models import (
    App,
    AppsResponse,
    ClientIdentity,
    GameStreamApp,
    PairedClient,
    PairedClientsResponse,
    PairingResult,
    PendingPairing,
    PendingPairingsResponse,
    Release,
    ServerInfo,
    StatusResponse,
    SystemInfo,
)

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element

VERSION = "1"

# The LizardByte/Sunshine repository moved here, and the old URL redirects.
LATEST_RELEASE_URL = URL(
    "https://api.github.com/repos/SunshineStream/Sunshine/releases/latest"
)

# The first release where POST /api/pin selects the request by ID and waits
# for the result of the handshake.
MIN_PAIRING_VERSION = (2026, 914, 233613)

PENDING_PAIRING_POLL_INTERVAL = 0.25

# Sunshine changes the display to this mode only when the user turns on
# display configuration. sops=0 keeps the resolution of the display.
LAUNCH_MODE = "1920x1080x60"

# Sunshine sends 00:00:00:00:00:00 when it does not know the real address.
# On macOS, the system gives Sunshine the placeholder 02:00:00:00:00:00
# instead of the hardware address.
UNKNOWN_MAC_ADDRESSES = frozenset({"00:00:00:00:00:00", "02:00:00:00:00:00"})

_PAIRING_STATUS_ERRORS: dict[str, type[SunshinePairingError]] = {
    "408": SunshinePairingTimeoutError,
    "409": SunshinePairingInProgressError,
    "503": SunshinePairingInProgressError,
}


@dataclass
class SunshineClient:
    """Main class for handling connections with a Sunshine host.

    The GameStream API is plain HTTP and needs no login. The Web UI API uses
    HTTPS with a self-signed certificate and Basic auth.
    """

    host: str
    username: str | None = None
    password: str | None = None
    session: ClientSession | None = None
    gamestream_port: int = 47989
    web_ui_port: int = 47990
    request_timeout: int = 10
    # Bounds the pairing phases of pair_client. Sunshine holds pairing
    # requests open, so the request timeout is too short.
    pairing_timeout: float = 30
    _close_session: bool = False
    _identity: ClientIdentity | None = field(default=None, init=False, repr=False)
    _server_certificate_pem: str | None = field(default=None, init=False, repr=False)
    _ssl_context: ssl.SSLContext | None = field(default=None, init=False, repr=False)
    _https_port: int | None = field(default=None, init=False, repr=False)

    @property
    def web_ui_url(self) -> URL:
        """Return the base URL of the Web UI."""
        return URL.build(scheme="https", host=self.host, port=self.web_ui_port)

    async def _raw_request(
        self,
        method: str,
        url: URL,
        json: dict[str, Any] | None = None,
        *,
        ssl_context: ssl.SSLContext | None = None,
        pairing: bool = False,
    ) -> tuple[int, bytes]:
        """Handle a request to Sunshine and return the status and the raw body."""
        if self.session is None:
            self.session = ClientSession()
            self._close_session = True

        headers = {"User-Agent": f"python-sunshine/{VERSION}"}
        if self.username is not None and self.password is not None:
            credentials = f"{self.username}:{self.password}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(credentials).decode()}"

        try:
            # pair_client bounds its requests with pairing_timeout.
            async with asyncio.timeout(None if pairing else self.request_timeout):
                response = await self.session.request(
                    method,
                    url,
                    headers=headers,
                    json=json,
                    # Without a username, Sunshine redirects to its welcome page.
                    allow_redirects=False,
                    ssl=ssl_context or False,
                )
                body = await response.read()
        except TimeoutError as err:
            msg = f"Timeout occurred while connecting to {url}"
            raise SunshineConnectionError(msg) from err
        except ClientError as err:
            msg = f"Error occurred while communicating with {url}: {err}"
            raise SunshineConnectionError(msg) from err

        if response.status == HTTPStatus.UNAUTHORIZED or response.status in (
            HTTPStatus.MOVED_PERMANENTLY,
            HTTPStatus.FOUND,
            HTTPStatus.TEMPORARY_REDIRECT,
        ):
            msg = f"Authentication failed for {url} (status {response.status})"
            raise SunshineAuthenticationError(msg)

        return response.status, body

    async def _request(
        self,
        method: str,
        url: URL,
        json: dict[str, Any] | None = None,
        *,
        ssl_context: ssl.SSLContext | None = None,
        pairing: bool = False,
    ) -> str:
        """Handle a request to Sunshine."""
        status, raw_body = await self._raw_request(
            method, url, json, ssl_context=ssl_context, pairing=pairing
        )
        body = raw_body.decode()
        if status >= HTTPStatus.BAD_REQUEST:
            msg = f"Unexpected status {status} from {url}: {body}"
            raise SunshineError(msg)
        return body

    async def _web_request(
        self,
        method: str,
        path: str,
        json: dict[str, Any] | None = None,
        *,
        pairing: bool = False,
    ) -> str:
        """Handle a request to the Web UI API."""
        return await self._request(
            method, self.web_ui_url.joinpath(path), json, pairing=pairing
        )

    async def get_server_info(self) -> ServerInfo:
        """Return the current server state.

        The appversion field of /serverinfo is a fixed GameStream version for
        Moonlight, so use get_system_info for the Sunshine version.
        """
        url = URL.build(
            scheme="http",
            host=self.host,
            port=self.gamestream_port,
            path="/serverinfo",
        )
        body = await self._request(METH_GET, url)
        try:
            root = ElementTree.fromstring(body)
        except ParseError as err:
            msg = f"Invalid XML response from {url}"
            raise SunshineError(msg) from err
        return self._server_info(root)

    def _server_info(self, root: Element) -> ServerInfo:
        """Return the server info in a /serverinfo response."""
        mac_address = root.findtext("mac")
        return ServerInfo(
            unique_id=root.findtext("uniqueid", ""),
            hostname=root.findtext("hostname", self.host),
            current_app_id=int(root.findtext("currentgame", "0")),
            https_port=int(root.findtext("HttpsPort", str(self.gamestream_port - 5))),
            is_sunshine=root.findtext("state", "").startswith("SUNSHINE_SERVER_"),
            mac_address=None if mac_address in UNKNOWN_MAC_ADDRESSES else mac_address,
            paired=root.findtext("PairStatus") == "1",
        )

    async def get_system_info(self) -> SystemInfo:
        """Return the Sunshine version and platform."""
        body = await self._web_request(METH_GET, "api/config")
        return SystemInfo.from_json(body)

    async def get_paired_clients(self) -> list[PairedClient]:
        """Return the Moonlight clients that are paired with Sunshine."""
        body = await self._web_request(METH_GET, "api/clients/list")
        return PairedClientsResponse.from_json(body).clients

    async def set_client_enabled(self, uuid: str, *, enabled: bool) -> None:
        """Allow or block a paired Moonlight client.

        When a client is blocked, Sunshine ends its stream.
        """
        body = await self._web_request(
            METH_POST, "api/clients/update", {"uuid": uuid, "enabled": enabled}
        )
        if not StatusResponse.from_json(body).status:
            msg = f"Sunshine did not update client {uuid}"
            raise SunshineError(msg)

    async def unpair_client(self, uuid: str) -> None:
        """Remove a paired Moonlight client.

        When the last client is removed, Sunshine closes the running app.
        """
        body = await self._web_request(METH_POST, "api/clients/unpair", {"uuid": uuid})
        if not StatusResponse.from_json(body).status:
            msg = f"Sunshine did not unpair client {uuid}"
            raise SunshineError(msg)

    async def get_apps(self) -> list[App]:
        """Return the apps with the IDs that Sunshine reports in currentgame.

        Sunshine does not send the app IDs, so this method computes them the
        same way Sunshine does. Known limits:
        - Sunshine expands environment variables in the name and the image
          path. This method uses the values from apps.json as they are.
        - When Sunshine cannot read a cover image, the exact ID is unknown.
          This method leaves out that app.
        """
        body = await self._web_request(METH_GET, "api/apps")
        apps: list[App] = []
        ids: set[int] = set()
        for index, config in enumerate(AppsResponse.from_json(body).apps):
            cover: bytes | None = None
            if config.image_path:
                url = self._cover_url(index)
                status, cover = await self._raw_request(METH_GET, url)
                # 400 means that Sunshine could not read the file. Sunshine then
                # hashes data that the client cannot get, so the ID is unknown.
                if status == HTTPStatus.BAD_REQUEST:
                    continue
                # 404 means that the app uses the default image.
                if status == HTTPStatus.NOT_FOUND:
                    cover = None
                elif status >= HTTPStatus.BAD_REQUEST:
                    msg = f"Unexpected status {status} from {url}"
                    raise SunshineError(msg)
            # Sunshine adds the index only when an earlier app has the same ID.
            app_id = _app_id(config.name, cover, index, id_uses_index=False)
            if id_uses_index := app_id in ids:
                app_id = _app_id(config.name, cover, index, id_uses_index=True)
            ids.add(app_id)
            apps.append(
                App(
                    name=config.name,
                    id=app_id,
                    index=index,
                    has_cover=cover is not None,
                    id_uses_index=id_uses_index,
                )
            )
        return apps

    async def get_cover(self, app: App) -> bytes | None:
        """Return the PNG cover of an app, or None for the default image.

        Sunshine finds the cover by the position of the app in its list. When
        the user changes the apps, that position can point to another app.
        This method computes the app ID again from the cover. If the ID does
        not match, it raises SunshineAppChangedError. Then call get_apps again.
        """
        if not app.has_cover:
            return None
        url = self._cover_url(app.index)
        status, body = await self._raw_request(METH_GET, url)
        cover: bytes | None = body
        # 400 means that the index is out of range or that Sunshine cannot read
        # the file. In both cases get_apps no longer returns this app as it is.
        if status == HTTPStatus.BAD_REQUEST:
            msg = f"App {app.name} at index {app.index} changed"
            raise SunshineAppChangedError(msg)
        # 404 means that the app at this index uses the default image.
        if status == HTTPStatus.NOT_FOUND:
            cover = None
        elif status >= HTTPStatus.BAD_REQUEST:
            msg = f"Unexpected status {status} from {url}"
            raise SunshineError(msg)
        if (
            _app_id(app.name, cover, app.index, id_uses_index=app.id_uses_index)
            != app.id
        ):
            msg = f"App {app.name} at index {app.index} changed"
            raise SunshineAppChangedError(msg)
        return cover

    def _cover_url(self, index: int) -> URL:
        """Return the URL of the cover of the app at the index."""
        return self.web_ui_url.joinpath(f"api/covers/{index}")

    async def get_pending_pairings(self) -> list[PendingPairing]:
        """Return the Moonlight pairing requests that wait for a PIN.

        To pair, Moonlight shows a PIN and keeps its request open. Sunshine
        lists the request here until the user enters the PIN with pair.
        """
        body = await self._web_request(METH_GET, "api/pin")
        return PendingPairingsResponse.from_json(body).pairings

    async def pair(self, pairing_id: str, pin: str, name: str) -> None:
        """Complete a pending pairing with the PIN that Moonlight shows.

        Sunshine keeps the request open while Moonlight completes the
        handshake. A wrong PIN, a cancelled request or a timeout raises
        SunshineError. Sunshine stores the client under the given name.
        """
        body = await self._web_request(
            METH_POST,
            "api/pin",
            {"pairing_id": pairing_id, "pin": pin, "name": name},
        )
        if not StatusResponse.from_json(body).status:
            msg = f"Sunshine did not pair request {pairing_id}"
            raise SunshineError(msg)

    async def cancel_pairing(self, pairing_id: str) -> None:
        """Reject a pending pairing. Moonlight then shows that pairing failed."""
        body = await self._web_request(
            METH_DELETE, "api/pin", {"pairing_id": pairing_id}
        )
        if not StatusResponse.from_json(body).status:
            msg = f"Sunshine did not cancel pairing request {pairing_id}"
            raise SunshineError(msg)

    async def pair_client(
        self, identity: ClientIdentity, name: str = "Home Assistant"
    ) -> PairingResult:
        """Pair the identity with Sunshine as a GameStream client.

        This method is the client and the person at the Web UI at the same
        time. It starts a pairing request, finds it in the pending requests
        and enters its own PIN. Sunshine stores the client under the name.

        This needs the Web UI login and Sunshine 2026.914.233613 or later.
        Older versions raise SunshinePairingUnsupportedError. Sunshine shows a
        "PIN required" notification on the host while the pairing runs.
        """
        system_info = await self.get_system_info()
        if not _supports_pairing(system_info.version):
            minimum = ".".join(str(part) for part in MIN_PAIRING_VERSION)
            msg = f"Sunshine {system_info.version} cannot pair, {minimum} can"
            raise SunshinePairingUnsupportedError(msg)
        server_info = await self.get_server_info()
        known_clients = {client.uuid for client in await self.get_paired_clients()}
        server_certificate_pem = await self._run_pairing(
            identity, name, server_info.https_port
        )
        client_uuid = next(
            (
                client.uuid
                for client in await self.get_paired_clients()
                if client.uuid not in known_clients and client.name == name
            ),
            None,
        )
        self.set_identity(identity, server_certificate_pem)
        self._https_port = server_info.https_port
        return PairingResult(server_certificate_pem, client_uuid)

    async def _run_pairing(
        self, identity: ClientIdentity, name: str, https_port: int
    ) -> str:
        """Run the five phases of pairing and return the server certificate."""
        # Other devices cannot guess the suffix, so the pending request with
        # this name is the request of this method.
        device_name = f"{name} {secrets.token_hex(4)}"
        query = {
            "uniqueid": identity.unique_id,
            "devicename": device_name,
            "updateState": "1",
        }
        pin = f"{secrets.randbelow(10000):04d}"
        salt = secrets.token_bytes(SALT_LENGTH)
        server_certificate_request: asyncio.Task[Element] | None = None
        pin_request: asyncio.Task[str] | None = None
        pairing_id: str | None = None
        try:
            async with asyncio.timeout(self.pairing_timeout):
                # Sunshine answers getservercert only after the PIN is entered.
                server_certificate_request = asyncio.create_task(
                    self._pair_request(
                        self._gamestream_url("/pair"),
                        query
                        | {
                            "phrase": "getservercert",
                            "salt": salt.hex(),
                            "clientcert": identity.certificate_pem.encode().hex(),
                        },
                    )
                )
                pairing_id = await self._find_pending_pairing(
                    device_name, server_certificate_request
                )
                # Sunshine answers the PIN request only after phase 4.
                pin_request = asyncio.create_task(
                    self._web_request(
                        METH_POST,
                        "api/pin",
                        {"pairing_id": pairing_id, "pin": pin, "name": name},
                        pairing=True,
                    )
                )
                # The shield keeps the request open on a timeout, so that
                # _end_pairing sees that Sunshine still waits for the PIN.
                server_certificate_pem = _hex_field(
                    await asyncio.shield(server_certificate_request), "plaincert"
                ).decode(errors="replace")
                await self._pairing_handshake(
                    query, identity, derive_key(salt, pin), server_certificate_pem
                )
                await self._pair_challenge(
                    query, identity, server_certificate_pem, https_port
                )
                if not StatusResponse.from_json(await pin_request).status:
                    msg = "Sunshine did not confirm the pairing"
                    raise SunshinePairingError(msg)
        except TimeoutError as err:
            msg = f"Pairing did not complete in {self.pairing_timeout} seconds"
            raise SunshinePairingTimeoutError(msg) from err
        finally:
            await self._end_pairing(server_certificate_request, pin_request, pairing_id)
        return server_certificate_pem

    def _gamestream_url(self, path: str, https_port: int | None = None) -> URL:
        """Return a URL of the GameStream API, over HTTPS if a port is given."""
        return URL.build(
            scheme="http" if https_port is None else "https",
            host=self.host,
            port=https_port or self.gamestream_port,
            path=path,
        )

    async def _pair_request(
        self,
        url: URL,
        query: dict[str, str],
        ssl_context: ssl.SSLContext | None = None,
    ) -> Element:
        """Send a GameStream pairing request and return the XML root."""
        body = await self._request(
            METH_GET, url.with_query(query), ssl_context=ssl_context, pairing=True
        )
        try:
            root = ElementTree.fromstring(body)
        except ParseError as err:
            msg = f"Invalid XML response from {url}"
            raise SunshinePairingError(msg) from err
        status = root.get("status_code", "")
        if status != "200" or root.findtext("paired") != "1":
            error = _PAIRING_STATUS_ERRORS.get(status, SunshinePairingError)
            msg = (
                f"Sunshine rejected the pairing (status {status}): "
                f"{root.get('status_message', '')}"
            )
            raise error(msg)
        return root

    async def _find_pending_pairing(
        self, device_name: str, server_certificate_request: asyncio.Task[Element]
    ) -> str:
        """Return the ID of the pending request with the device name."""
        while not server_certificate_request.done():
            for pairing in await self.get_pending_pairings():
                if pairing.name == device_name:
                    return pairing.id
            await asyncio.wait(
                {server_certificate_request}, timeout=PENDING_PAIRING_POLL_INTERVAL
            )
        # Sunshine answers getservercert early only to reject the request,
        # which raises here.
        await server_certificate_request
        msg = "Sunshine sent its certificate before the PIN was entered"
        raise SunshinePairingError(msg)

    async def _pairing_handshake(
        self,
        query: dict[str, str],
        identity: ClientIdentity,
        key: bytes,
        server_certificate_pem: str,
    ) -> None:
        """Run phases 2 to 4 of pairing."""
        url = self._gamestream_url("/pair")
        client_challenge = secrets.token_bytes(CHALLENGE_LENGTH)
        root = await self._pair_request(
            url,
            query
            | {
                "clientchallenge": encrypt_client_challenge(key, client_challenge).hex()
            },
        )
        challenge_response = parse_challenge_response(
            key, _hex_field(root, "challengeresponse")
        )
        client_secret = secrets.token_bytes(SECRET_LENGTH)
        root = await self._pair_request(
            url,
            query
            | {
                "serverchallengeresp": server_challenge_response(
                    key,
                    challenge_response.server_challenge,
                    identity.certificate_pem,
                    client_secret,
                ).hex()
            },
        )
        verify_pairing_secret(
            _hex_field(root, "pairingsecret"),
            server_certificate_pem,
            client_challenge,
            challenge_response.server_hash,
        )
        await self._pair_request(
            url,
            query
            | {
                "clientpairingsecret": client_pairing_secret(
                    identity.private_key_pem, client_secret
                ).hex()
            },
        )

    async def _pair_challenge(
        self,
        query: dict[str, str],
        identity: ClientIdentity,
        server_certificate_pem: str,
        https_port: int,
    ) -> None:
        """Run phase 5, which checks the certificate of the HTTPS server."""
        ssl_context = await asyncio.get_running_loop().run_in_executor(
            None, _client_ssl_context, identity, server_certificate_pem
        )
        try:
            await self._pair_request(
                self._gamestream_url("/pair", https_port),
                query | {"phrase": "pairchallenge"},
                ssl_context,
            )
        except SunshineConnectionError as err:
            if isinstance(err.__cause__, ClientConnectorCertificateError):
                msg = "The HTTPS server does not use the certificate from pairing"
                raise SunshinePairingNotGenuineError(msg) from err
            raise

    async def _end_pairing(
        self,
        server_certificate_request: asyncio.Task[Element] | None,
        pin_request: asyncio.Task[str] | None,
        pairing_id: str | None,
    ) -> None:
        """Stop the open pairing requests after a success or a failure."""
        waits_for_pin = (
            server_certificate_request is not None
            and not server_certificate_request.done()
        )
        tasks = [task for task in (server_certificate_request, pin_request) if task]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Sunshine keeps a request that waits for a PIN for 5 minutes and
        # rejects new requests with the same unique ID until then.
        if waits_for_pin and pairing_id is not None:
            with suppress(SunshineError):
                await self.cancel_pairing(pairing_id)

    def set_identity(
        self, identity: ClientIdentity, server_certificate_pem: str
    ) -> None:
        """Set the paired identity that the GameStream HTTPS requests use.

        Use the identity and the server certificate of a successful pairing.
        pair_client sets them itself.
        """
        self._identity = identity
        self._server_certificate_pem = server_certificate_pem
        self._ssl_context = None

    async def _paired_request(
        self,
        path: str,
        query: dict[str, str] | None = None,
        *,
        check_status: bool = True,
    ) -> Element:
        """Send a GameStream request over HTTPS and return the XML root."""
        if self._identity is None or self._server_certificate_pem is None:
            msg = "Call set_identity or pair_client before a paired request"
            raise SunshineError(msg)
        identity = self._identity
        if self._ssl_context is None:
            self._ssl_context = await asyncio.get_running_loop().run_in_executor(
                None, _client_ssl_context, identity, self._server_certificate_pem
            )
        ssl_context = self._ssl_context
        if self._https_port is None:
            self._https_port = (await self.get_server_info()).https_port
        url = self._gamestream_url(path, self._https_port)
        try:
            body = await self._request(
                METH_GET,
                url.with_query({"uniqueid": identity.unique_id} | (query or {})),
                ssl_context=ssl_context,
            )
        except SunshineConnectionError as err:
            if isinstance(err.__cause__, ClientConnectorCertificateError):
                msg = "The HTTPS server does not use the certificate from pairing"
                raise SunshineCertificateMismatchError(msg) from err
            raise
        try:
            root = ElementTree.fromstring(body)
        except ParseError as err:
            msg = f"Invalid XML response from {url}"
            raise SunshineError(msg) from err
        status = root.get("status_code", "")
        message = root.get("status_message", "")
        # Sunshine completes the TLS handshake with an unknown or blocked
        # client certificate and then answers every request with status 401.
        if status == "401":
            msg = f"Sunshine did not accept the client certificate: {message}"
            raise SunshineClientNotAuthorizedError(msg)
        if check_status and status != "200":
            msg = f"Unexpected status {status} from {url}: {message}"
            raise SunshineError(msg)
        return root

    async def get_paired_server_info(self) -> ServerInfo:
        """Return the server info over HTTPS, with the MAC address."""
        return self._server_info(await self._paired_request("/serverinfo"))

    async def get_app_list(self) -> list[GameStreamApp]:
        """Return the apps with the exact IDs that Sunshine uses."""
        root = await self._paired_request("/applist")
        return [
            GameStreamApp(
                id=int(app.findtext("ID", "0")),
                title=app.findtext("AppTitle", ""),
                hdr_supported=app.findtext("IsHdrSupported") == "1",
            )
            for app in root.iter("App")
        ]

    async def launch_app(self, app_id: int, *, local_audio: bool = True) -> None:
        """Launch an app without a stream.

        Sunshine starts the app and drops the stream setup when no client
        connects. The app runs until it exits or close_app closes it.
        """
        root = await self._paired_request(
            "/launch",
            {
                "appid": str(app_id),
                "mode": LAUNCH_MODE,
                "sops": "0",
                # Sunshine needs a key for the stream, also when no stream starts.
                "rikey": secrets.token_bytes(16).hex(),
                "rikeyid": str(secrets.randbits(31)),
                "localAudioPlayMode": str(int(local_audio)),
                # Sunshine rejects a client without encryption support when
                # the user sets encryption to mandatory.
                "corever": "1",
            },
            check_status=False,
        )
        status = root.get("status_code", "")
        message = root.get("status_message", "")
        # We send all required parameters, so 400 means that an app runs.
        if status == "400":
            msg = f"Sunshine did not launch app {app_id}: {message}"
            raise SunshineAppRunningError(msg)
        if status != "200" or root.findtext("gamesession") != "1":
            msg = f"Sunshine did not launch app {app_id} (status {status}): {message}"
            raise SunshineLaunchError(msg)

    async def close_app(self) -> None:
        """Close the app that is streaming."""
        await self._web_request(METH_POST, "api/apps/close")

    async def restart(self) -> None:
        """Restart the Sunshine process."""
        try:
            await self._web_request(METH_POST, "api/restart")
        except SunshineConnectionError as err:
            # Sunshine restarts before it sends a response, so the connection drops.
            if not isinstance(err.__cause__, ServerDisconnectedError):
                raise

    async def get_latest_release(self) -> Release:
        """Return the latest stable Sunshine release from GitHub.

        GitHub skips prereleases and drafts for this endpoint. The request
        does not send the Sunshine login and verifies the TLS certificate.
        """
        if self.session is None:
            self.session = ClientSession()
            self._close_session = True

        try:
            async with asyncio.timeout(self.request_timeout):
                response = await self.session.get(
                    LATEST_RELEASE_URL,
                    headers={
                        "Accept": "application/vnd.github+json",
                        "User-Agent": f"python-sunshine/{VERSION}",
                    },
                )
                body = await response.text()
        except TimeoutError as err:
            msg = f"Timeout occurred while connecting to {LATEST_RELEASE_URL}"
            raise SunshineConnectionError(msg) from err
        except ClientError as err:
            msg = f"Error occurred while communicating with GitHub: {err}"
            raise SunshineConnectionError(msg) from err

        if response.status >= HTTPStatus.BAD_REQUEST:
            msg = f"Unexpected status {response.status} from GitHub: {body}"
            raise SunshineError(msg)

        return Release.from_json(body)

    async def close(self) -> None:
        """Close open client session."""
        if self.session and self._close_session:
            await self.session.close()

    async def __aenter__(self) -> Self:
        """Async enter.

        Returns
        -------
            The SunshineClient object.

        """
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        """Async exit.

        Args:
        ----
            _exc_info: Exec type.

        """
        await self.close()


def _supports_pairing(version: str) -> bool:
    """Return True if the Sunshine version can pair with pair_client."""
    try:
        parts = tuple(int(part) for part in version.split("."))
    except ValueError:
        return False
    return parts >= MIN_PAIRING_VERSION


def _hex_field(root: Element, name: str) -> bytes:
    """Return the bytes of a hex field of a pairing response."""
    try:
        return bytes.fromhex(root.findtext(name, ""))
    except ValueError as err:
        msg = f"The {name} field is not valid hex"
        raise SunshinePairingError(msg) from err


def _client_ssl_context(
    identity: ClientIdentity, server_certificate_pem: str
) -> ssl.SSLContext:
    """Return a TLS context with the client certificate.

    The context trusts only the server certificate. This function writes a
    temporary file, so run it in an executor.
    """
    # The certificate of Sunshine is self-signed and has no host name. The
    # pinned certificate below replaces the host name check.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR
    context.check_hostname = False
    # Trust the exact certificate, although it is not a CA certificate.
    context.verify_flags |= ssl.VerifyFlags.VERIFY_X509_PARTIAL_CHAIN
    context.load_verify_locations(cadata=server_certificate_pem)
    # Python loads a client certificate only from a file.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "client.pem"
        path.write_text(identity.certificate_pem + identity.private_key_pem)
        context.load_cert_chain(path)
    return context


def _app_id(name: str, cover: bytes | None, index: int, *, id_uses_index: bool) -> int:
    """Return the app ID that Sunshine computes for an app."""
    to_hash = name
    if cover is not None:
        to_hash += hashlib.sha256(cover).hexdigest()
    if id_uses_index:
        to_hash += str(index)
    value = zlib.crc32(to_hash.encode())
    if value >= 2**31:
        value -= 2**32
    # Sunshine calls abs() on the CRC32 cast to int32_t. abs(INT32_MIN) overflows
    # and returns INT32_MIN on two's complement platforms, so keep -2**31.
    if value == -(2**31):
        return value
    return abs(value)
