"""Asynchronous Python client for Sunshine."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
from http import HTTPStatus
from typing import Any, Self
from xml.etree.ElementTree import ParseError
import zlib

from aiohttp import ClientError, ClientSession, ServerDisconnectedError
from aiohttp.hdrs import METH_DELETE, METH_GET, METH_POST
from defusedxml import ElementTree
from yarl import URL

from aiosunshine.exceptions import (
    SunshineAppChangedError,
    SunshineAuthenticationError,
    SunshineConnectionError,
    SunshineError,
)
from aiosunshine.models import (
    App,
    AppsResponse,
    PairedClient,
    PairedClientsResponse,
    PendingPairing,
    PendingPairingsResponse,
    Release,
    ServerInfo,
    StatusResponse,
    SystemInfo,
)

VERSION = "1"

# The LizardByte/Sunshine repository moved here, and the old URL redirects.
LATEST_RELEASE_URL = URL(
    "https://api.github.com/repos/SunshineStream/Sunshine/releases/latest"
)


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
    _close_session: bool = False

    @property
    def web_ui_url(self) -> URL:
        """Return the base URL of the Web UI."""
        return URL.build(scheme="https", host=self.host, port=self.web_ui_port)

    async def _raw_request(
        self, method: str, url: URL, json: dict[str, Any] | None = None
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
            async with asyncio.timeout(self.request_timeout):
                response = await self.session.request(
                    method,
                    url,
                    headers=headers,
                    json=json,
                    # Without a username, Sunshine redirects to its welcome page.
                    allow_redirects=False,
                    ssl=False,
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
        self, method: str, url: URL, json: dict[str, Any] | None = None
    ) -> str:
        """Handle a request to Sunshine."""
        status, raw_body = await self._raw_request(method, url, json)
        body = raw_body.decode()
        if status >= HTTPStatus.BAD_REQUEST:
            msg = f"Unexpected status {status} from {url}: {body}"
            raise SunshineError(msg)
        return body

    async def _web_request(
        self, method: str, path: str, json: dict[str, Any] | None = None
    ) -> str:
        """Handle a request to the Web UI API."""
        return await self._request(method, self.web_ui_url.joinpath(path), json)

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

        return ServerInfo(
            unique_id=root.findtext("uniqueid", ""),
            hostname=root.findtext("hostname", self.host),
            current_app_id=int(root.findtext("currentgame", "0")),
            is_sunshine=root.findtext("state", "").startswith("SUNSHINE_SERVER_"),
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
