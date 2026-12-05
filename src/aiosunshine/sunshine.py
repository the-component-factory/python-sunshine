"""Asynchronous Python client for Sunshine."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, Self
from xml.etree.ElementTree import ParseError

from aiohttp import ClientError, ClientSession, ServerDisconnectedError
from aiohttp.hdrs import METH_GET, METH_POST
from defusedxml import ElementTree
from yarl import URL

from aiosunshine.exceptions import (
    SunshineAuthenticationError,
    SunshineConnectionError,
    SunshineError,
)
from aiosunshine.models import (
    PairedClient,
    PairedClientsResponse,
    ServerInfo,
    StatusResponse,
    SystemInfo,
)

VERSION = "1"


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

    async def _request(
        self, method: str, url: URL, json: dict[str, Any] | None = None
    ) -> str:
        """Handle a request to Sunshine."""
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
                body = await response.text()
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
        if response.status >= HTTPStatus.BAD_REQUEST:
            msg = f"Unexpected status {response.status} from {url}: {body}"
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
