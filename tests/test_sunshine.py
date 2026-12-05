"""Asynchronous Python client for Sunshine."""

from __future__ import annotations

from typing import TYPE_CHECKING

import aiohttp
from aiohttp.hdrs import METH_DELETE, METH_GET, METH_POST
from aiointercept import aiointercept
import pytest

from aiosunshine import (
    App,
    SunshineAppChangedError,
    SunshineAuthenticationError,
    SunshineClient,
    SunshineConnectionError,
    SunshineError,
)

from . import load_fixture
from .const import GAMESTREAM_URL, HEADERS, LATEST_RELEASE_URL, WEB_UI_URL

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from syrupy import SnapshotAssertion


@pytest.mark.parametrize(
    "fixture",
    [
        pytest.param("serverinfo.xml", id="streaming"),
        pytest.param("serverinfo_idle.xml", id="idle"),
        pytest.param("serverinfo_not_sunshine.xml", id="not_sunshine"),
    ],
)
async def test_get_server_info(
    responses: aiointercept,
    client: SunshineClient,
    snapshot: SnapshotAssertion,
    fixture: str,
) -> None:
    """Test retrieving the server info."""
    responses.get(f"{GAMESTREAM_URL}/serverinfo", body=load_fixture(fixture))
    server_info = await client.get_server_info()
    assert server_info == snapshot
    assert server_info.streaming == snapshot(name="streaming")
    responses.assert_called_once_with(
        f"{GAMESTREAM_URL}/serverinfo", METH_GET, headers=HEADERS
    )


async def test_get_paired_clients(
    responses: aiointercept,
    client: SunshineClient,
    snapshot: SnapshotAssertion,
) -> None:
    """Test retrieving the paired clients."""
    responses.get(f"{WEB_UI_URL}/api/clients/list", body=load_fixture("clients.json"))
    assert await client.get_paired_clients() == snapshot
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/clients/list",
        METH_GET,
        headers=HEADERS | {"Authorization": "Basic dXNlcjpwYXNz"},
    )


async def test_get_system_info(
    responses: aiointercept,
    client: SunshineClient,
    snapshot: SnapshotAssertion,
) -> None:
    """Test retrieving the Sunshine version and platform."""
    responses.get(f"{WEB_UI_URL}/api/config", body=load_fixture("config.json"))
    assert await client.get_system_info() == snapshot
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/config",
        METH_GET,
        headers=HEADERS | {"Authorization": "Basic dXNlcjpwYXNz"},
    )


async def test_get_apps(
    responses: aiointercept, client: SunshineClient, snapshot: SnapshotAssertion
) -> None:
    """Test that the app IDs match the IDs that Sunshine computes.

    - Desktop: the CRC32 of the name.
    - Steam Big Picture: the CRC32 of the name plus the SHA-256 hex digest of
      the cover.
    - The second Desktop: the ID of the first Desktop is taken, so Sunshine
      adds the index to the hash input.
    - Unreadable: Sunshine sends 400, so the app is left out.
    - App 287 DnAK: the CRC32 of this name is 0x80000000. abs(INT32_MIN) stays
      negative.
    """
    responses.get(f"{WEB_UI_URL}/api/apps", body=load_fixture("apps.json"))
    # Sunshine sends 404 for apps that use the default image.
    responses.get(f"{WEB_UI_URL}/api/covers/0", status=404)
    responses.get(f"{WEB_UI_URL}/api/covers/1", body=b"\x89PNG\r\n\x1a\nfake")
    responses.get(f"{WEB_UI_URL}/api/covers/2", status=404)
    responses.get(f"{WEB_UI_URL}/api/covers/3", status=404)
    # Sunshine sends 400 when it cannot read the cover file.
    responses.get(f"{WEB_UI_URL}/api/covers/4", status=400)
    assert await client.get_apps() == snapshot


async def test_get_apps_cover_error(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an unexpected cover status raises a Sunshine error."""
    responses.get(f"{WEB_UI_URL}/api/apps", body=load_fixture("apps.json"))
    responses.get(f"{WEB_UI_URL}/api/covers/0", status=500)
    with pytest.raises(SunshineError):
        await client.get_apps()


COVER = b"\x89PNG\r\n\x1a\nfake"
STEAM = App(
    name="Steam Big Picture",
    id=1017649814,
    index=1,
    has_cover=True,
    id_uses_index=False,
)


@pytest.mark.parametrize(
    "app",
    [
        pytest.param(STEAM, id="cover"),
        pytest.param(
            App(
                name="Desktop",
                id=666124989,
                index=2,
                has_cover=True,
                id_uses_index=True,
            ),
            id="id_uses_index",
        ),
    ],
)
async def test_get_cover(
    responses: aiointercept, client: SunshineClient, app: App
) -> None:
    """Test retrieving the cover of an app."""
    responses.get(f"{WEB_UI_URL}/api/covers/{app.index}", body=COVER)
    assert await client.get_cover(app) == COVER
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/covers/{app.index}",
        METH_GET,
        headers=HEADERS | {"Authorization": "Basic dXNlcjpwYXNz"},
    )


async def test_get_cover_default_image(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an app with the default image has no cover."""
    app = App(
        name="Desktop", id=958645192, index=0, has_cover=False, id_uses_index=False
    )
    assert await client.get_cover(app) is None
    responses.assert_not_called()


async def test_get_cover_not_found(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that a 404 that matches the app ID returns no cover."""
    app = App(
        name="Desktop", id=958645192, index=0, has_cover=True, id_uses_index=False
    )
    responses.get(f"{WEB_UI_URL}/api/covers/0", status=404)
    assert await client.get_cover(app) is None


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(200, b"\x89PNG\r\n\x1a\nother", id="other_cover"),
        pytest.param(404, b"", id="cover_removed"),
        pytest.param(400, b"", id="out_of_range"),
    ],
)
async def test_get_cover_app_changed(
    responses: aiointercept, client: SunshineClient, status: int, body: bytes
) -> None:
    """Test that a cover that does not match the app ID raises an error."""
    responses.get(f"{WEB_UI_URL}/api/covers/1", status=status, body=body)
    with pytest.raises(SunshineAppChangedError):
        await client.get_cover(STEAM)


async def test_get_cover_unexpected_status(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an unexpected cover status raises a Sunshine error."""
    responses.get(f"{WEB_UI_URL}/api/covers/1", status=500)
    with pytest.raises(SunshineError) as exc_info:
        await client.get_cover(STEAM)
    assert not isinstance(exc_info.value, SunshineAppChangedError)


async def test_close_app(responses: aiointercept, client: SunshineClient) -> None:
    """Test closing the running app."""
    responses.post(f"{WEB_UI_URL}/api/apps/close", json={"status": True})
    await client.close_app()
    responses.assert_called_once_with(f"{WEB_UI_URL}/api/apps/close", METH_POST)


async def test_restart(responses: aiointercept, client: SunshineClient) -> None:
    """Test that a dropped connection during restart counts as success."""
    responses.post(f"{WEB_UI_URL}/api/restart", exception=True)
    await client.restart()


async def test_restart_offline(client: SunshineClient) -> None:
    """Test that restart raises when Sunshine cannot be reached."""
    client.host = "127.0.0.1"
    client.web_ui_port = 1
    with pytest.raises(SunshineConnectionError):
        await client.restart()


@pytest.mark.parametrize(
    "status",
    [
        pytest.param(401, id="unauthorized"),
        pytest.param(302, id="no_credentials_set"),
    ],
)
async def test_authentication_error(
    responses: aiointercept, client: SunshineClient, status: int
) -> None:
    """Test that a wrong login raises an authentication error."""
    responses.get(f"{WEB_UI_URL}/api/clients/list", status=status)
    with pytest.raises(SunshineAuthenticationError):
        await client.get_paired_clients()


async def test_unexpected_status(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an error status raises a Sunshine error."""
    responses.post(f"{WEB_UI_URL}/api/apps/close", status=500)
    with pytest.raises(SunshineError):
        await client.close_app()


async def test_connection_error(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that a dropped connection raises a connection error."""
    responses.get(f"{GAMESTREAM_URL}/serverinfo", exception=True)
    with pytest.raises(SunshineConnectionError):
        await client.get_server_info()


async def test_invalid_xml(responses: aiointercept, client: SunshineClient) -> None:
    """Test that an invalid XML response raises a Sunshine error."""
    responses.get(f"{GAMESTREAM_URL}/serverinfo", body="not xml")
    with pytest.raises(SunshineError):
        await client.get_server_info()


async def test_timeout(responses: aiointercept) -> None:
    """Test that a timeout raises a connection error."""
    responses.get(f"{GAMESTREAM_URL}/serverinfo", body=load_fixture("serverinfo.xml"))
    async with SunshineClient("sunshine.local", request_timeout=0) as client:
        with pytest.raises(SunshineConnectionError):
            await client.get_server_info()


async def test_own_session(responses: aiointercept) -> None:
    """Test that the client creates and closes its own session."""
    responses.get(
        f"{GAMESTREAM_URL}/serverinfo", body=load_fixture("serverinfo_idle.xml")
    )
    async with SunshineClient("sunshine.local") as client:
        await client.get_server_info()
        assert isinstance(client.session, aiohttp.ClientSession)
    assert client.session.closed


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"enabled": True}, id="allow"),
        pytest.param({"enabled": False}, id="block"),
    ],
)
async def test_set_client_enabled(
    responses: aiointercept, client: SunshineClient, kwargs: dict[str, bool]
) -> None:
    """Test allowing and blocking a paired client."""
    responses.post(f"{WEB_UI_URL}/api/clients/update", json={"status": True})
    await client.set_client_enabled("6E3C3F47-8D5E-4C3B-9A1E-2F7D6B8C9A01", **kwargs)
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/clients/update",
        METH_POST,
        json={"uuid": "6E3C3F47-8D5E-4C3B-9A1E-2F7D6B8C9A01"} | kwargs,
    )


async def test_set_client_enabled_unknown_client(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an unknown client raises a Sunshine error."""
    responses.post(f"{WEB_UI_URL}/api/clients/update", json={"status": False})
    with pytest.raises(SunshineError):
        await client.set_client_enabled("unknown", enabled=False)


async def test_unpair_client(responses: aiointercept, client: SunshineClient) -> None:
    """Test removing a paired client."""
    responses.post(f"{WEB_UI_URL}/api/clients/unpair", json={"status": True})
    await client.unpair_client("6E3C3F47-8D5E-4C3B-9A1E-2F7D6B8C9A01")
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/clients/unpair",
        METH_POST,
        json={"uuid": "6E3C3F47-8D5E-4C3B-9A1E-2F7D6B8C9A01"},
    )


async def test_unpair_client_unknown_client(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an unknown client raises a Sunshine error."""
    responses.post(f"{WEB_UI_URL}/api/clients/unpair", json={"status": False})
    with pytest.raises(SunshineError):
        await client.unpair_client("unknown")


PAIRING_ID = "0123456789abcdef0123456789abcdef"


async def test_get_pending_pairings(
    responses: aiointercept,
    client: SunshineClient,
    snapshot: SnapshotAssertion,
) -> None:
    """Test retrieving the pending pairing requests."""
    responses.get(f"{WEB_UI_URL}/api/pin", body=load_fixture("pending_pairings.json"))
    assert await client.get_pending_pairings() == snapshot
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/pin",
        METH_GET,
        headers=HEADERS | {"Authorization": "Basic dXNlcjpwYXNz"},
    )


async def test_pair(responses: aiointercept, client: SunshineClient) -> None:
    """Test completing a pending pairing with a PIN."""
    responses.post(f"{WEB_UI_URL}/api/pin", json={"status": True})
    await client.pair(PAIRING_ID, "1234", "Steam Deck")
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/pin",
        METH_POST,
        json={"pairing_id": PAIRING_ID, "pin": "1234", "name": "Steam Deck"},
    )


async def test_cancel_pairing(responses: aiointercept, client: SunshineClient) -> None:
    """Test cancelling a pending pairing."""
    responses.delete(f"{WEB_UI_URL}/api/pin", json={"status": True})
    await client.cancel_pairing(PAIRING_ID)
    responses.assert_called_once_with(
        f"{WEB_UI_URL}/api/pin", METH_DELETE, json={"pairing_id": PAIRING_ID}
    )


@pytest.mark.parametrize(
    ("method", "call"),
    [
        pytest.param(
            METH_POST,
            lambda client: client.pair(PAIRING_ID, "0000", "Steam Deck"),
            id="pair",
        ),
        pytest.param(
            METH_DELETE,
            lambda client: client.cancel_pairing(PAIRING_ID),
            id="cancel_pairing",
        ),
    ],
)
async def test_pairing_failed(
    responses: aiointercept,
    client: SunshineClient,
    method: str,
    call: Callable[[SunshineClient], Awaitable[None]],
) -> None:
    """Test that a failed pairing action raises a Sunshine error."""
    responses.add(f"{WEB_UI_URL}/api/pin", method=method, json={"status": False})
    with pytest.raises(SunshineError):
        await call(client)


async def test_get_latest_release(
    responses: aiointercept,
    client: SunshineClient,
    snapshot: SnapshotAssertion,
) -> None:
    """Test retrieving the latest Sunshine release without the Sunshine login."""
    responses.get(LATEST_RELEASE_URL, body=load_fixture("release.json"))
    assert await client.get_latest_release() == snapshot
    responses.assert_called_once_with(
        LATEST_RELEASE_URL,
        METH_GET,
        headers=HEADERS | {"Accept": "application/vnd.github+json"},
    )
    assert responses.last_request is not None
    assert "Authorization" not in responses.last_request.headers


async def test_get_latest_release_own_session(responses: aiointercept) -> None:
    """Test that the client creates a session for the release request."""
    responses.get(LATEST_RELEASE_URL, body=load_fixture("release.json"))
    async with SunshineClient("sunshine.local") as client:
        await client.get_latest_release()
        assert isinstance(client.session, aiohttp.ClientSession)
    assert client.session.closed


async def test_get_latest_release_unexpected_status(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that an error status from GitHub raises a Sunshine error."""
    responses.get(LATEST_RELEASE_URL, status=403)
    with pytest.raises(SunshineError):
        await client.get_latest_release()


async def test_get_latest_release_connection_error(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that a dropped connection to GitHub raises a connection error."""
    responses.get(LATEST_RELEASE_URL, exception=True)
    with pytest.raises(SunshineConnectionError):
        await client.get_latest_release()


async def test_get_latest_release_timeout(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test that a timeout on GitHub raises a connection error."""
    responses.get(LATEST_RELEASE_URL, body=load_fixture("release.json"))
    client.request_timeout = 0
    with pytest.raises(SunshineConnectionError):
        await client.get_latest_release()
