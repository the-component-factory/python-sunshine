"""Tests for the GameStream requests over HTTPS with the client certificate."""

from __future__ import annotations

import re
import ssl
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from aiohttp import ClientConnectorCertificateError
from aiohttp.hdrs import METH_GET
from aiointercept import CallbackResult, aiointercept
import pytest
from yarl import URL

from aiosunshine import (
    ClientIdentity,
    SunshineAppRunningError,
    SunshineCertificateMismatchError,
    SunshineClient,
    SunshineClientNotAuthorizedError,
    SunshineConnectionError,
    SunshineError,
    SunshineLaunchError,
)
from aiosunshine.sunshine import _client_ssl_context

from . import load_fixture
from .const import GAMESTREAM_URL

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator

    from syrupy import SnapshotAssertion

    from .fake_sunshine import ServerIdentity

HTTPS_URL = "https://sunshine.local:47984"
LAUNCH_URL = re.compile(r"^https://sunshine\.local:47984/launch\?")
RIKEY = bytes(range(16))
RIKEYID = 123456789

PAIRED_REQUESTS: list[Any] = [
    pytest.param(SunshineClient.get_paired_server_info, id="serverinfo"),
    pytest.param(SunshineClient.get_app_list, id="applist"),
    pytest.param(lambda client: client.launch_app(881448767), id="launch"),
]
PAIRED_PATHS = re.compile(
    r"^https://sunshine\.local:47984/(serverinfo|applist|launch)\?"
)


def _xml(status: str, message: str = "message", **fields: str) -> str:
    body = "".join(f"<{name}>{value}</{name}>" for name, value in fields.items())
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<root status_code="{status}" status_message="{message}">{body}</root>'
    )


@pytest.fixture(name="paired_client")
def paired_client_fixture(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    server_identity: ServerIdentity,
) -> SunshineClient:
    """Return a client with an identity, for a host on the default HTTPS port."""
    responses.get(
        f"{GAMESTREAM_URL}/serverinfo", body=load_fixture("serverinfo_idle.xml")
    )
    client.set_identity(client_identity, server_identity.certificate_pem)
    return client


@pytest.fixture(name="fixed_randomness")
def fixed_randomness_fixture() -> Iterator[MagicMock]:
    """Make the random launch keys fixed."""
    with patch("aiosunshine.sunshine.secrets") as mock_secrets:
        mock_secrets.token_bytes.return_value = RIKEY
        mock_secrets.randbits.return_value = RIKEYID
        yield mock_secrets


async def test_get_paired_server_info(
    responses: aiointercept,
    paired_client: SunshineClient,
    client_identity: ClientIdentity,
    snapshot: SnapshotAssertion,
) -> None:
    """Test the server info over HTTPS, with the MAC address."""
    responses.get(
        f"{HTTPS_URL}/serverinfo?uniqueid={client_identity.unique_id}",
        body=load_fixture("serverinfo_paired.xml"),
    )
    assert await paired_client.get_paired_server_info() == snapshot


@pytest.mark.parametrize(
    "mac",
    [
        pytest.param("00:00:00:00:00:00", id="unknown"),
        pytest.param("02:00:00:00:00:00", id="macos_placeholder"),
    ],
)
async def test_get_paired_server_info_unknown_mac(
    responses: aiointercept,
    paired_client: SunshineClient,
    client_identity: ClientIdentity,
    mac: str,
) -> None:
    """Test that a placeholder MAC address gives no MAC address."""
    responses.get(
        f"{HTTPS_URL}/serverinfo?uniqueid={client_identity.unique_id}",
        body=_xml("200", mac=mac),
    )
    server_info = await paired_client.get_paired_server_info()
    assert server_info.mac_address is None


async def test_get_app_list(
    responses: aiointercept,
    paired_client: SunshineClient,
    client_identity: ClientIdentity,
    snapshot: SnapshotAssertion,
) -> None:
    """Test the app list with the exact app IDs."""
    responses.get(
        f"{HTTPS_URL}/applist?uniqueid={client_identity.unique_id}",
        body=load_fixture("applist.xml"),
    )
    assert await paired_client.get_app_list() == snapshot


@pytest.mark.usefixtures("fixed_randomness")
@pytest.mark.parametrize(
    ("kwargs", "local_audio_play_mode"),
    [
        pytest.param({}, "1", id="local_audio"),
        pytest.param({"local_audio": False}, "0", id="no_local_audio"),
    ],
)
async def test_launch_app(
    responses: aiointercept,
    paired_client: SunshineClient,
    client_identity: ClientIdentity,
    kwargs: dict[str, bool],
    local_audio_play_mode: str,
) -> None:
    """Test that a launch sends the fixed mode and the random keys."""
    queries: list[dict[str, str]] = []

    async def launch(
        _url: URL, *, query: dict[str, list[str]], **_: Any
    ) -> CallbackResult:
        queries.append({name: values[0] for name, values in query.items()})
        return CallbackResult(
            body=_xml("200", sessionUrl0="rtsp://192.168.1.2:48010", gamesession="1"),
            content_type="text/xml",
        )

    responses.get(LAUNCH_URL, callback=launch)
    await paired_client.launch_app(881448767, **kwargs)
    assert queries == [
        {
            "uniqueid": client_identity.unique_id,
            "appid": "881448767",
            "mode": "1920x1080x60",
            "sops": "0",
            "rikey": RIKEY.hex(),
            "rikeyid": str(RIKEYID),
            "localAudioPlayMode": local_audio_play_mode,
            "corever": "1",
        }
    ]


@pytest.mark.parametrize(
    ("body", "error"),
    [
        pytest.param(
            _xml("400", "An app is already running on this host", resume="0"),
            SunshineAppRunningError,
            id="app_running",
        ),
        pytest.param(_xml("404", gamesession="0"), SunshineLaunchError, id="no_app"),
        pytest.param(
            _xml("403", gamesession="0"), SunshineLaunchError, id="encryption"
        ),
        pytest.param(
            _xml("503", gamesession="0"), SunshineLaunchError, id="no_display"
        ),
        pytest.param(_xml("-1", gamesession="0"), SunshineLaunchError, id="app_failed"),
        pytest.param(
            _xml("200", gamesession="0"), SunshineLaunchError, id="no_session"
        ),
    ],
)
async def test_launch_app_fails(
    responses: aiointercept,
    paired_client: SunshineClient,
    body: str,
    error: type[SunshineLaunchError],
) -> None:
    """Test that a rejected launch raises a launch error."""
    responses.get(LAUNCH_URL, body=body, content_type="text/xml")
    with pytest.raises(error):
        await paired_client.launch_app(881448767)


@pytest.mark.parametrize("request_method", PAIRED_REQUESTS)
async def test_client_not_authorized(
    responses: aiointercept,
    paired_client: SunshineClient,
    request_method: Callable[[SunshineClient], Awaitable[Any]],
) -> None:
    """Test that Sunshine rejects an unpaired or blocked client certificate."""
    responses.get(
        PAIRED_PATHS,
        body=_xml("401", "The client is not authorized."),
        content_type="text/xml",
    )
    with pytest.raises(SunshineClientNotAuthorizedError):
        await request_method(paired_client)


@pytest.mark.parametrize("request_method", PAIRED_REQUESTS)
async def test_certificate_mismatch(
    paired_client: SunshineClient,
    request_method: Callable[[SunshineClient], Awaitable[Any]],
) -> None:
    """Test that a server with another certificate raises a mismatch error."""
    assert paired_client.session is not None
    original_request = paired_client.session.request

    def request(method: str, url: URL, **kwargs: Any) -> Any:
        if url.port == 47984:
            raise ClientConnectorCertificateError(
                MagicMock(), ssl.SSLCertVerificationError()
            )
        return original_request(method, url, **kwargs)

    with (
        patch.object(paired_client.session, "request", side_effect=request),
        pytest.raises(SunshineCertificateMismatchError),
    ):
        await request_method(paired_client)


@pytest.mark.parametrize("request_method", PAIRED_REQUESTS)
async def test_no_identity(
    client: SunshineClient,
    request_method: Callable[[SunshineClient], Awaitable[Any]],
) -> None:
    """Test that a paired request without an identity raises an error."""
    with pytest.raises(SunshineError, match="set_identity"):
        await request_method(client)


@pytest.mark.parametrize(
    ("body", "error"),
    [
        pytest.param(_xml("404"), SunshineError, id="not_found"),
        pytest.param("not xml", SunshineError, id="invalid_xml"),
    ],
)
async def test_paired_request_invalid_response(
    responses: aiointercept,
    paired_client: SunshineClient,
    body: str,
    error: type[SunshineError],
) -> None:
    """Test that an unexpected response raises an error."""
    responses.get(PAIRED_PATHS, body=body, content_type="text/xml")
    with pytest.raises(error):
        await paired_client.get_app_list()


async def test_paired_request_connection_error(
    responses: aiointercept, paired_client: SunshineClient
) -> None:
    """Test that other connection errors raise a connection error."""
    responses.get(PAIRED_PATHS, exception=True)
    with pytest.raises(SunshineConnectionError):
        await paired_client.get_app_list()


async def test_ssl_context_cached(
    responses: aiointercept,
    paired_client: SunshineClient,
    client_identity: ClientIdentity,
    server_identity: ServerIdentity,
) -> None:
    """Test that the TLS context and the HTTPS port are reused until set_identity."""
    responses.get(
        PAIRED_PATHS,
        body=load_fixture("applist.xml"),
        content_type="text/xml",
        repeat=True,
    )
    with patch(
        "aiosunshine.sunshine._client_ssl_context", wraps=_client_ssl_context
    ) as mock_context:
        await paired_client.get_app_list()
        await paired_client.get_app_list()
        assert mock_context.call_count == 1
        paired_client.set_identity(client_identity, server_identity.certificate_pem)
        await paired_client.get_app_list()
        assert mock_context.call_count == 2
    assert len(responses.requests[METH_GET, URL(f"{GAMESTREAM_URL}/serverinfo")]) == 1
