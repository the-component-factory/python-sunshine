"""Tests for pair_client, which runs GameStream pairing against Sunshine."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from functools import partial
from json import loads
import re
import ssl
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from aiohttp import ClientConnectorCertificateError
from aiohttp.hdrs import METH_DELETE, METH_GET, METH_POST
from aiointercept import CallbackResult, aiointercept
from cryptography import x509
from cryptography.hazmat.primitives import serialization
import pytest
from yarl import URL

from aiosunshine import (
    ClientIdentity,
    GameStreamApp,
    PairingResult,
    ServerInfo,
    SunshineClient,
    SunshineConnectionError,
    SunshinePairingError,
    SunshinePairingInProgressError,
    SunshinePairingNotGenuineError,
    SunshinePairingTimeoutError,
    SunshinePairingUnsupportedError,
    SunshinePairingWrongPinError,
)
from aiosunshine.sunshine import _client_ssl_context

from . import load_fixture
from .const import GAMESTREAM_URL, WEB_UI_URL
from .fake_sunshine import FakeSunshine, ServerIdentity

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

HTTPS_URL = "https://sunshine.local:47984"
PAIR_URL = re.compile(r"^http://sunshine\.local:47989/pair\?")
PAIR_HTTPS_URL = re.compile(r"^https://sunshine\.local:47984/pair\?")
SUPPORTED_VERSION = "2026.914.233613"
PAIRING_ID = "0123456789abcdef0123456789abcdef"
NEW_CLIENT_UUID = "9F8E7D6C-5B4A-4321-8FED-CBA987654321"

# Fixed client randomness. With these values and a fixed client identity, the
# requests of pair_client are the same on every run, so recorded responses
# of a real Sunshine can replace the fake.
DEVICE_SUFFIX = "3f9a1c2e"
PIN = 1234
SALT = bytes(range(16))
CLIENT_CHALLENGE = bytes(range(16, 32))
CLIENT_SECRET = bytes(range(32, 48))


def _xml(status: int = 200, **fields: str) -> str:
    paired = fields.pop("paired", "1" if status == 200 else "0")
    body = "".join(f"<{name}>{value}</{name}>" for name, value in fields.items())
    # Sunshine sends a status message only with an error.
    message = "" if status == 200 else ' status_message="message"'
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<root status_code="{status}"{message}>'
        f"<paired>{paired}</paired>{body}</root>"
    )


def _query(query: dict[str, list[str]]) -> dict[str, str]:
    return {name: values[0] for name, values in query.items()}


@dataclass
class FakeSunshineHost:
    """The HTTP side of Sunshine that pair_client talks to.

    It serves the GameStream pairing phases, the HTTPS pair challenge and the
    Web UI PIN API, and it runs them concurrently like Sunshine does.
    """

    crypto: FakeSunshine
    # The PIN that Sunshine uses instead of the PIN in POST /api/pin.
    pin_override: str | None = None
    # A pairing response field that Sunshine sends as invalid hex.
    corrupt_field: str | None = None
    # When False, GET /api/pin does not list the request.
    list_request: bool = True
    # When False, POST /api/pin fails before Sunshine uses the PIN.
    accept_pin: bool = True
    # When False, phase 4 rejects the client.
    accept_client: bool = True
    # Status of POST /api/pin after phase 4.
    confirm: bool = True
    # When False, the client list does not show the new client.
    list_client: bool = True
    # Sunshine waits up to ping_timeout for the handshake.
    ping_timeout: float = 0.5
    queries: list[dict[str, str]] = field(default_factory=list)
    # A Moonlight device also waits for a PIN.
    pairings: list[dict[str, str]] = field(
        default_factory=lambda: [
            {"id": "f" * 32, "name": "Steam Deck", "address": "192.168.1.42"}
        ]
    )
    client_name: str | None = None
    _pin_entered: asyncio.Event = field(default_factory=asyncio.Event)
    _handshake_done: asyncio.Event = field(default_factory=asyncio.Event)

    def register(self, responses: aiointercept) -> None:
        """Register the handlers of the host."""
        register_web_ui(responses)
        responses.get(
            f"{WEB_UI_URL}/api/clients/list", callback=self._clients, repeat=True
        )
        responses.get(PAIR_URL, callback=self._pair, repeat=True)
        responses.get(PAIR_HTTPS_URL, callback=self._pair_challenge, repeat=True)
        responses.get(f"{WEB_UI_URL}/api/pin", callback=self._pending, repeat=True)
        responses.post(f"{WEB_UI_URL}/api/pin", callback=self._pin, repeat=True)
        responses.delete(f"{WEB_UI_URL}/api/pin", payload={"status": True}, repeat=True)

    def _field(self, name: str, value: bytes) -> str:
        if name == self.corrupt_field:
            return "not hex"
        # Sunshine sends uppercase hex.
        return value.hex().upper()

    async def _pair(
        self, _url: URL, *, query: dict[str, list[str]], **_: Any
    ) -> CallbackResult:
        args = _query(query)
        self.queries.append(args)
        if args.get("phrase") == "getservercert":
            self.pairings.append(
                {"id": PAIRING_ID, "name": args["devicename"], "address": "192.168.1.3"}
            )
            try:
                await asyncio.wait_for(self._pin_entered.wait(), self.ping_timeout)
            except TimeoutError:
                return CallbackResult(body=_xml(408), content_type="text/xml")
            certificate = self.crypto.get_server_cert(
                bytes.fromhex(args["salt"]), bytes.fromhex(args["clientcert"]).decode()
            )
            body = _xml(plaincert=self._field("plaincert", certificate.encode()))
        elif "clientchallenge" in args:
            response = self.crypto.client_challenge(
                bytes.fromhex(args["clientchallenge"])
            )
            body = _xml(challengeresponse=self._field("challengeresponse", response))
        elif "serverchallengeresp" in args:
            secret = self.crypto.server_challenge_response(
                bytes.fromhex(args["serverchallengeresp"])
            )
            body = _xml(pairingsecret=self._field("pairingsecret", secret))
        else:
            paired = self.accept_client and self.crypto.client_pairing_secret(
                bytes.fromhex(args["clientpairingsecret"])
            )
            self._handshake_done.set()
            body = _xml(paired=str(int(paired)))
        return CallbackResult(body=body, content_type="text/xml")

    async def _pair_challenge(
        self, _url: URL, *, query: dict[str, list[str]], **_: Any
    ) -> CallbackResult:
        self.queries.append(_query(query))
        return CallbackResult(body=_xml(), content_type="text/xml")

    async def _pending(self, _url: URL, **_: Any) -> CallbackResult:
        return CallbackResult(
            payload={"pairings": self.pairings if self.list_request else []}
        )

    async def _pin(
        self, _url: URL, *, json: dict[str, str], **_: Any
    ) -> CallbackResult:
        if not self.accept_pin:
            return CallbackResult(payload={"status": False})
        self.pairings.pop()
        self.crypto.pin = self.pin_override or json["pin"]
        self._pin_entered.set()
        try:
            await asyncio.wait_for(self._handshake_done.wait(), self.ping_timeout)
        except TimeoutError:
            return CallbackResult(payload={"status": False})
        self.client_name = json["name"]
        return CallbackResult(payload={"status": self.confirm})

    async def _clients(self, _url: URL, **_: Any) -> CallbackResult:
        clients: list[dict[str, Any]] = [
            {"name": "Steam Deck", "uuid": "6E3C3F47-8D5E-4C3B-9A1E-2F7D6B8C9A01"}
        ]
        if self.client_name is not None and self.list_client:
            clients.append({"name": self.client_name, "uuid": NEW_CLIENT_UUID})
        return CallbackResult(payload={"named_certs": clients, "status": True})


@dataclass
class RecordedSunshineHost:
    """A host that answers with the responses of a recorded real Sunshine.

    The recording lists the requests in the order that Sunshine answered them.
    A request waits until all earlier requests have their answer, so the
    concurrent requests of pair_client finish in the recorded order.
    """

    exchange: list[dict[str, Any]]
    _claimed: set[int] = field(default_factory=set)
    _answered: list[asyncio.Event] = field(init=False)

    def __post_init__(self) -> None:
        """Make one event for each recorded request."""
        self._answered = [asyncio.Event() for _ in self.exchange]

    @property
    def unanswered(self) -> list[str]:
        """Return the recorded requests that the client did not send."""
        return [
            f"{entry['method']} {entry['url']}"
            for index, entry in enumerate(self.exchange)
            if index not in self._claimed
        ]

    def register(self, responses: aiointercept) -> None:
        """Answer every GET and POST request."""
        for method in (METH_GET, METH_POST):
            responses.add(
                re.compile(".*"),
                method,
                callback=partial(self._answer, method),
                repeat=True,
            )

    async def _answer(
        self, method: str, url: URL, *, json: Any, **_: Any
    ) -> CallbackResult:
        index = next(
            (
                index
                for index, entry in enumerate(self.exchange)
                if index not in self._claimed
                and entry["method"] == method
                and _same_request(URL(entry["url"]), url)
            ),
            None,
        )
        if index is None:
            return CallbackResult(status=500, body=f"Not recorded: {method} {url}")
        entry = self.exchange[index]
        if json != entry["json"]:
            return CallbackResult(status=500, body=f"Other JSON body: {json}")
        self._claimed.add(index)
        for answered in self._answered[:index]:
            await answered.wait()
        self._answered[index].set()
        body: str = entry["body"]
        return CallbackResult(
            status=entry["status"],
            body=body,
            content_type="text/xml" if body.startswith("<?xml") else "application/json",
        )


def _same_request(recorded: URL, url: URL) -> bool:
    """Return True if the URLs have the same scheme, port, path and query."""
    return (recorded.scheme, recorded.port, recorded.path, dict(recorded.query)) == (
        url.scheme,
        url.port,
        url.path,
        dict(url.query),
    )


def register_web_ui(responses: aiointercept, version: str = SUPPORTED_VERSION) -> None:
    """Register the requests that pair_client sends before pairing."""
    responses.get(
        f"{WEB_UI_URL}/api/config",
        payload={"status": True, "platform": "windows", "version": version},
    )
    responses.get(
        f"{GAMESTREAM_URL}/serverinfo", body=load_fixture("serverinfo_idle.xml")
    )


@pytest.fixture(autouse=True)
def fast_poll() -> Iterator[None]:
    """Poll the pending requests without delay."""
    with patch("aiosunshine.sunshine.PENDING_PAIRING_POLL_INTERVAL", 0.01):
        yield


@pytest.fixture(name="fixed_randomness")
def fixed_randomness_fixture() -> Iterator[MagicMock]:
    """Make the random values of pair_client fixed."""
    with patch("aiosunshine.sunshine.secrets") as mock_secrets:
        mock_secrets.token_hex.return_value = DEVICE_SUFFIX
        mock_secrets.randbelow.return_value = PIN
        mock_secrets.token_bytes.side_effect = [SALT, CLIENT_CHALLENGE, CLIENT_SECRET]
        yield mock_secrets


@pytest.fixture(name="host")
def host_fixture(
    responses: aiointercept, server_identity: ServerIdentity
) -> FakeSunshineHost:
    """Return a fake Sunshine host, registered on aiointercept."""
    host = FakeSunshineHost(FakeSunshine(server_identity, pin=""))
    host.register(responses)
    return host


@pytest.mark.usefixtures("fixed_randomness")
async def test_pair_client(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    server_identity: ServerIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test a full pairing against the fake host."""
    result = await client.pair_client(client_identity)

    assert result == PairingResult(server_identity.certificate_pem, NEW_CLIENT_UUID)
    assert host.client_name == "Home Assistant"
    [pin_request] = responses.requests[METH_POST, URL(f"{WEB_UI_URL}/api/pin")]
    assert pin_request.kwargs["json"] == {
        "pairing_id": PAIRING_ID,
        "pin": "1234",
        "name": "Home Assistant",
    }
    common = {
        "uniqueid": client_identity.unique_id,
        "devicename": f"Home Assistant {DEVICE_SUFFIX}",
        "updateState": "1",
    }
    assert host.queries[0] == common | {
        "phrase": "getservercert",
        "salt": SALT.hex(),
        "clientcert": client_identity.certificate_pem.encode().hex(),
    }
    assert [set(query) - set(common) for query in host.queries[1:]] == [
        {"clientchallenge"},
        {"serverchallengeresp"},
        {"clientpairingsecret"},
        {"phrase"},
    ]
    assert host.queries[-1]["phrase"] == "pairchallenge"
    assert not responses.requests.get((METH_DELETE, URL(f"{WEB_UI_URL}/api/pin")))
    # Paired requests use the new identity and the HTTPS port from pairing,
    # so they do not request /serverinfo again.
    responses.get(
        f"{HTTPS_URL}/applist?uniqueid={client_identity.unique_id}",
        body=load_fixture("applist.xml"),
    )
    assert await client.get_app_list()


async def test_pair_client_custom_name(
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test that Sunshine stores the client under the given name."""
    result = await client.pair_client(client_identity, "Living room")
    assert result.client_uuid == NEW_CLIENT_UUID
    assert host.client_name == "Living room"
    assert host.queries[0]["devicename"].startswith("Living room ")


async def test_pair_client_new_client_not_found(
    client: SunshineClient,
    client_identity: ClientIdentity,
    server_identity: ServerIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test a pairing where the client list has no new client."""
    host.list_client = False
    result = await client.pair_client(client_identity)
    assert result == PairingResult(server_identity.certificate_pem, None)


@pytest.mark.parametrize(
    ("host_settings", "crypto_settings", "error"),
    [
        pytest.param(
            {"pin_override": "9999"}, {}, SunshinePairingWrongPinError, id="wrong_pin"
        ),
        pytest.param(
            {}, {"tamper_hash": True}, SunshinePairingWrongPinError, id="wrong_hash"
        ),
        pytest.param(
            {},
            {"tamper_signature": True},
            SunshinePairingNotGenuineError,
            id="bad_signature",
        ),
        pytest.param(
            {"accept_client": False}, {}, SunshinePairingError, id="client_rejected"
        ),
        pytest.param({"confirm": False}, {}, SunshinePairingError, id="not_confirmed"),
        pytest.param(
            {"corrupt_field": "plaincert"},
            {},
            SunshinePairingError,
            id="bad_plaincert",
        ),
        pytest.param(
            {"corrupt_field": "challengeresponse"},
            {},
            SunshinePairingError,
            id="bad_challengeresponse",
        ),
    ],
)
async def test_pair_client_handshake_fails(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
    host_settings: dict[str, Any],
    crypto_settings: dict[str, Any],
    error: type[SunshinePairingError],
) -> None:
    """Test that a failed handshake raises a pairing error."""
    for name, value in host_settings.items():
        setattr(host, name, value)
    for name, value in crypto_settings.items():
        setattr(host.crypto, name, value)
    with pytest.raises(error):
        await client.pair_client(client_identity)
    # Sunshine no longer waits for a PIN, so there is nothing to cancel.
    assert not responses.requests.get((METH_DELETE, URL(f"{WEB_UI_URL}/api/pin")))


@pytest.mark.parametrize(
    "version",
    [
        pytest.param("2026.906.222525", id="before_pin_result"),
        pytest.param("2025.628.4510", id="lizardbyte"),
        pytest.param("0.0.0-dev", id="not_numeric"),
    ],
)
async def test_pair_client_unsupported(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    version: str,
) -> None:
    """Test that old Sunshine versions raise an unsupported error."""
    register_web_ui(responses, version)
    with pytest.raises(SunshinePairingUnsupportedError, match=version):
        await client.pair_client(client_identity)


@pytest.mark.parametrize(
    ("body", "error"),
    [
        pytest.param(_xml(409), SunshinePairingInProgressError, id="in_progress"),
        pytest.param(_xml(503), SunshinePairingInProgressError, id="too_many"),
        pytest.param(_xml(408), SunshinePairingTimeoutError, id="expired"),
        pytest.param(_xml(400), SunshinePairingError, id="cancelled"),
        pytest.param("not xml", SunshinePairingError, id="invalid_xml"),
        pytest.param(_xml(plaincert="00"), SunshinePairingError, id="no_pin"),
    ],
)
async def test_pair_client_rejected(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    body: str,
    error: type[SunshinePairingError],
) -> None:
    """Test that Sunshine answers getservercert at once to reject it."""
    register_web_ui(responses)
    responses.get(f"{WEB_UI_URL}/api/clients/list", body=load_fixture("clients.json"))
    responses.get(PAIR_URL, body=body, content_type="text/xml")
    responses.get(f"{WEB_UI_URL}/api/pin", payload={"pairings": []}, repeat=True)
    with pytest.raises(error):
        await client.pair_client(client_identity)


async def test_pair_client_not_listed(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test a timeout when Sunshine does not list the request."""
    host.list_request = False
    client.pairing_timeout = 0.1
    with pytest.raises(SunshinePairingTimeoutError):
        await client.pair_client(client_identity)
    assert not responses.requests.get((METH_DELETE, URL(f"{WEB_UI_URL}/api/pin")))


async def test_pair_client_cancels_waiting_request(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test that a request that still waits for a PIN is cancelled."""
    host.accept_pin = False
    client.pairing_timeout = 0.1
    with pytest.raises(SunshinePairingTimeoutError):
        await client.pair_client(client_identity)
    responses.assert_called_with(
        f"{WEB_UI_URL}/api/pin", METH_DELETE, json={"pairing_id": PAIRING_ID}
    )


async def test_pair_client_cancel_fails(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test that a failed cancel does not hide the pairing error."""
    host.accept_pin = False
    client.pairing_timeout = 0.1
    responses.handlers.pop((f"{WEB_UI_URL}/api/pin", METH_DELETE))
    responses.delete(f"{WEB_UI_URL}/api/pin", payload={"status": False})
    with pytest.raises(SunshinePairingTimeoutError):
        await client.pair_client(client_identity)


async def test_pair_client_https_certificate_mismatch(
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test that an HTTPS server with another certificate is not genuine."""
    assert client.session is not None
    original_request = client.session.request

    def request(method: str, url: URL, **kwargs: Any) -> Any:
        if url.port == 47984:
            raise ClientConnectorCertificateError(
                MagicMock(), ssl.SSLCertVerificationError()
            )
        return original_request(method, url, **kwargs)

    with (
        patch.object(client.session, "request", side_effect=request),
        pytest.raises(SunshinePairingNotGenuineError),
    ):
        await client.pair_client(client_identity)
    assert host.client_name == "Home Assistant"


async def test_pair_client_https_connection_error(
    responses: aiointercept,
    client: SunshineClient,
    client_identity: ClientIdentity,
    host: FakeSunshineHost,
) -> None:
    """Test that other HTTPS errors raise a connection error."""
    responses.patterns_handler.pop((PAIR_HTTPS_URL, METH_GET))
    responses.get(PAIR_HTTPS_URL, exception=True)
    with pytest.raises(SunshineConnectionError):
        await client.pair_client(client_identity)
    assert host.client_name == "Home Assistant"


def _write_pem(path: Path, *pems: str) -> Path:
    path.write_text("".join(pems))
    return path


def _server_context(
    tmp_path: Path, presented: ServerIdentity, client_identity: ClientIdentity
) -> ssl.SSLContext:
    """Return a TLS server context that checks clients like Sunshine does."""
    path = tmp_path / "server.pem"
    path.write_text(presented.certificate_pem + presented.private_key_pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VerifyFlags.VERIFY_X509_PARTIAL_CHAIN
    context.load_verify_locations(cadata=client_identity.certificate_pem)
    return context


async def test_client_ssl_context(
    tmp_path: Path, client_identity: ClientIdentity, server_identity: ServerIdentity
) -> None:
    """Test that the TLS context connects to the pinned server with the client certificate."""
    peer_certificates: list[bytes] = []

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_certificates.append(
            writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        )
        await reader.read()
        writer.close()

    server = await asyncio.start_server(
        handle,
        "127.0.0.1",
        0,
        ssl=_server_context(tmp_path, server_identity, client_identity),
    )
    context = _client_ssl_context(client_identity, server_identity.certificate_pem)
    async with server:
        _, writer = await asyncio.open_connection(
            "127.0.0.1", server.sockets[0].getsockname()[1], ssl=context
        )
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.05)
    client_certificate = x509.load_pem_x509_certificate(
        client_identity.certificate_pem.encode()
    )
    assert peer_certificates == [
        client_certificate.public_bytes(serialization.Encoding.DER)
    ]


async def test_client_ssl_context_other_certificate(
    tmp_path: Path,
    client_identity: ClientIdentity,
    server_identity: ServerIdentity,
    ec_identity: ServerIdentity,
) -> None:
    """Test that the TLS context rejects a server with another certificate."""
    server = await asyncio.start_server(
        lambda _reader, writer: writer.close(),
        "127.0.0.1",
        0,
        ssl=_server_context(tmp_path, ec_identity, client_identity),
    )
    context = _client_ssl_context(client_identity, server_identity.certificate_pem)
    async with server:
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection(
                "127.0.0.1", server.sockets[0].getsockname()[1], ssl=context
            )


@pytest.mark.usefixtures("fixed_randomness")
async def test_pair_client_recorded(
    responses: aiointercept, client: SunshineClient
) -> None:
    """Test pairing and paired requests against a recorded real Sunshine.

    The recording is from Sunshine 2026.914.233613 on macOS, made with
    scripts/record_pairing.py and the fixed randomness of these tests. The
    host answers only the exact recorded requests.
    """
    identity = ClientIdentity(**loads(load_fixture("recorded_pairing/identity.json")))
    host = RecordedSunshineHost(loads(load_fixture("recorded_pairing/exchange.json")))
    host.register(responses)

    result = await client.pair_client(identity, "HA recording")

    assert result == PairingResult(
        **loads(load_fixture("recorded_pairing/pairing_result.json"))
    )
    # Over loopback, Sunshine sends the MAC address 00:00:00:00:00:00.
    assert await client.get_paired_server_info() == ServerInfo(
        unique_id="83EC6543-CA33-D40B-7019-0EEF9D93164E",
        hostname="gaming-pc",
        current_app_id=881448767,
        https_port=47984,
        is_sunshine=True,
        mac_address=None,
        paired=True,
    )
    assert await client.get_app_list() == [
        GameStreamApp(id=881448767, title="Desktop", hdr_supported=True),
        GameStreamApp(id=1093255277, title="Steam Big Picture", hdr_supported=True),
    ]
    assert host.unanswered == []
