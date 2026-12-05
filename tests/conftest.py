"""Asynchronous Python client for Sunshine."""

from collections.abc import AsyncGenerator

import aiohttp
from aiointercept import aiointercept
from cryptography.hazmat.primitives.asymmetric import ec, rsa
import pytest

from aiosunshine import ClientIdentity, SunshineClient
from syrupy import SnapshotAssertion

from .fake_sunshine import ServerIdentity, make_certificate, private_key_pem
from .syrupy import SunshineSnapshotExtension


@pytest.fixture(name="snapshot")
def snapshot_assertion(snapshot: SnapshotAssertion) -> SnapshotAssertion:
    """Return snapshot assertion fixture with the Sunshine extension."""
    return snapshot.use_extension(SunshineSnapshotExtension)


@pytest.fixture
async def client() -> AsyncGenerator[SunshineClient]:
    """Return a Sunshine client."""
    async with (
        aiohttp.ClientSession() as session,
        SunshineClient(
            "sunshine.local", "user", "pass", session=session
        ) as sunshine_client,
    ):
        yield sunshine_client


@pytest.fixture(name="responses")
async def aiointercept_fixture() -> AsyncGenerator[aiointercept]:
    """Return aiointercept fixture."""
    async with aiointercept(mock_external_urls=True) as mocked_responses:
        yield mocked_responses


@pytest.fixture(name="server_identity", scope="session")
def server_identity_fixture() -> ServerIdentity:
    """Return the identity of the fake server, like Sunshine makes it."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ServerIdentity(
        make_certificate(key, "Sunshine Gamestream Host"), private_key_pem(key)
    )


@pytest.fixture(name="client_identity", scope="session")
def client_identity_fixture() -> ClientIdentity:
    """Return a generated client identity."""
    return ClientIdentity.generate()


@pytest.fixture(name="ec_identity", scope="session")
def ec_identity_fixture() -> ServerIdentity:
    """Return an identity with an EC key, which GameStream does not support."""
    key = ec.generate_private_key(ec.SECP256R1())
    return ServerIdentity(make_certificate(key, "EC"), private_key_pem(key))
