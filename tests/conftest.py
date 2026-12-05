"""Asynchronous Python client for Sunshine."""

from collections.abc import AsyncGenerator

import aiohttp
from aiointercept import aiointercept
import pytest

from aiosunshine import SunshineClient
from syrupy import SnapshotAssertion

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
