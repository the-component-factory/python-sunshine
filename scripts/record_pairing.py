"""Pair once with a real Sunshine host and record every request and response.

The pairing uses the same fixed random values as tests/test_pair_client.py,
so test_pair_client_recorded can answer our requests with the recorded
responses.

Environment variables: SUNSHINE_HOST, SUNSHINE_USERNAME, SUNSHINE_PASSWORD.
Optional: SUNSHINE_PORT (GameStream port, default 47989).

Usage: uv run python scripts/record_pairing.py [OUTPUT_DIR] [--launch APP_ID]

To re-record tests/fixtures/recorded_pairing:

1. Run this script against a test host.
2. Unpair the "HA recording" client in the Sunshine Web UI. The recorded
   identity holds the private key of that client.
3. Replace private data that is not part of the pairing crypto, such as the
   hostname and the names and UUIDs of the other paired clients. Change them
   the same way in all responses.
4. Copy the files to tests/fixtures/recorded_pairing and update the expected
   values in test_pair_client_recorded.
"""

import asyncio
import base64
import dataclasses
import json
import os
from pathlib import Path
import sys
from typing import Any
from unittest.mock import patch

from aiosunshine import ClientIdentity, SunshineClient

DEVICE_SUFFIX = "3f9a1c2e"
PIN = 1234
SALT = bytes(range(16))
CLIENT_CHALLENGE = bytes(range(16, 32))
CLIENT_SECRET = bytes(range(32, 48))


def _body(raw: bytes) -> str:
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return "base64:" + base64.b64encode(raw).decode()


async def record(
    exchange: list[dict[str, Any]],
    results: dict[str, Any],
    launch_app_id: int | None,
) -> None:
    """Pair, read the paired data and add the requests to exchange."""
    gamestream_port = int(os.environ.get("SUNSHINE_PORT", "47989"))
    client = SunshineClient(
        host=os.environ["SUNSHINE_HOST"],
        username=os.environ["SUNSHINE_USERNAME"],
        password=os.environ["SUNSHINE_PASSWORD"],
        gamestream_port=gamestream_port,
        web_ui_port=gamestream_port + 1,
        pairing_timeout=60,
    )
    raw_request = client._raw_request  # noqa: SLF001 # pylint: disable=protected-access

    async def recording_request(
        method: str, url: Any, *args: Any, **kwargs: Any
    ) -> Any:
        json_body = args[0] if args else kwargs.get("json")
        status, raw = await raw_request(method, url, *args, **kwargs)
        exchange.append(
            {
                "method": method,
                "url": str(url),
                "json": json_body,
                "status": status,
                "body": _body(raw),
            }
        )
        return status, raw

    client._raw_request = recording_request  # type: ignore[method-assign] # noqa: SLF001 # pylint: disable=protected-access

    identity = await asyncio.get_running_loop().run_in_executor(
        None, ClientIdentity.generate
    )
    results["identity"] = dataclasses.asdict(identity)

    async with client:
        print("Pairing. Do not touch the Sunshine Web UI until it is done.")
        with patch("aiosunshine.sunshine.secrets") as mock_secrets:
            mock_secrets.token_hex.return_value = DEVICE_SUFFIX
            mock_secrets.randbelow.return_value = PIN
            mock_secrets.token_bytes.side_effect = [
                SALT,
                CLIENT_CHALLENGE,
                CLIENT_SECRET,
            ]
            result = await client.pair_client(identity, name="HA recording")
        print(f"Paired. Client UUID: {result.client_uuid}")
        results["pairing_result"] = dataclasses.asdict(result)

        info = await client.get_paired_server_info()
        print(f"MAC address: {info.mac_address}, paired: {info.paired}")
        apps = await client.get_app_list()
        for app in apps:
            print(f"App {app.id}: {app.title}")
        if launch_app_id is not None:
            await client.launch_app(launch_app_id)
            print(f"Launched app {launch_app_id}")


def main(output: Path, launch_app_id: int | None) -> None:
    """Record the pairing and write it, also when the pairing fails."""
    exchange: list[dict[str, Any]] = []
    results: dict[str, Any] = {}
    try:
        asyncio.run(record(exchange, results, launch_app_id))
    finally:
        output.mkdir(parents=True, exist_ok=True)
        for name, data in (results | {"exchange": exchange}).items():
            (output / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n")
        print(f"Wrote {len(exchange)} requests to {output}")


if __name__ == "__main__":
    argv = sys.argv[1:]
    app_id = None
    if "--launch" in argv:
        index = argv.index("--launch")
        app_id = int(argv[index + 1])
        del argv[index : index + 2]
    main(Path(argv[0] if argv else "recording"), app_id)
