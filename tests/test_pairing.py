"""Tests for the GameStream pairing cryptography."""

from __future__ import annotations

from datetime import timedelta
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from aiosunshine import (
    ClientIdentity,
    SunshinePairingError,
    SunshinePairingNotGenuineError,
    SunshinePairingWrongPinError,
)
from aiosunshine._pairing import (
    certificate_signature,
    client_pairing_secret,
    decrypt,
    derive_key,
    encrypt,
    encrypt_client_challenge,
    parse_challenge_response,
    server_challenge_response,
    sign,
    verify_pairing_secret,
    verify_signature,
)

from .fake_sunshine import SERVER_SECRET, FakeSunshine, ServerIdentity

PIN = "1234"
SALT = bytes(range(16))
CLIENT_CHALLENGE = bytes(range(16, 32))
CLIENT_SECRET = bytes(range(32, 48))


def _pair(server: FakeSunshine, client_identity: ClientIdentity, pin: str) -> bool:
    """Run phases 1 to 4 with the client functions."""
    key = derive_key(SALT, pin)
    server_certificate_pem = server.get_server_cert(
        SALT, client_identity.certificate_pem
    )
    challenge_response = parse_challenge_response(
        key,
        server.client_challenge(encrypt_client_challenge(key, CLIENT_CHALLENGE)),
    )
    pairing_secret = server.server_challenge_response(
        server_challenge_response(
            key,
            challenge_response.server_challenge,
            client_identity.certificate_pem,
            CLIENT_SECRET,
        )
    )
    verify_pairing_secret(
        pairing_secret,
        server_certificate_pem,
        CLIENT_CHALLENGE,
        challenge_response.server_hash,
    )
    return server.client_pairing_secret(
        client_pairing_secret(client_identity.private_key_pem, CLIENT_SECRET)
    )


def test_pairing(
    server_identity: ServerIdentity, client_identity: ClientIdentity
) -> None:
    """Test a full exchange with the fake server."""
    assert _pair(FakeSunshine(server_identity, PIN), client_identity, PIN)


@pytest.mark.parametrize(
    ("pin", "tamper_hash", "tamper_signature", "error"),
    [
        pytest.param(
            "9999", False, False, SunshinePairingWrongPinError, id="wrong_pin"
        ),
        pytest.param(PIN, True, False, SunshinePairingWrongPinError, id="wrong_hash"),
        pytest.param(
            PIN, False, True, SunshinePairingNotGenuineError, id="bad_signature"
        ),
    ],
)
def test_pairing_fails(
    server_identity: ServerIdentity,
    client_identity: ClientIdentity,
    pin: str,
    tamper_hash: bool,  # noqa: FBT001
    tamper_signature: bool,  # noqa: FBT001
    error: type[SunshinePairingError],
) -> None:
    """Test that the client rejects a server that fails a check."""
    server = FakeSunshine(
        server_identity,
        pin,
        tamper_hash=tamper_hash,
        tamper_signature=tamper_signature,
    )
    with pytest.raises(error):
        _pair(server, client_identity, PIN)


def test_derive_key() -> None:
    """Test that the key is the start of SHA-256 over the salt and the PIN."""
    assert derive_key(SALT, PIN) == hashlib.sha256(SALT + b"1234").digest()[:16]


def test_ecb() -> None:
    """Test AES-128-ECB with the NIST SP 800-38A F.1.1 vector."""
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    ciphertext = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")
    assert encrypt(key, plaintext) == ciphertext
    assert decrypt(key, ciphertext) == plaintext


def test_sign_and_verify(
    server_identity: ServerIdentity, client_identity: ClientIdentity
) -> None:
    """Test that only the matching certificate verifies a signature."""
    signature = sign(client_identity.private_key_pem, b"data")
    assert verify_signature(client_identity.certificate_pem, b"data", signature)
    assert not verify_signature(server_identity.certificate_pem, b"data", signature)


def test_challenge_response_too_short() -> None:
    """Test a challenge response without the server challenge."""
    with pytest.raises(SunshinePairingError, match="too short"):
        parse_challenge_response(derive_key(SALT, PIN), bytes(32))


def test_pairing_secret_too_short(server_identity: ServerIdentity) -> None:
    """Test a pairing secret without a signature."""
    with pytest.raises(SunshinePairingError, match="too short"):
        verify_pairing_secret(
            SERVER_SECRET, server_identity.certificate_pem, CLIENT_CHALLENGE, b""
        )


def test_invalid_certificate() -> None:
    """Test a server certificate that is not PEM."""
    with pytest.raises(SunshinePairingError, match="not valid PEM"):
        certificate_signature("not a certificate")


def test_non_rsa_keys(ec_identity: ServerIdentity) -> None:
    """Test that keys other than RSA are rejected."""
    with pytest.raises(SunshinePairingError, match="not an RSA key"):
        sign(ec_identity.private_key_pem, b"data")
    with pytest.raises(SunshinePairingError, match="not an RSA key"):
        verify_signature(ec_identity.certificate_pem, b"data", b"signature")


def test_generate_client_identity(client_identity: ClientIdentity) -> None:
    """Test the properties of a generated client identity."""
    certificate = x509.load_pem_x509_certificate(
        client_identity.certificate_pem.encode()
    )
    key = serialization.load_pem_private_key(
        client_identity.private_key_pem.encode(), None
    )
    assert isinstance(key, rsa.RSAPrivateKey)
    assert key.key_size == 2048
    assert key.public_key() == certificate.public_key()
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA GameStream Client")]
    )
    assert certificate.subject == name
    assert certificate.issuer == name
    certificate.verify_directly_issued_by(certificate)
    assert isinstance(certificate.signature_hash_algorithm, hashes.SHA256)
    assert certificate.not_valid_after_utc - certificate.not_valid_before_utc == (
        timedelta(days=365 * 20)
    )
    assert certificate.serial_number > 0
    assert len(client_identity.unique_id) == 16
    int(client_identity.unique_id, 16)
