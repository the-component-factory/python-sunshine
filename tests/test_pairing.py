"""Tests for the GameStream pairing cryptography."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID
import pytest

from aiosunshine import ClientIdentity, SunshinePairingError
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

PIN = "1234"
SALT = bytes(range(16))
CLIENT_CHALLENGE = bytes(range(16, 32))
CLIENT_SECRET = bytes(range(32, 48))
SERVER_SECRET = bytes(range(48, 64))
SERVER_CHALLENGE = bytes(range(64, 80))


@dataclass(frozen=True)
class ServerIdentity:
    """Certificate and key of the fake server."""

    certificate_pem: str
    private_key_pem: str


def _make_certificate(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, common_name: str
) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _private_key_pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


@pytest.fixture(name="server_identity", scope="session")
def server_identity_fixture() -> ServerIdentity:
    """Return the identity of the fake server, like Sunshine makes it."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ServerIdentity(
        _make_certificate(key, "Sunshine Gamestream Host"), _private_key_pem(key)
    )


@pytest.fixture(name="client_identity", scope="session")
def client_identity_fixture() -> ClientIdentity:
    """Return a generated client identity."""
    return ClientIdentity.generate()


@pytest.fixture(name="ec_identity", scope="session")
def ec_identity_fixture() -> ServerIdentity:
    """Return an identity with an EC key, which GameStream does not support."""
    key = ec.generate_private_key(ec.SECP256R1())
    return ServerIdentity(_make_certificate(key, "EC"), _private_key_pem(key))


@dataclass
class FakeSunshine:
    """The server side of pairing phases 1 to 4, as Sunshine does it.

    This uses cryptography directly and not the functions under test, so that
    the tests check the client against an independent implementation.
    """

    identity: ServerIdentity
    pin: str
    tamper_hash: bool = False
    tamper_signature: bool = False
    _key: bytes = b""
    _client_certificate: x509.Certificate | None = None
    _client_hash: bytes = field(default=b"", repr=False)

    def _cipher(self) -> Cipher[modes.ECB]:
        return Cipher(algorithms.AES128(self._key), modes.ECB())  # noqa: S305

    def _encrypt(self, data: bytes) -> bytes:
        encryptor = self._cipher().encryptor()
        return encryptor.update(data) + encryptor.finalize()

    def _decrypt(self, data: bytes) -> bytes:
        decryptor = self._cipher().decryptor()
        return decryptor.update(data) + decryptor.finalize()

    def get_server_cert(self, salt: bytes, client_certificate_pem: str) -> str:
        """Handle phase 1 and return the server certificate."""
        self._key = hashlib.sha256(salt + self.pin.encode()).digest()[:16]
        self._client_certificate = x509.load_pem_x509_certificate(
            client_certificate_pem.encode()
        )
        return self.identity.certificate_pem

    def client_challenge(self, encrypted_challenge: bytes) -> bytes:
        """Handle phase 2 and return the encrypted challenge response."""
        server_certificate = x509.load_pem_x509_certificate(
            self.identity.certificate_pem.encode()
        )
        server_hash = hashlib.sha256(
            self._decrypt(encrypted_challenge)
            + server_certificate.signature
            + SERVER_SECRET
        ).digest()
        if self.tamper_hash:
            server_hash = bytes([server_hash[0] ^ 1]) + server_hash[1:]
        return self._encrypt(server_hash + SERVER_CHALLENGE)

    def server_challenge_response(self, encrypted_response: bytes) -> bytes:
        """Handle phase 3 and return the pairing secret."""
        self._client_hash = self._decrypt(encrypted_response)
        key = serialization.load_pem_private_key(
            self.identity.private_key_pem.encode(), None
        )
        assert isinstance(key, rsa.RSAPrivateKey)
        signature = key.sign(SERVER_SECRET, padding.PKCS1v15(), hashes.SHA256())
        if self.tamper_signature:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        return SERVER_SECRET + signature

    def client_pairing_secret(self, pairing_secret: bytes) -> bool:
        """Handle phase 4 and return True if the client is paired."""
        assert self._client_certificate is not None
        secret, signature = pairing_secret[:16], pairing_secret[16:]
        expected_hash = hashlib.sha256(
            SERVER_CHALLENGE + self._client_certificate.signature + secret
        ).digest()
        public_key = self._client_certificate.public_key()
        assert isinstance(public_key, rsa.RSAPublicKey)
        public_key.verify(signature, secret, padding.PKCS1v15(), hashes.SHA256())
        return expected_hash == self._client_hash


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
    ("pin", "tamper_hash", "tamper_signature", "match"),
    [
        pytest.param("9999", False, False, "the PIN is probably wrong", id="wrong_pin"),
        pytest.param(PIN, True, False, "the PIN is probably wrong", id="wrong_hash"),
        pytest.param(
            PIN, False, True, "the server may not be genuine", id="bad_signature"
        ),
    ],
)
def test_pairing_fails(
    server_identity: ServerIdentity,
    client_identity: ClientIdentity,
    pin: str,
    tamper_hash: bool,  # noqa: FBT001
    tamper_signature: bool,  # noqa: FBT001
    match: str,
) -> None:
    """Test that the client rejects a server that fails a check."""
    server = FakeSunshine(
        server_identity,
        pin,
        tamper_hash=tamper_hash,
        tamper_signature=tamper_signature,
    )
    with pytest.raises(SunshinePairingError, match=match):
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
