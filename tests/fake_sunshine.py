"""A fake Sunshine for pairing tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

SERVER_SECRET = bytes(range(48, 64))
SERVER_CHALLENGE = bytes(range(64, 80))


@dataclass(frozen=True)
class ServerIdentity:
    """Certificate and key of the fake server."""

    certificate_pem: str
    private_key_pem: str


def make_certificate(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, common_name: str
) -> str:
    """Return a self-signed certificate without extensions, like Sunshine makes."""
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


def private_key_pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> str:
    """Return the key as unencrypted PKCS#8 PEM."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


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
