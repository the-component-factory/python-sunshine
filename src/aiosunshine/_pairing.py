"""Cryptography of the client side of GameStream pairing.

The functions are pure. The caller supplies all random bytes, so that tests
can repeat an exchange exactly. The order of a pairing is:

1. The client sends a random salt and its certificate. The server sends its
   certificate. Both sides derive the key from the salt and the PIN.
2. The client sends ``encrypt_client_challenge``. The server sends a
   challenge response, which ``parse_challenge_response`` reads.
3. The client sends ``server_challenge_response``. The server sends its
   pairing secret.
4. ``verify_pairing_secret`` checks the server. Then the client sends
   ``client_pairing_secret``.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .exceptions import (
    SunshinePairingError,
    SunshinePairingNotGenuineError,
    SunshinePairingWrongPinError,
)

SALT_LENGTH = 16
CHALLENGE_LENGTH = 16
SECRET_LENGTH = 16
_HASH_LENGTH = hashlib.sha256().digest_size


@dataclass(frozen=True)
class ChallengeResponse:
    """The decrypted challenge response of the server."""

    # SHA-256 of the client challenge, the server certificate signature and
    # the server secret. Only a server that knows the PIN can make it.
    server_hash: bytes
    server_challenge: bytes


def derive_key(salt: bytes, pin: str) -> bytes:
    """Derive the AES-128 key from the salt and the PIN."""
    return hashlib.sha256(salt + pin.encode()).digest()[:16]


def _ecb(key: bytes) -> Cipher[modes.ECB]:
    # The protocol requires AES-128-ECB without padding. All payloads are
    # whole blocks.
    return Cipher(algorithms.AES128(key), modes.ECB())  # noqa: S305 # NOSONAR


def encrypt(key: bytes, data: bytes) -> bytes:
    """Encrypt whole AES blocks with AES-128-ECB and no padding."""
    encryptor = _ecb(key).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def decrypt(key: bytes, data: bytes) -> bytes:
    """Decrypt whole AES blocks with AES-128-ECB and no padding."""
    decryptor = _ecb(key).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def _load_certificate(certificate_pem: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(certificate_pem.encode())
    except ValueError as err:
        msg = "The certificate is not valid PEM"
        raise SunshinePairingError(msg) from err


def certificate_signature(certificate_pem: str) -> bytes:
    """Return the raw signature value of a certificate."""
    return _load_certificate(certificate_pem).signature


def sign(private_key_pem: str, data: bytes) -> bytes:
    """Sign data with RSA PKCS#1 v1.5 and SHA-256."""
    key = serialization.load_pem_private_key(private_key_pem.encode(), None)
    if not isinstance(key, rsa.RSAPrivateKey):
        msg = "The private key is not an RSA key"
        raise SunshinePairingError(msg)
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def verify_signature(certificate_pem: str, data: bytes, signature: bytes) -> bool:
    """Return True if the certificate key made the RSA SHA-256 signature."""
    key = _load_certificate(certificate_pem).public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        msg = "The certificate key is not an RSA key"
        raise SunshinePairingError(msg)
    try:
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def encrypt_client_challenge(key: bytes, client_challenge: bytes) -> bytes:
    """Return the encrypted client challenge of phase 2."""
    return encrypt(key, client_challenge)


def parse_challenge_response(
    key: bytes, challenge_response: bytes
) -> ChallengeResponse:
    """Decrypt the challenge response that the server sends in phase 2."""
    decrypted = decrypt(key, challenge_response)
    if len(decrypted) < _HASH_LENGTH + CHALLENGE_LENGTH:
        msg = "The challenge response is too short"
        raise SunshinePairingError(msg)
    return ChallengeResponse(
        server_hash=decrypted[:_HASH_LENGTH],
        server_challenge=decrypted[_HASH_LENGTH : _HASH_LENGTH + CHALLENGE_LENGTH],
    )


def server_challenge_response(
    key: bytes,
    server_challenge: bytes,
    client_certificate_pem: str,
    client_secret: bytes,
) -> bytes:
    """Return the encrypted response to the server challenge of phase 3."""
    digest = hashlib.sha256(
        server_challenge + certificate_signature(client_certificate_pem) + client_secret
    ).digest()
    return encrypt(key, digest)


def verify_pairing_secret(
    pairing_secret: bytes,
    server_certificate_pem: str,
    client_challenge: bytes,
    server_hash: bytes,
) -> None:
    """Check the pairing secret that the server sends in phase 3.

    The signature proves that the server owns the key of its certificate.
    The hash proves that the server knows the PIN.
    """
    if len(pairing_secret) <= SECRET_LENGTH:
        msg = "The pairing secret is too short"
        raise SunshinePairingError(msg)
    server_secret = pairing_secret[:SECRET_LENGTH]
    if not verify_signature(
        server_certificate_pem, server_secret, pairing_secret[SECRET_LENGTH:]
    ):
        msg = "The server signature is not valid, the server may not be genuine"
        raise SunshinePairingNotGenuineError(msg)
    expected = hashlib.sha256(
        client_challenge + certificate_signature(server_certificate_pem) + server_secret
    ).digest()
    if not hmac.compare_digest(expected, server_hash):
        msg = "The server hash does not match, the PIN is probably wrong"
        raise SunshinePairingWrongPinError(msg)


def client_pairing_secret(client_private_key_pem: str, client_secret: bytes) -> bytes:
    """Return the client secret and its signature for phase 4."""
    return client_secret + sign(client_private_key_pem, client_secret)
