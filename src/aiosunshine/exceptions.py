"""Asynchronous Python client for Sunshine."""


class SunshineError(Exception):
    """Generic exception."""


class SunshineConnectionError(SunshineError):
    """Sunshine cannot be reached."""


class SunshineAuthenticationError(SunshineError):
    """The Web UI username or password is wrong."""


class SunshineAppChangedError(SunshineError):
    """The app list changed since get_apps. Call get_apps again."""


class SunshinePairingError(SunshineError):
    """Pairing failed, because the PIN is wrong or the server is not genuine."""


class SunshinePairingWrongPinError(SunshinePairingError):
    """The server did not use the PIN of the client.

    When the client enters the PIN itself, another person entered a different
    PIN in the Web UI, or a device between the client and Sunshine changed the
    exchange.
    """


class SunshinePairingNotGenuineError(SunshinePairingError):
    """The server does not own the certificate that it sent during pairing."""


class SunshinePairingInProgressError(SunshinePairingError):
    """Sunshine rejected a new pairing request.

    A request with the same unique ID still waits for a PIN, or too many
    requests wait for a PIN. Sunshine drops a waiting request after 5 minutes.
    """


class SunshinePairingTimeoutError(SunshinePairingError):
    """Pairing did not complete in time."""


class SunshinePairingUnsupportedError(SunshineError):
    """The Sunshine version is too old to pair a client without a person."""
