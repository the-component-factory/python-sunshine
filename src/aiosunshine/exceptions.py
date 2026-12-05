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
