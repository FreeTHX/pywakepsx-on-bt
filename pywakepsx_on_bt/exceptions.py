"""Custom exceptions for the pywakepsx_on_bt package."""


class PsxWakeBtError(Exception):
    """Base exception for pywakepsx_on_bt errors."""


class InvalidMacAddressError(PsxWakeBtError):
    """Raised when a MAC address is invalid or malformed."""


class WakeNotSupportedError(PsxWakeBtError):
    """Raised when the selected wake backend is not available."""


class AdapterNameError(PsxWakeBtError):
    """Raised when the provided Bluetooth adapter name is invalid."""


class AdapterAccessError(PsxWakeBtError):
    """Raised when the Bluetooth adapter cannot be accessed."""


class RawHciPermissionError(PsxWakeBtError):
    """Raised when process permissions are insufficient for raw HCI operations."""


class SpoofNotSupportedError(PsxWakeBtError):
    """Raised when no compatible spoof strategy is available for the adapter."""
