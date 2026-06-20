"""pywakepsx_on_bt — PlayStation Bluetooth wake-up library."""

__version__ = "0.1.0"

from .exceptions import (
    AdapterAccessError,
    AdapterNameError,
    InvalidMacAddressError,
    PsxWakeBtError,
    RawHciPermissionError,
    SpoofNotSupportedError,
    WakeNotSupportedError,
)
from .hci import build_create_connection_packet
from .linux_hci import WakeResult, wake_psx_linux
from .spoof import CallbackSpoofStrategy, SpoofStrategy, UnsupportedSpoofStrategy
from .strategies import (
    AdapterInfo,
    BroadcomSpoofStrategy,
    CsrSpoofStrategy,
    CypressSpoofStrategy,
    IntelSpoofStrategy,
    MediaTekSpoofStrategy,
    QualcommAtherosSpoofStrategy,
    TexasInstrumentsSpoofStrategy,
    detect_strategy,
    list_compatible_adapters,
)
from .usb import extract_psx_bt_macs
from .wake import build_wake_command, wake_psx

__all__ = [
    "AdapterAccessError",
    "AdapterInfo",
    "AdapterNameError",
    "BroadcomSpoofStrategy",
    "CallbackSpoofStrategy",
    "CsrSpoofStrategy",
    "CypressSpoofStrategy",
    "IntelSpoofStrategy",
    "InvalidMacAddressError",
    "MediaTekSpoofStrategy",
    "PsxWakeBtError",
    "QualcommAtherosSpoofStrategy",
    "RawHciPermissionError",
    "SpoofNotSupportedError",
    "SpoofStrategy",
    "TexasInstrumentsSpoofStrategy",
    "UnsupportedSpoofStrategy",
    "WakeNotSupportedError",
    "WakeResult",
    "build_create_connection_packet",
    "build_wake_command",
    "detect_strategy",
    "extract_psx_bt_macs",
    "list_compatible_adapters",
    "wake_psx",
    "wake_psx_linux",
]
