"""Public wake API for PlayStation Bluetooth wake-up flows."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from .hci import build_create_connection_packet
from .linux_hci import WakeResult, wake_psx_linux
from .mac import normalize_mac

if TYPE_CHECKING:
    from .spoof import SpoofStrategy


def build_wake_command(dsx_mac: str, psx_mac: str) -> bytes:
    """Build a validated raw HCI Create Connection packet for a PlayStation target.

    ``dsx_mac`` is validated but not embedded in the packet — the HCI
    Create Connection command only carries the target console address.
    Spoofing the adapter BD_ADDR to ``dsx_mac`` is a separate step handled
    by the spoof strategy before this packet is sent.

    Args:
        dsx_mac: Controller MAC address to spoof (validated, not in packet).
        psx_mac: Target PlayStation MAC address (embedded in the packet).

    Returns:
        Raw HCI command packet bytes ready to be sent over a raw HCI socket.

    Raises:
        MacFormatError: If either MAC address is not a valid colon-separated
            six-byte address.

    """
    normalize_mac(dsx_mac)
    return build_create_connection_packet(normalize_mac(psx_mac))


# Signature: (dsx_mac, psx_mac, *, adapter, timeout, spoof_strategy) -> WakeResult
WakeBackend = Callable[..., WakeResult]


def wake_psx(
    dsx_mac: str,
    psx_mac: str,
    *,
    adapter: str = "hci0",
    timeout: float = 6.0,
    spoof_strategy: SpoofStrategy | Callable[[int, str], None] | None = None,
    backend: WakeBackend | None = None,
    exclusive: bool = False,
) -> WakeResult:
    """Wake a PlayStation by issuing a raw HCI Create Connection command.

    Args:
        dsx_mac: Controller MAC address to spoof.
        psx_mac: Target PlayStation MAC address.
        adapter: Bluetooth adapter name (e.g., hci0).
        timeout: Maximum time in seconds to wait for HCI status event.
        spoof_strategy: Adapter-specific spoof strategy or callback.
        backend: Optional backend implementation. Defaults to Linux raw HCI backend.
        exclusive: Hold the adapter exclusively (HCI user channel) during the wake,
            so the kernel does not talk to the console under the spoofed identity.
            See :func:`wake_psx_linux`.

    Returns:
        WakeResult from the selected backend.

    Raises:
        MacFormatError: If either MAC address is not a valid colon-separated
            six-byte address.
        AdapterNameError: If ``adapter`` does not match the ``hciX`` format.
        WakeNotSupportedError: If the platform does not support raw HCI sockets.
        SpoofNotSupportedError: If the spoof strategy is unsupported or absent.
        AdapterAccessError: If the HCI socket cannot be opened, bound, or times out.

    """
    selected_backend = backend or wake_psx_linux
    extra: dict[str, bool] = {"exclusive": True} if exclusive else {}
    return selected_backend(
        dsx_mac=dsx_mac,
        psx_mac=psx_mac,
        adapter=adapter,
        timeout=timeout,
        spoof_strategy=spoof_strategy,
        **extra,
    )
