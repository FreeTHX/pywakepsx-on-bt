"""Linux raw-HCI backend for PlayStation wake operations."""

from __future__ import annotations

import logging
import platform
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .exceptions import (
    AdapterNameError,
    WakeNotSupportedError,
)
from .hci import (
    HCI_EVENT_COMMAND_STATUS,
    HCI_SUCCESS_CODES,
    HCI_TIMEOUT_CODES,
    build_create_connection_packet,
    parse_hci_event,
    status_text,
)
from .mac import normalize_mac
from .spoof import SpoofStrategy, normalize_spoof_strategy
from .strategies._hci_io import open_hci_socket, read_bd_addr

if TYPE_CHECKING:
    from collections.abc import Callable

_LOGGER = logging.getLogger(__name__)

_ADAPTER_PATTERN = re.compile(r"^hci(\d+)$")


@dataclass(frozen=True)
class WakeResult:
    """Outcome of a wake attempt using a backend."""

    adapter: str
    status_code: int
    status_text: str
    command_packet: bytes

    @property
    def outcome(self) -> str:
        """Semantic result: ``success``, ``timeout``, or ``error``."""
        if self.status_code in HCI_SUCCESS_CODES:
            return "success"
        if self.status_code in HCI_TIMEOUT_CODES:
            return "timeout"
        return "error"


def _parse_adapter_index(adapter: str) -> int:
    """Parse adapter name (e.g., hci0) into an integer index."""
    match = _ADAPTER_PATTERN.fullmatch(adapter.strip())
    if not match:
        raise AdapterNameError(
            f"Invalid adapter '{adapter}'. Expected format: hciX (example: hci0)"
        )
    return int(match.group(1))


def wake_psx_linux(
    dsx_mac: str,
    psx_mac: str,
    *,
    adapter: str = "hci0",
    timeout: float = 6.0,
    spoof_strategy: SpoofStrategy | Callable[[int, str], None] | None = None,
) -> WakeResult:
    """Wake a PlayStation using Linux raw HCI commands.

    Args:
        dsx_mac: Controller MAC address to spoof.
        psx_mac: Target PlayStation MAC address.
        adapter: Bluetooth adapter name (e.g., hci0).
        timeout: Maximum time in seconds to wait for HCI status event.
        spoof_strategy: Adapter-specific spoof callback that applies dsx_mac.

    Returns:
        WakeResult describing the backend outcome.

    Raises:
        AdapterNameError: If the adapter name format is invalid.
        WakeNotSupportedError: If called on a non-Linux platform.
        SpoofNotSupportedError: If the spoof strategy is unsupported.
        AdapterAccessError: If the HCI socket cannot be opened or bound.
        TimeoutError: If the console does not respond within ``timeout`` seconds.

    """
    if platform.system() != "Linux":
        raise WakeNotSupportedError("Linux raw HCI backend is only supported on Linux")

    normalized_dsx = normalize_mac(dsx_mac)
    normalized_psx = normalize_mac(psx_mac)

    dev_index = _parse_adapter_index(adapter)

    strategy = normalize_spoof_strategy(spoof_strategy)

    command_packet = build_create_connection_packet(normalized_psx)
    original_mac = read_bd_addr(dev_index)
    _LOGGER.debug("hci%d: BD_ADDR before spoof: %s", dev_index, original_mac)

    # Not thread-safe for concurrent calls on the same adapter — the config flow
    # prevents two entries sharing an adapter, so this is not a concern in practice.
    spoof_applied = False
    try:
        strategy.apply(dev_index, normalized_dsx)
        spoof_applied = True
        with open_hci_socket(dev_index=dev_index, timeout=timeout) as sock:
            _LOGGER.debug(
                "hci%d: sending HCI Create Connection → %s", dev_index, normalized_psx
            )
            sock.send(command_packet)

            while True:
                raw = sock.recv(1024)
                parsed = parse_hci_event(raw)
                if parsed is None:
                    continue

                if parsed.event_code == HCI_EVENT_COMMAND_STATUS:
                    if parsed.status != 0:
                        # Command rejected immediately — no page will be sent
                        _LOGGER.debug(
                            "hci%d: Create Connection rejected (status=0x%02X)",
                            dev_index,
                            parsed.status,
                        )
                        return WakeResult(
                            adapter=adapter,
                            status_code=parsed.status,
                            status_text=status_text(parsed.status),
                            command_packet=command_packet,
                        )
                    # status 0x00: page accepted — awaiting Connection Complete.
                    _LOGGER.debug(
                        "hci%d: page accepted, waiting for Connection Complete",
                        dev_index,
                    )
                    continue

                # Connection Complete (0x03): page finished — safe to restore
                _LOGGER.debug(
                    "hci%d: Connection Complete — event=0x%02X status=0x%02X",
                    dev_index,
                    parsed.event_code,
                    parsed.status,
                )
                return WakeResult(
                    adapter=adapter,
                    status_code=parsed.status,
                    status_text=status_text(parsed.status),
                    command_packet=command_packet,
                )
    finally:
        if spoof_applied:
            _LOGGER.debug("hci%d: restoring BD_ADDR → %s", dev_index, original_mac)
            try:
                strategy.apply(dev_index, original_mac)
            except Exception:  # noqa: BLE001
                _LOGGER.warning(
                    "hci%d: failed to restore BD_ADDR to %s",
                    dev_index,
                    original_mac,
                    exc_info=True,
                )
