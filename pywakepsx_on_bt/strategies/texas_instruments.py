"""Spoof strategy for Texas Instruments Bluetooth adapters.

Texas Instruments WiLink chips (CC256X family) accept an ``HCI_Write_BD_ADDR``
vendor command (opcode 0xFC06) that takes the new 6-byte address in little-endian
order.  A standard Command Complete event (0x0E) acknowledges the write.

Texas Instruments firmware does not support recovery via HCI Reset in the traditional
sense; if a reset command fails (times out), the address change may still be active
in the current socket connection, so we suppress the timeout error gracefully.

Known USB vendor IDs using TI WiLink chips (non-exhaustive):
  - 0x0451  Texas Instruments Inc.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field

from ..exceptions import AdapterAccessError, SpoofNotSupportedError
from ..mac import mac_to_bytes, normalize_mac
from ._hci_io import (
    _HCI_COMMAND,
    HCI_OPCODE_RESET,
    build_hci_reset,
    open_hci_socket,
    wait_cmd_complete,
)

_LOGGER = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# HCI constants                                                                #
# --------------------------------------------------------------------------- #

_HCI_OPCODE_TI_WRITE_BDADDR: int = 0xFC06


# --------------------------------------------------------------------------- #
# Packet builder                                                               #
# --------------------------------------------------------------------------- #


def _build_ti_bdaddr_command(mac_le: bytes) -> bytes:
    """Build the HCI_Write_BD_ADDR vendor command for Texas Instruments.

    Args:
        mac_le: 6 bytes, little-endian (least-significant byte first).

    Returns:
        Raw bytes of the complete HCI command packet (10 bytes total).

    """
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_TI_WRITE_BDADDR, 6) + mac_le


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TexasInstrumentsSpoofStrategy:
    """Spoof strategy for Texas Instruments WiLink Bluetooth adapters.

    Sends the ``HCI_Write_BD_ADDR`` vendor command (0xFC06) over raw HCI to
    program the new BDADDR, then attempts an HCI Reset. Reset may fail silently
    on some firmware versions; the address change should still be active.

    Attributes:
        timeout: Seconds to wait for each HCI response before raising.

    """

    timeout: float = field(default=3.0)

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac as the adapter BD_ADDR using the TI vendor command.

        Args:
            dev_index: Integer adapter index (e.g. 0 for hci0).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.
            AdapterAccessError: If HCI communication fails unexpectedly.

        """
        mac = normalize_mac(dsx_mac)
        mac_le = mac_to_bytes(mac, little_endian=True)

        _LOGGER.debug("hci%d: Texas Instruments spoof: BDADDR → %s", dev_index, mac)

        cmd = _build_ti_bdaddr_command(mac_le)
        reset = build_hci_reset()

        with open_hci_socket(dev_index, self.timeout) as sock:
            try:
                sock.send(cmd)
                status = wait_cmd_complete(sock, _HCI_OPCODE_TI_WRITE_BDADDR)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"Texas Instruments Write_BD_ADDR failed on hci{dev_index} "
                        f"with status 0x{status:02X}"
                    )

                # Attempt reset; TI firmware may not support it, so we suppress timeout
                sock.send(reset)
                try:
                    wait_cmd_complete(sock, HCI_OPCODE_RESET)
                except TimeoutError:
                    _LOGGER.warning(
                        "hci%d: TI HCI Reset timed out — firmware limitation",
                        dev_index,
                    )

            except TimeoutError as err:
                raise AdapterAccessError(
                    f"Timeout waiting for Texas Instruments response on hci{dev_index}"
                ) from err

        _LOGGER.debug(
            "hci%d: Texas Instruments spoof done — BDADDR %s active", dev_index, mac
        )
