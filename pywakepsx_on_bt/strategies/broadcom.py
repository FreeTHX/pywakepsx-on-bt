"""Spoof strategy for Broadcom BCM Bluetooth adapters.

Broadcom BCM chips implement a proprietary ``HCI_BCM_Write_BD_ADDR`` vendor
command (opcode 0xFC01) that accepts the new 6-byte address in little-endian
order.  The adapter acknowledges with a standard Command Complete event (0x0E).
An HCI Reset (0x0C03) is then issued so the new address is effective for all
subsequent HCI traffic.

Known USB vendor IDs that use this command (non-exhaustive):
  - 0x0A5C  Broadcom Corp
  - 0x13D3  IMC Networks (OEM Broadcom)
  - 0x04CA  Lite-On Technology (OEM Broadcom)
  - 0x0BB4  HTC Corp (OEM Broadcom)
  - 0x0489  Foxconn International (OEM Broadcom)
  - 0x105B  Foxconn (OEM Broadcom)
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

_HCI_OPCODE_BCM_WRITE_BDADDR: int = 0xFC01


# --------------------------------------------------------------------------- #
# Packet builder                                                               #
# --------------------------------------------------------------------------- #


def _build_broadcom_bdaddr_command(mac_le: bytes) -> bytes:
    """Build the HCI_BCM_Write_BD_ADDR vendor command.

    Args:
        mac_le: 6 bytes, little-endian (least-significant byte first).

    Returns:
        Raw bytes of the complete HCI command packet (10 bytes total).

    """
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_BCM_WRITE_BDADDR, 6) + mac_le


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class BroadcomSpoofStrategy:
    """Spoof strategy for Broadcom BCM Bluetooth adapters.

    Sends the proprietary ``HCI_BCM_Write_BD_ADDR`` vendor command (0xFC01)
    over raw HCI to program the new BDADDR, then resets the controller so the
    address is active for subsequent commands.

    Attributes:
        timeout: Seconds to wait for each HCI response before raising.

    """

    timeout: float = field(default=3.0)

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac as the adapter BD_ADDR using the Broadcom vendor command.

        Args:
            dev_index: Integer adapter index (e.g. 0 for hci0).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.
            AdapterAccessError: If HCI communication times out.

        """
        mac = normalize_mac(dsx_mac)
        mac_le = mac_to_bytes(mac, little_endian=True)

        _LOGGER.debug("hci%d: Broadcom spoof: BDADDR → %s", dev_index, mac)

        cmd = _build_broadcom_bdaddr_command(mac_le)
        reset = build_hci_reset()

        with open_hci_socket(dev_index, self.timeout) as sock:
            try:
                sock.send(cmd)
                status = wait_cmd_complete(sock, _HCI_OPCODE_BCM_WRITE_BDADDR)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"Broadcom Write_BD_ADDR command failed on hci{dev_index} "
                        f"with status 0x{status:02X}"
                    )
                sock.send(reset)
                wait_cmd_complete(sock, HCI_OPCODE_RESET)
            except TimeoutError as err:
                raise AdapterAccessError(
                    f"Timeout waiting for Broadcom response on hci{dev_index}"
                ) from err

        _LOGGER.debug("hci%d: Broadcom spoof done — BDADDR %s active", dev_index, mac)
