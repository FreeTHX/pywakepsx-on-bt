"""Spoof strategy for Cypress Bluetooth adapters.

Cypress CYW series chips (CYW20703, CYW20704, CYW43012, …) use the same
``HCI_Write_BD_ADDR`` vendor command (opcode 0xFC01) as Broadcom. The parameter
is the new 6-byte address in little-endian order.  A standard Command Complete
event (0x0E) acknowledges the write.

Cypress firmware does not consistently support HCI Reset for address recovery;
if a reset command fails (times out), the address change should remain active
in the current socket connection, so we suppress the timeout error gracefully.

Cypress Bluetooth SIG manufacturer ID: 0x0131 (305 decimal).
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

_HCI_OPCODE_CYW_WRITE_BDADDR: int = 0xFC01


# --------------------------------------------------------------------------- #
# Packet builder                                                               #
# --------------------------------------------------------------------------- #


def _build_cypress_bdaddr_command(mac_le: bytes) -> bytes:
    """Build the HCI_Write_BD_ADDR vendor command for Cypress.

    Args:
        mac_le: 6 bytes, little-endian (least-significant byte first).

    Returns:
        Raw bytes of the complete HCI command packet (10 bytes total).

    """
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_CYW_WRITE_BDADDR, 6) + mac_le


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CypressSpoofStrategy:
    """Spoof strategy for Cypress CYW series Bluetooth adapters.

    Sends the ``HCI_Write_BD_ADDR`` vendor command (0xFC01) over raw HCI to
    program the new BDADDR, then attempts an HCI Reset. Reset support varies
    across firmware versions; if it fails (times out), the address change should
    still be active in the current socket connection.

    Attributes:
        timeout: Seconds to wait for each HCI response before raising.

    """

    timeout: float = field(default=3.0)

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac as the adapter BD_ADDR using the Cypress vendor command.

        Args:
            dev_index: Integer adapter index (e.g. 0 for hci0).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.
            AdapterAccessError: If HCI communication fails unexpectedly.

        """
        mac = normalize_mac(dsx_mac)
        mac_le = mac_to_bytes(mac, little_endian=True)

        _LOGGER.debug("hci%d: Cypress spoof: BDADDR → %s", dev_index, mac)

        cmd = _build_cypress_bdaddr_command(mac_le)
        reset = build_hci_reset()

        with open_hci_socket(dev_index, self.timeout) as sock:
            try:
                sock.send(cmd)
                status = wait_cmd_complete(sock, _HCI_OPCODE_CYW_WRITE_BDADDR)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"Cypress Write_BD_ADDR command failed on hci{dev_index} "
                        f"with status 0x{status:02X}"
                    )

                # Attempt reset; some Cypress firmware versions may not support it
                sock.send(reset)
                try:
                    wait_cmd_complete(sock, HCI_OPCODE_RESET)
                except TimeoutError:
                    _LOGGER.warning(
                        "hci%d: Cypress HCI Reset timed out — firmware limitation",
                        dev_index,
                    )

            except TimeoutError as err:
                raise AdapterAccessError(
                    f"Timeout waiting for Cypress response on hci{dev_index}"
                ) from err

        _LOGGER.debug("hci%d: Cypress spoof done — BDADDR %s active", dev_index, mac)
