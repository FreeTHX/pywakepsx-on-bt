"""Spoof strategy for Qualcomm/Atheros Bluetooth adapters.

Atheros AR3011, AR3012 and Qualcomm QCA ROME (QCA9377, QCA6174) chips share
the same ``HCI_Write_BD_ADDR`` vendor command (opcode 0xFC0B).  The parameter
block is 10 bytes, as used by ``btusb_set_bdaddr_ath3012`` in the Linux kernel::

    [0x01][0x01][0x00][0x06][addr_LE 6B]

Source: ``drivers/bluetooth/btusb.c``, function ``btusb_set_bdaddr_ath3012``.
The controller replies with a standard Command Complete event (0x0E).  An HCI
Reset (0x0C03) follows to activate the new address.

Note: modern Qualcomm chips (WCN6855, WCN785x) share the same manufacturer ID
(0x00E0) but use a different opcode (0xFC14) with a 6-byte payload.  This
strategy targets ROME-generation chips only; WCN6855+ are not supported.

Bluetooth SIG manufacturer IDs covered:
  - 0x0045  Atheros Communications, Inc. (AR3011, AR3012)
  - 0x00E0  Qualcomm Inc. — QCA ROME generation (QCA9377, QCA6174)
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

_HCI_OPCODE_ATH_WRITE_BDADDR: int = 0xFC0B


# --------------------------------------------------------------------------- #
# Packet builder                                                               #
# --------------------------------------------------------------------------- #


def _build_ath_bdaddr_command(mac_le: bytes) -> bytes:
    """Build the HCI_Write_BD_ADDR vendor command for Atheros/QCA ROME.

    Parameter layout (10 bytes), per ``btusb_set_bdaddr_ath3012``::

        [0x01][0x01][0x00][0x06][addr_LE 6B]

    Args:
        mac_le: 6 bytes, little-endian (least-significant byte first).

    Returns:
        Raw bytes of the complete HCI command packet (14 bytes total).

    """
    params = struct.pack("<BBBB", 0x01, 0x01, 0x00, 0x06) + mac_le
    return (
        struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_ATH_WRITE_BDADDR, len(params))
        + params
    )


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class QualcommAtherosSpoofStrategy:
    """Spoof strategy for Atheros AR3011/AR3012 and Qualcomm QCA ROME adapters.

    Sends the ``HCI_Write_BD_ADDR`` vendor command (0xFC0B) with the 10-byte
    parameter block used by ``btusb_set_bdaddr_ath3012`` in the Linux kernel,
    then resets the controller.  Not compatible with modern Qualcomm chips
    (WCN6855+) which use a different opcode (0xFC14).

    Attributes:
        timeout: Seconds to wait for each HCI response before raising.

    """

    timeout: float = field(default=3.0)

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac as the adapter BD_ADDR using the Atheros vendor command.

        Args:
            dev_index: Integer adapter index (e.g. 0 for hci0).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.
            AdapterAccessError: If HCI communication times out.

        """
        mac = normalize_mac(dsx_mac)
        mac_le = mac_to_bytes(mac, little_endian=True)

        _LOGGER.debug("hci%d: Qualcomm/Atheros spoof: BDADDR → %s", dev_index, mac)

        cmd = _build_ath_bdaddr_command(mac_le)
        reset = build_hci_reset()

        with open_hci_socket(dev_index, self.timeout) as sock:
            try:
                sock.send(cmd)
                status = wait_cmd_complete(sock, _HCI_OPCODE_ATH_WRITE_BDADDR)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"Qualcomm/Atheros Write_BD_ADDR failed on hci{dev_index} "
                        f"with status 0x{status:02X}"
                    )
                sock.send(reset)
                wait_cmd_complete(sock, HCI_OPCODE_RESET)
            except TimeoutError as err:
                raise AdapterAccessError(
                    f"Timeout waiting for Qualcomm/Atheros response on hci{dev_index}"
                ) from err

        _LOGGER.debug(
            "hci%d: Qualcomm/Atheros spoof done — BDADDR %s active", dev_index, mac
        )
