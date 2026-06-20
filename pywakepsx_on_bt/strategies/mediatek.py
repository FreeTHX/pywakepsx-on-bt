"""Spoof strategy for MediaTek Bluetooth adapters.

MediaTek chips (MT7921, MT7922, MT7925) accept an HCI vendor command
(opcode 0xFC1A) that takes the new 6-byte address in little-endian order.
A standard Command Complete event (0x0E) acknowledges the write.

Source: drivers/bluetooth/btmtk.c, btmtk_set_bdaddr():
  skb = __hci_cmd_sync(hdev, 0xfc1a, 6, bdaddr, HCI_INIT_TIMEOUT);

The new address is active immediately after the command — no HCI Reset
is required.  Empirically confirmed on MT7921 (USB 0e8d:223c): the address
persists through a subsequent HCI Reset, so the write targets persistent
storage or a register that survives soft reset.

MediaTek Bluetooth SIG manufacturer ID: 0x0046 (70 decimal).
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field

from ..exceptions import AdapterAccessError, SpoofNotSupportedError
from ..mac import mac_to_bytes, normalize_mac
from ._hci_io import _HCI_COMMAND, open_hci_socket, wait_cmd_complete

_LOGGER = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# HCI constants                                                                #
# --------------------------------------------------------------------------- #

# Source: btmtk_set_bdaddr() in drivers/bluetooth/btmtk.c
_HCI_OPCODE_MTK_WRITE_BDADDR: int = 0xFC1A


# --------------------------------------------------------------------------- #
# Packet builder                                                               #
# --------------------------------------------------------------------------- #


def _build_mediatek_bdaddr_command(mac_le: bytes) -> bytes:
    """Build the MediaTek HCI vendor command for BD_ADDR write.

    Args:
        mac_le: 6 bytes, little-endian (least-significant byte first).

    Returns:
        Raw bytes of the complete HCI command packet (10 bytes total).

    """
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_MTK_WRITE_BDADDR, 6) + mac_le


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class MediaTekSpoofStrategy:
    """Spoof strategy for MediaTek Bluetooth adapters (MT7921, MT7922, MT7925).

    Sends the HCI vendor command 0xFC1A over raw HCI to program the new BDADDR.
    The address is active immediately — no HCI Reset is required or issued.

    Source: btmtk_set_bdaddr() in drivers/bluetooth/btmtk.c.
    Validated on MT7921 (USB 0e8d:223c, Kali Linux).

    Attributes:
        timeout: Seconds to wait for each HCI response before raising.

    """

    timeout: float = field(default=3.0)

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac as the adapter BD_ADDR using the MediaTek vendor command.

        Args:
            dev_index: Integer adapter index (e.g. 0 for hci0).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.
            AdapterAccessError: If HCI communication times out.

        """
        mac = normalize_mac(dsx_mac)
        mac_le = mac_to_bytes(mac, little_endian=True)

        _LOGGER.debug("hci%d: MediaTek spoof: BDADDR → %s", dev_index, mac)

        cmd = _build_mediatek_bdaddr_command(mac_le)

        with open_hci_socket(dev_index, self.timeout) as sock:
            try:
                sock.send(cmd)
                status = wait_cmd_complete(sock, _HCI_OPCODE_MTK_WRITE_BDADDR)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"MediaTek Write_BD_ADDR command failed on hci{dev_index} "
                        f"with status 0x{status:02X}"
                    )
            except TimeoutError as err:
                raise AdapterAccessError(
                    f"Timeout waiting for MediaTek response on hci{dev_index}"
                ) from err

        _LOGGER.debug("hci%d: MediaTek spoof done — BDADDR %s active", dev_index, mac)
