"""HCI-based manufacturer detection for Bluetooth adapters.

Uses ``HCI_Read_Local_Version_Information`` (opcode 0x1001) to retrieve the
Bluetooth SIG assigned manufacturer ID from the controller itself.  This
approach only needs the raw HCI socket — already required for spoofing — and
avoids any dependency on sysfs or USB filesystem access.

Selected Bluetooth SIG company identifiers (non-exhaustive)::

    0x000A  Cambridge Silicon Radio (CSR) / Silicon Labs
    0x000F  Broadcom Corporation (BCM20702, BCM20703, …)
    0x0002  Intel Corporation
    0x000D  Texas Instruments Inc.
    0x005D  Realtek Semiconductor Corporation

Full list: https://www.bluetooth.com/specifications/assigned-numbers/
"""

from __future__ import annotations

import logging
import struct

from ._hci_io import _HCI_COMMAND, _HCI_EVENT, _HCI_EVENT_CMD_COMPLETE, open_hci_socket

_LOGGER = logging.getLogger(__name__)

# HCI_Read_Local_Version_Information (no parameters)
_HCI_OPCODE_READ_LOCAL_VERSION: int = 0x1001

# Short timeout — we only need one controller reply
_DETECT_TIMEOUT: float = 2.0


def read_hci_manufacturer(dev_index: int) -> int | None:
    """Return the Bluetooth SIG manufacturer ID of ``hci{dev_index}``.

    Sends an ``HCI_Read_Local_Version_Information`` command over a raw HCI socket
    and extracts the ``manufacturer_name`` field from the Command Complete reply.

    The HCI event layout for this command is::

        [type 1B][event_code 1B][param_len 1B]
        [num_pkts 1B][opcode 2B LE][status 1B]
        [hci_version 1B][hci_revision 2B LE]
        [lmp_version 1B][manufacturer_name 2B LE][lmp_subversion 2B LE]

    Args:
        dev_index: Integer index of the HCI adapter (e.g. 0 for hci0).

    Returns:
        Bluetooth SIG manufacturer ID as an integer, or ``None`` if the command
        fails or the socket cannot be opened.

    """
    cmd = struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_READ_LOCAL_VERSION, 0)
    try:
        with open_hci_socket(dev_index, _DETECT_TIMEOUT) as sock:
            sock.send(cmd)
            while True:
                data = sock.recv(256)
                if len(data) < 14:
                    continue
                if data[0] != _HCI_EVENT or data[1] != _HCI_EVENT_CMD_COMPLETE:
                    continue
                opcode = struct.unpack_from("<H", data, 4)[0]
                if opcode != _HCI_OPCODE_READ_LOCAL_VERSION:
                    continue
                status = data[6]
                if status != 0:
                    _LOGGER.warning(
                        "hci%d: HCI_Read_Local_Version failed (status=0x%02X)",
                        dev_index,
                        status,
                    )
                    return None
                manufacturer_id = struct.unpack_from("<H", data, 11)[0]
                return manufacturer_id
    except Exception as exc:  # noqa: BLE001
        _LOGGER.warning("hci%d: manufacturer detection failed (%s)", dev_index, exc)
        return None
