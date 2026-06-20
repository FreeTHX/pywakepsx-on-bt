"""Shared raw-HCI socket helpers used by spoof strategy implementations."""

from __future__ import annotations

import socket
import struct

from ..exceptions import (
    AdapterAccessError,
    RawHciPermissionError,
    WakeNotSupportedError,
)

# HCI packet and event type constants
_HCI_COMMAND: int = 0x01
_HCI_EVENT: int = 0x04
_HCI_EVENT_CMD_COMPLETE: int = 0x0E
HCI_OPCODE_RESET: int = 0x0C03


def open_hci_socket(dev_index: int, timeout: float) -> socket.socket:
    """Open and bind a raw HCI socket to the given adapter index.

    Args:
        dev_index: Integer adapter index (e.g. 0 for hci0).
        timeout: Socket receive timeout in seconds.

    Returns:
        Bound and timeout-configured :class:`socket.socket`.

    Raises:
        WakeNotSupportedError: If ``AF_BLUETOOTH`` is not available on this platform.
        RawHciPermissionError: If the process lacks permissions for raw HCI.
        AdapterAccessError: If the socket cannot be created or bound.

    """
    af_bluetooth = getattr(socket, "AF_BLUETOOTH", None)
    proto_hci = getattr(socket, "BTPROTO_HCI", None)

    if af_bluetooth is None or proto_hci is None:
        raise WakeNotSupportedError(
            "Raw Bluetooth sockets are not available on this platform"
        )

    try:
        sock = socket.socket(af_bluetooth, socket.SOCK_RAW, proto_hci)
    except PermissionError as err:
        raise RawHciPermissionError(
            "Insufficient permissions for raw HCI socket. "
            "Grant CAP_NET_RAW/CAP_NET_ADMIN or run with elevated privileges"
        ) from err
    except OSError as err:
        raise AdapterAccessError(f"Failed to open raw HCI socket: {err}") from err

    try:
        sock.bind((dev_index,))
        sock.settimeout(timeout)
    except PermissionError as err:
        sock.close()
        raise RawHciPermissionError(
            "Insufficient permissions while binding raw HCI socket to adapter"
        ) from err
    except OSError as err:
        sock.close()
        raise AdapterAccessError(
            f"Failed to bind to adapter index {dev_index}: {err}"
        ) from err

    # Set HCI_FILTER so the kernel delivers HCI event packets to this socket.
    # struct hci_filter userspace ABI: u32 type_mask, u32 event_mask[2],
    # u16 opcode, 2-byte pad.
    # Without this call the default type_mask is 0, which blocks all packets.
    # Note: event_mask is only 64 bits (codes 0-63); vendor events (code 0xFF) cannot be
    # represented and will be dropped by the kernel regardless of what we set here.
    sol_hci = getattr(socket, "SOL_HCI", 0)
    hci_filter_opt = getattr(socket, "HCI_FILTER", 2)
    event_pkt = getattr(socket, "HCI_EVENT_PKT", _HCI_EVENT)
    filt = struct.pack("<IIIH2x", 1 << event_pkt, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    try:
        sock.setsockopt(sol_hci, hci_filter_opt, filt)
    except OSError as err:
        sock.close()
        raise AdapterAccessError(
            f"Failed to configure HCI filter on hci{dev_index}: {err}"
        ) from err

    return sock


_HCI_OPCODE_READ_BD_ADDR: int = 0x1009


def read_bd_addr(dev_index: int, timeout: float = 3.0) -> str:
    """Read the current BD_ADDR from the adapter via HCI_Read_BD_ADDR (0x1009).

    Makes two attempts in total (one retry) with a short delay to handle the
    post-HCI-Reset reinitialization window that occurs after BD_ADDR spoofing
    strategies (Broadcom, Intel, CSR, Cypress) issue an HCI Reset.

    Args:
        dev_index: Integer adapter index (e.g. 0 for hci0).
        timeout: Socket receive timeout in seconds (per attempt).

    Returns:
        Colon-separated MAC string (uppercase), e.g. "AA:BB:CC:DD:EE:FF".

    Raises:
        AdapterAccessError: If the command fails or times out on all attempts.

    """
    import time

    last_err: AdapterAccessError | None = None
    for attempt in range(2):
        if attempt:
            time.sleep(0.5)
        try:
            cmd = struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_READ_BD_ADDR, 0)
            with open_hci_socket(dev_index, timeout) as sock:
                sock.send(cmd)
                while True:
                    try:
                        data = sock.recv(256)
                    except TimeoutError as err:
                        raise AdapterAccessError(
                            f"Timeout reading BD_ADDR from hci{dev_index}"
                        ) from err
                    if len(data) < 13:
                        continue
                    if data[0] != _HCI_EVENT or data[1] != _HCI_EVENT_CMD_COMPLETE:
                        continue
                    resp_opcode = struct.unpack_from("<H", data, 4)[0]
                    if resp_opcode != _HCI_OPCODE_READ_BD_ADDR:
                        continue
                    status = data[6]
                    if status != 0:
                        raise AdapterAccessError(  # noqa: TRY301
                            f"HCI_Read_BD_ADDR failed on hci{dev_index}:"
                            f" status 0x{status:02X}"
                        )
                    # bytes [7:13] = BD_ADDR, little-endian (LSB first in BT convention)
                    addr_le = data[7:13]
                    return ":".join(f"{b:02X}" for b in reversed(addr_le))
        except AdapterAccessError as err:
            last_err = err

    assert last_err is not None
    raise last_err


def wait_cmd_complete(sock: socket.socket, opcode: int) -> int:
    """Block until an HCI Command Complete event arrives for *opcode*.

    Silently discards unrelated HCI events (different type, different opcode).

    Args:
        sock: Bound raw HCI socket with a timeout already configured.
        opcode: 16-bit HCI command opcode to match.

    Returns:
        The status byte from the Command Complete event parameters (0 = success).

    Raises:
        socket.timeout: If no matching event arrives before the socket timeout.

    """
    while True:
        data = sock.recv(256)
        # Event packet: [HCI type 1B][event code 1B][length 1B][params...]
        # Command Complete params: [num_pkts 1B][opcode 2B LE][status 1B]
        if len(data) < 7:
            continue
        if data[0] != _HCI_EVENT or data[1] != _HCI_EVENT_CMD_COMPLETE:
            continue
        resp_opcode = struct.unpack_from("<H", data, 4)[0]
        if resp_opcode != opcode:
            continue
        return data[6]  # status byte


def build_hci_reset() -> bytes:
    """Return an HCI Reset command packet (no parameters)."""
    return struct.pack("<BHB", _HCI_COMMAND, HCI_OPCODE_RESET, 0)
