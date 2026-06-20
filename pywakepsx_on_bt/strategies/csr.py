"""Spoof strategy for CSR/Cambridge Silicon Radio Bluetooth adapters.

CSR chips expose a BCCMD (BC Command) channel over HCI vendor commands (opcode 0xFC00).
The BCCMD payload is prefixed with the CSR channel byte 0xC2.

Two write modes are supported (matching BlueZ tools/bdaddr.c):

  Persistent (apply):
    PSWRITE (varid 0x7003, ps_store=0x0000) → writes BD_ADDR to flash.
    BCCMD COLD_RESET (varid 0x4001) → chip reboots, reloads flash PS keys.
    USB pipe breaks during reset; an HCI Reset is sent after re-enumeration.
    Address survives USB power cycle.

  Transient (apply_transient):
    PSWRITE (varid 0x7003, ps_store=0x0008) → writes BD_ADDR to chip RAM PS store.
    BCCMD WARM_RESET (varid 0x4002) → chip reloads from RAM PS; USB stays alive.
    Address reverts to flash value on next USB power cycle — no permanent change.
    Preferred for wake operations.

Note: vendor events (0xFF) cannot be received via standard raw HCI sockets because
struct hci_filter.event_mask is only 64 bits (codes 0-63).  _wait_csr_response will
time out for vendor-only replies; the write is assumed to have succeeded.
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..exceptions import AdapterAccessError, SpoofNotSupportedError
from ..mac import mac_to_bytes, normalize_mac
from ._hci_io import (
    _HCI_COMMAND,
    _HCI_EVENT,
    _HCI_EVENT_CMD_COMPLETE,
    HCI_OPCODE_RESET,
    build_hci_reset,
    open_hci_socket,
    wait_cmd_complete,
)

if TYPE_CHECKING:
    import socket

_LOGGER = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# HCI constants                                                                #
# --------------------------------------------------------------------------- #
_HCI_EVENT_VENDOR: int = 0xFF

_HCI_OPCODE_CSR_VENDOR: int = 0xFC00

# --------------------------------------------------------------------------- #
# BCCMD constants                                                              #
# --------------------------------------------------------------------------- #

_BCCMD_CHANNEL: int = 0xC2  # CSR channel framing byte, prepended to every BCCMD payload
_BCCMD_SEQNO: int = 0x4711  # Initial sequence number (matches BlueZ bdaddr.c)

_BCCMD_SETREQ: int = 0x0002
_BCCMD_GETRESP: int = 0x0001
_BCCMD_SETRESP: int = 0x0003

# varid 0x7003 = PSWRITE: writes to persistent flash; reload triggered by COLD_RESET.
# varid 0x0001 = BDADDR direct: writes to chip RAM only; rejected by most firmware.
# varid 0x4001 = COLD_RESET: chip reloads all PS keys from flash (bdaddr.c default).
# varid 0x4002 = WARM_RESET: chip reloads from transient PS store (bdaddr.c -t mode).
_BCCMD_VARID_PSWRITE: int = 0x7003
_BCCMD_VARID_BDADDR: int = 0x0001
_BCCMD_VARID_COLD_RESET: int = 0x4001
_BCCMD_VARID_WARM_RESET: int = 0x4002
_BCCMD_PSKEY_BDADDR: int = 0x0001  # PS key index used inside PSWRITE meta section
_BCCMD_PS_STORE_PERSISTENT: int = 0x0000
_BCCMD_PS_STORE_TRANSIENT: int = 0x0008
_BCCMD_MSG_WORDS: int = 0x000C  # 12 words = 24 bytes (5 header + 3 meta + 4 payload)
# 9 words = 18 bytes (5 header + 4 payload) — shared by volatile write and reset.
_BCCMD_MSG_WORDS_VOLATILE: int = 0x0009
_BCCMD_PSKEY_PAYLOAD_WORDS: int = 0x0004  # 4 words = 8 bytes


# --------------------------------------------------------------------------- #
# Packet builders                                                              #
# --------------------------------------------------------------------------- #


def _build_csr_bdaddr_command(
    mac_bytes: bytes,
    seqno: int = _BCCMD_SEQNO,
    ps_store: int = _BCCMD_PS_STORE_PERSISTENT,
) -> bytes:
    """Build the HCI vendor command that writes BDADDR via BCCMD PSWRITE (varid 0x7003).

    The BCCMD payload is prefixed with 0xC2 (CSR channel byte).
    BD_ADDR is encoded in CSR PS key format (LAP/UAP/NAP layout, matching bdaddr.c):
      word 0: LAP_MSB, 0x00      — mac_bytes[3], 0x00
      word 1: LAP_LSB, LAP_mid   — mac_bytes[5], mac_bytes[4]
      word 2: UAP, 0x00          — mac_bytes[2], 0x00
      word 3: NAP_LSB, NAP_MSB   — mac_bytes[1], mac_bytes[0]

    Args:
        mac_bytes: 6 bytes, big-endian (most-significant byte first).
        seqno: BCCMD sequence number, reflected in the SETRESP reply.
        ps_store: PS store selector — 0x0000 = persistent flash, 0x0008 = transient RAM.

    Returns:
        Raw bytes of the complete HCI command packet.

    """
    # BCCMD header: type(2) + length(2) + seqno(2) + varid(2) + status(2) = 10 bytes
    bccmd_header = struct.pack(
        "<HHHHH",
        _BCCMD_SETREQ,
        _BCCMD_MSG_WORDS,
        seqno & 0xFFFF,
        _BCCMD_VARID_PSWRITE,
        0x0000,
    )
    # PS key metadata: key(2) + payload_words(2) + ps_store(2) = 6 bytes
    bccmd_meta = struct.pack(
        "<HHH",
        _BCCMD_PSKEY_BDADDR,
        _BCCMD_PSKEY_PAYLOAD_WORDS,
        ps_store,
    )
    # BD_ADDR in CSR PS key format (8 bytes = 4 words)
    bccmd_bdaddr = bytes(
        [
            mac_bytes[3],
            0x00,  # LAP MSB + pad
            mac_bytes[5],
            mac_bytes[4],  # LAP LSB, LAP mid
            mac_bytes[2],
            0x00,  # UAP + pad
            mac_bytes[1],
            mac_bytes[0],  # NAP LSB, NAP MSB
        ]
    )
    # Total BCCMD = 10 + 6 + 8 = 24 bytes = 12 words ✓
    bccmd = bccmd_header + bccmd_meta + bccmd_bdaddr

    # Prepend 0xC2 channel byte → 25 bytes total payload
    cp = bytes([_BCCMD_CHANNEL]) + bccmd
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_CSR_VENDOR, len(cp)) + cp


def _build_csr_bdaddr_command_volatile(
    mac_bytes: bytes, seqno: int = _BCCMD_SEQNO
) -> bytes:
    """Build the BCCMD BDADDR-direct command (varid 0x0001, chip RAM, volatile).

    Unlike PSWRITE (varid 0x7003), this targets chip RAM and takes effect without an
    HCI Reset. Whether the chip uses this for LMP operations is firmware-dependent.
    The change is NOT persistent: it reverts on USB power cycle or HCI Reset.

    Args:
        mac_bytes: 6 bytes, big-endian (most-significant byte first).
        seqno: BCCMD sequence number, reflected in the reply.

    Returns:
        Raw bytes of the complete HCI command packet (22 bytes total).

    """
    bccmd_header = struct.pack(
        "<HHHHH",
        _BCCMD_SETREQ,
        _BCCMD_MSG_WORDS_VOLATILE,
        seqno & 0xFFFF,
        _BCCMD_VARID_BDADDR,
        0x0000,
    )
    bccmd_bdaddr = bytes(
        [
            mac_bytes[3],
            0x00,  # LAP MSB + pad
            mac_bytes[5],
            mac_bytes[4],  # LAP LSB, LAP mid
            mac_bytes[2],
            0x00,  # UAP + pad
            mac_bytes[1],
            mac_bytes[0],  # NAP LSB, NAP MSB
        ]
    )
    cp = bytes([_BCCMD_CHANNEL]) + bccmd_header + bccmd_bdaddr
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_CSR_VENDOR, len(cp)) + cp


def _build_csr_bccmd_reset(warm: bool = False) -> bytes:
    """Build the HCI vendor command for a BCCMD chip reset (as used by bdaddr.c).

    COLD_RESET (varid 0x4001, warm=False): chip reloads all PS keys from flash.
      Used after a persistent PSWRITE — the new BD_ADDR becomes active.
    WARM_RESET (varid 0x4002, warm=True): chip reloads from transient PS store.
      Used after a transient PSWRITE (ps_store=0x0008) — no flash modification.

    The BCCMD payload is 18 bytes (9 words): 5-word header + 4 zero-value words.
    This matches the csr_reset_device() byte array in BlueZ tools/bdaddr.c.

    Returns:
        Raw bytes of the complete HCI command packet (22 bytes total).

    """
    varid = _BCCMD_VARID_WARM_RESET if warm else _BCCMD_VARID_COLD_RESET
    bccmd = (
        struct.pack(
            "<HHHHH",
            _BCCMD_SETREQ,
            _BCCMD_MSG_WORDS_VOLATILE,
            0x0000,  # seqno: 0 (matches bdaddr.c)
            varid,
            0x0000,  # status
        )
        + b"\x00" * 8
    )  # 4-word zero payload
    cp = bytes([_BCCMD_CHANNEL]) + bccmd
    return struct.pack("<BHB", _HCI_COMMAND, _HCI_OPCODE_CSR_VENDOR, len(cp)) + cp


# --------------------------------------------------------------------------- #
# Response reader                                                              #
# --------------------------------------------------------------------------- #


def _wait_csr_response(
    sock: socket.socket, seqno: int, varid: int = _BCCMD_VARID_PSWRITE
) -> int:
    """Wait for the BCCMD SETRESP vendor event or Command Complete and return status.

    Vendor event layout (raw socket bytes):
      [0x04][0xFF][param_len][0xC2][type:2][length:2][seqno:2][varid:2][status:2][...]

    The 0xC2 channel byte at data[3] is skipped; BCCMD fields start at data[4].

    Args:
        sock: Raw HCI socket with timeout already set.
        seqno: BCCMD sequence number used in the SETREQ; used to match the reply.
        varid: BCCMD varid to match in the response (default: PSWRITE 0x7003).

    Returns:
        BCCMD status word (0 = success) for vendor events, or HCI status byte for
        Command Complete.

    Raises:
        socket.timeout: If no matching event arrives before the socket timeout.

    """
    while True:
        data = sock.recv(256)

        if len(data) < 3 or data[0] != _HCI_EVENT:
            continue

        event_code = data[1]

        if event_code == _HCI_EVENT_VENDOR:
            # Minimum: 3 HCI header + 1 channel byte + 10 BCCMD header = 14 bytes
            if len(data) < 14 or data[3] != _BCCMD_CHANNEL:
                continue
            # BCCMD fields start at data[4] (after HCI header + 0xC2)
            bccmd_type = struct.unpack_from("<H", data, 4)[0]
            bccmd_seqno = struct.unpack_from("<H", data, 8)[0]
            bccmd_varid = struct.unpack_from("<H", data, 10)[0]
            bccmd_status = struct.unpack_from("<H", data, 12)[0]
            if (
                bccmd_type in (_BCCMD_GETRESP, _BCCMD_SETRESP)
                and bccmd_varid == varid
                and bccmd_seqno == seqno
            ):
                return bccmd_status

        elif event_code == _HCI_EVENT_CMD_COMPLETE and len(data) >= 7:
            # Fallback: some firmware wraps the vendor response in Command Complete
            resp_opcode = struct.unpack_from("<H", data, 4)[0]
            if resp_opcode == _HCI_OPCODE_CSR_VENDOR:
                return data[6]


# --------------------------------------------------------------------------- #
# Strategy                                                                     #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CsrSpoofStrategy:
    """Spoof strategy for CSR (Cambridge Silicon Radio) Bluetooth adapters.

    apply() is the public interface called by wake_psx_linux for both spoof and
    restore.  Its behaviour is controlled by use_transient (default True):

      use_transient=True  (default — recommended for wake):
        Writes the address to chip RAM only (flash never touched).
        On USB power cycle the chip automatically reloads the original flash
        address — a natural safety net even if the process is killed mid-wake.
        Validated on CSR8510 A10.  Firmware-dependent: ps_store=0x0008 and
        BCCMD WARM_RESET (0x4002) must be supported.

      use_transient=False  (dedicated-dongle mode):
        Writes the address permanently to flash (BCCMD COLD_RESET 0x4001).
        Matches bdaddr.c default; guaranteed on ALL CSR firmware.
        Use this when the dongle is reserved exclusively for PS5 wake and you
        want the correct address loaded from the very first USB enumeration,
        without any software intervention at each wake call.

    Other methods available for experimentation / future use:
      apply_transient()  — the transient implementation called by apply() above.
      apply_volatile()   — direct RAM write without reset; rejected on CSR8510 A10
                           modern firmware (status 0x0001); may work on older BC4/BC5.

    Attributes:
        use_transient: True = transient RAM write (default); False = persistent flash.
        timeout:       Seconds to wait for each BCCMD response.
        reboot_wait:   Seconds to wait after chip reset for USB re-enumeration.

    """

    use_transient: bool = field(default=True)
    timeout: float = field(default=3.0)
    reboot_wait: float = field(default=3.0)

    # use_transient=True (default): BD_ADDR written to RAM via WARM_RESET —
    #   recovers automatically on USB replug.
    # use_transient=False: written to flash via COLD_RESET — survives power cycles,
    #   but a crash leaves the wrong address until the next run.

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Spoof BD_ADDR — delegates to apply_transient() or _apply_persistent().

        Called by wake_psx_linux for both the initial spoof and the final restore.
        The active mode is controlled by self.use_transient.
        """
        if self.use_transient:
            self.apply_transient(dev_index, dsx_mac)
        else:
            self._apply_persistent(dev_index, dsx_mac)

    def _apply_persistent(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac permanently to flash via BCCMD PSWRITE + COLD_RESET.

        Matches bdaddr.c default sequence (no -t flag):
          1. BCCMD PSWRITE ps_store=0x0000 → address written to flash
          2. BCCMD COLD_RESET (varid 0x4001) → chip reboots, reloads from flash
          3. HCI Reset (0x0C03) via raw socket → kernel re-reads BD_ADDR from chip

        USB pipe breaks during COLD_RESET; this is expected and handled.
        Guaranteed to work on all CSR firmware.

        Raises:
            SpoofNotSupportedError: If PSWRITE is rejected.
            AdapterAccessError:     If HCI Reset times out after reboot.

        """
        mac = normalize_mac(dsx_mac)
        mac_bytes = mac_to_bytes(mac)

        pswrite = _build_csr_bdaddr_command(
            mac_bytes, ps_store=_BCCMD_PS_STORE_PERSISTENT
        )
        cold_reset = _build_csr_bccmd_reset(warm=False)

        _LOGGER.debug("CSR hci%d persistent spoof: BDADDR → %s", dev_index, mac)

        with open_hci_socket(dev_index, self.timeout) as sock:
            sock.send(pswrite)
            try:
                status = _wait_csr_response(sock, _BCCMD_SEQNO)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"CSR PSWRITE failed on hci{dev_index} (status 0x{status:04X})"
                    )
            except TimeoutError:
                # Vendor events (0xFF) are filtered by the kernel and cannot be received
                # via raw HCI sockets. PSWRITE result cannot be verified; proceeding
                # optimistically — COLD_RESET will reload from flash regardless.
                _LOGGER.debug(
                    "CSR hci%d: PSWRITE response not receivable via raw socket,"
                    " continuing",
                    dev_index,
                )

            try:
                sock.send(cold_reset)
                _wait_csr_response(sock, 0x0000, varid=_BCCMD_VARID_COLD_RESET)
            except (TimeoutError, BrokenPipeError, OSError):
                pass  # COLD_RESET disconnects USB — expected

        time.sleep(self.reboot_wait)

        try:
            with open_hci_socket(dev_index, timeout=3.0) as sock:
                sock.send(build_hci_reset())
                wait_cmd_complete(sock, HCI_OPCODE_RESET)
        except TimeoutError as err:
            raise AdapterAccessError(
                f"HCI Reset timed out on hci{dev_index} after COLD_RESET"
            ) from err
        time.sleep(0.5)
        _LOGGER.debug(
            "CSR hci%d: persistent spoof done — BDADDR %s active", dev_index, mac
        )

    def apply_transient(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac to chip RAM via BCCMD PSWRITE (ps_store=0x0008) + WARM_RESET.

        The USB connection stays alive — no pipe break, no re-enumeration wait.
        The address reverts to the flash value on USB power cycle.
        Preferred for wake operations: fast (~0.5s), leaves flash untouched.

        Args:
            dev_index: Integer adapter index (e.g. 1 for hci1).
            dsx_mac:   Controller MAC address to spoof.

        Raises:
            SpoofNotSupportedError: If the PSWRITE is rejected by the adapter.

        """
        mac = normalize_mac(dsx_mac)
        mac_bytes = mac_to_bytes(mac)

        pswrite = _build_csr_bdaddr_command(
            mac_bytes, ps_store=_BCCMD_PS_STORE_TRANSIENT
        )
        warm_reset = _build_csr_bccmd_reset(warm=True)

        _LOGGER.debug("CSR hci%d transient spoof: BDADDR → %s", dev_index, mac)

        with open_hci_socket(dev_index, self.timeout) as sock:
            sock.send(pswrite)
            try:
                status = _wait_csr_response(sock, _BCCMD_SEQNO)
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"CSR BDADDR write failed on hci{dev_index} (0x{status:04X})"
                    )
            except TimeoutError:
                pass  # vendor events (0xFF) cannot be received via raw HCI sockets

            usb_disconnected = False
            try:
                sock.send(warm_reset)
                _wait_csr_response(sock, 0x0000, varid=_BCCMD_VARID_WARM_RESET)
            except (TimeoutError, BrokenPipeError, OSError):
                usb_disconnected = True  # WARM_RESET may briefly disconnect USB.

        if usb_disconnected:
            time.sleep(self.reboot_wait)
            try:
                with open_hci_socket(dev_index, timeout=3.0) as sock:
                    sock.send(build_hci_reset())
                    wait_cmd_complete(sock, HCI_OPCODE_RESET)
            except TimeoutError as err:
                raise AdapterAccessError(
                    f"HCI Reset timed out on hci{dev_index} after WARM_RESET"
                ) from err

        _LOGGER.debug(
            "CSR hci%d: transient spoof done — BDADDR %s active (reverts on USB cycle)",
            dev_index,
            mac,
        )

    def apply_volatile(self, dev_index: int, dsx_mac: str) -> None:
        """Write dsx_mac directly to chip RAM (varid 0x0001) without HCI Reset.

        The address is NOT written to persistent flash and reverts automatically on
        USB power cycle or HCI Reset — no cleanup needed.  Whether the chip uses this
        value immediately as the LMP source address for HCI Create Connection is
        firmware-dependent; validate against your specific CSR dongle.

        Args:
            dev_index: Integer adapter index (e.g. 1 for hci1).
            dsx_mac: Controller MAC address to spoof (any case, colon-separated).

        Raises:
            SpoofNotSupportedError: If the adapter rejects the vendor command.

        """
        mac = normalize_mac(dsx_mac)
        mac_bytes = mac_to_bytes(mac)

        cmd = _build_csr_bdaddr_command_volatile(mac_bytes)

        _LOGGER.debug(
            "CSR hci%d volatile spoof: BDADDR → %s (no reset)", dev_index, mac
        )

        with open_hci_socket(dev_index, self.timeout) as sock:
            sock.send(cmd)
            try:
                status = _wait_csr_response(
                    sock, _BCCMD_SEQNO, varid=_BCCMD_VARID_BDADDR
                )
                if status != 0:
                    raise SpoofNotSupportedError(
                        f"CSR volatile BDADDR write failed on hci{dev_index} "
                        f"with status 0x{status:04X}"
                    )
            except TimeoutError:
                pass  # vendor events (0xFF) cannot be received via raw HCI sockets
