"""HCI packet builders used for PlayStation wake over Bluetooth."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .mac import mac_to_bytes

# HCI Create Connection (vol. 2, part E, §7.1.5) fixed parameters
_HCI_CMD: int = 0x01
_CC_PARAM_LEN: int = 13
_CC_PACKET_TYPE: int = 0xCC18  # DM1|DH1|DM3|DH3|DM5|DH5
_CC_PAGE_SCAN_REP_MODE: int = 0x02  # R2
_CC_ALLOW_ROLE_SWITCH: int = 0x01

HCI_EVENT_PACKET = 0x04
HCI_EVENT_CONNECTION_COMPLETE = 0x03
HCI_EVENT_DISCONNECTION_COMPLETE = 0x05
HCI_EVENT_COMMAND_STATUS = 0x0F
HCI_OPCODE_CREATE_CONNECTION = 0x0405
HCI_OPCODE_DISCONNECT = 0x0406

# Reason sent with HCI Disconnect: "Remote User Terminated Connection".
HCI_DISCONNECT_REASON_USER_TERMINATED: int = 0x13

CONNECTION_STATUS_TEXT: dict[int, str] = {
    0x00: "Success",
    0x01: "Unknown HCI Command",
    0x03: "Hardware Failure",
    0x04: "Page Timeout",
    0x0C: "Command Disallowed",
    0x10: "Connection Accept Timeout Exceeded",
    0x13: "Remote User Terminated Connection",
    0x16: "Connection Terminated By Local Host",
}

# Codes indicating the console responded — wake is considered successful.
# 0x13: PS woke up and immediately terminated the connection (normal behaviour).
# 0x16: local host closed the connection after receiving confirmation.
HCI_SUCCESS_CODES: frozenset[int] = frozenset({0x00, 0x13, 0x16})

# Codes indicating the console did not respond within the page timeout window.
HCI_TIMEOUT_CODES: frozenset[int] = frozenset({0x04, 0x10})


@dataclass(frozen=True)
class HciEvent:
    """Parsed HCI event payload."""

    event_code: int
    status: int
    raw: bytes


def build_create_connection_packet(psx_mac: str) -> bytes:
    """Build a raw HCI Create Connection packet for the target PlayStation.

    Args:
        psx_mac: Target PlayStation MAC address.

    Returns:
        Raw HCI command packet bytes.

    """
    target_mac_le = mac_to_bytes(psx_mac, little_endian=True)
    return (
        struct.pack("<BHB", _HCI_CMD, HCI_OPCODE_CREATE_CONNECTION, _CC_PARAM_LEN)
        + target_mac_le
        # 0x00 = reserved byte; 0x0000 = clock_offset with clock_offset_valid=0
        # (full page scan, no clock hint).
        + struct.pack(
            "<HBBHB",
            _CC_PACKET_TYPE,
            _CC_PAGE_SCAN_REP_MODE,
            0x00,
            0x0000,
            _CC_ALLOW_ROLE_SWITCH,
        )
    )


def build_disconnect_packet(
    handle: int, reason: int = HCI_DISCONNECT_REASON_USER_TERMINATED
) -> bytes:
    """Build a raw HCI Disconnect packet (vol. 4, part E, §7.1.6).

    Args:
        handle: ACL connection handle returned in the Connection Complete event.
        reason: Disconnect reason sent to the remote device.

    Returns:
        Raw HCI command packet bytes.

    """
    return struct.pack(
        "<BHBHB", _HCI_CMD, HCI_OPCODE_DISCONNECT, 3, handle & 0x0FFF, reason
    )


def connection_handle(event: HciEvent) -> int | None:
    """Return the ACL handle carried by a Connection/Disconnection Complete event."""
    if event.event_code in (
        HCI_EVENT_CONNECTION_COMPLETE,
        HCI_EVENT_DISCONNECTION_COMPLETE,
    ) and len(event.raw) >= 6:
        return struct.unpack_from("<H", event.raw, 4)[0] & 0x0FFF
    return None


def parse_hci_event(raw: bytes) -> HciEvent | None:
    """Parse a raw HCI event packet into an :class:`HciEvent`.

    Handles the event codes relevant to a wake sequence:

    - ``0x03`` Connection Complete: returned when the page attempt finishes.
    - ``0x05`` Disconnection Complete: returned when the ACL link is closed.
    - ``0x0F`` Command Status: returned only when the opcode matches
      :data:`HCI_OPCODE_CREATE_CONNECTION` (immediate rejection by the
      controller).

    All other packets (wrong type, unhandled event code, insufficient length)
    return ``None`` and should be silently discarded by the caller.

    Args:
        raw: Complete HCI packet bytes as received from the socket.

    Returns:
        Parsed :class:`HciEvent`, or ``None`` if the packet is not relevant.

    """
    if len(raw) < 3 or raw[0] != HCI_EVENT_PACKET:
        return None

    event_code = raw[1]

    # Connection Complete Event.
    if event_code == HCI_EVENT_CONNECTION_COMPLETE and len(raw) >= 14:
        return HciEvent(event_code=event_code, status=raw[3], raw=raw)

    # Disconnection Complete Event: status, handle (2), reason.
    if event_code == HCI_EVENT_DISCONNECTION_COMPLETE and len(raw) >= 7:
        return HciEvent(event_code=event_code, status=raw[3], raw=raw)

    # Command Status Event: status at byte 3, opcode at bytes 5-6.
    if event_code == HCI_EVENT_COMMAND_STATUS and len(raw) >= 7:
        opcode = raw[5] | (raw[6] << 8)
        if opcode == HCI_OPCODE_CREATE_CONNECTION:
            return HciEvent(event_code=event_code, status=raw[3], raw=raw)

    return None


def status_text(code: int) -> str:
    """Return a human-readable status text for a Bluetooth status code."""
    return CONNECTION_STATUS_TEXT.get(code, f"Unknown status 0x{code:02X}")
