"""MAC address validation and conversion helpers."""

from __future__ import annotations

import re

from .exceptions import InvalidMacAddressError

_MAC_REGEX = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to uppercase colon-separated format.

    Args:
        mac: MAC address in the format XX:XX:XX:XX:XX:XX.

    Returns:
        Normalized MAC address string in uppercase.

    Raises:
        InvalidMacAddressError: If the MAC address format is invalid.

    """
    value = mac.strip()
    if not _MAC_REGEX.fullmatch(value):
        raise InvalidMacAddressError(
            f"Invalid MAC address '{mac}'. Expected format: XX:XX:XX:XX:XX:XX"
        )
    return value.upper()


def mac_to_bytes(mac: str, *, little_endian: bool = False) -> bytes:
    """Convert a MAC address string to bytes.

    Args:
        mac: MAC address in the format XX:XX:XX:XX:XX:XX.
        little_endian: Whether to return bytes in little-endian order.

    Returns:
        The 6-byte MAC address representation.

    """
    normalized = normalize_mac(mac)
    parts = bytes(int(part, 16) for part in normalized.split(":"))
    return parts[::-1] if little_endian else parts
