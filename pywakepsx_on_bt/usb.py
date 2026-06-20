"""Module for extracting PlayStation MAC addresses via USB."""

from __future__ import annotations

import contextlib
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

from .const import (
    CTRL_DUALSENSE,
    CTRL_DUALSENSE_EDGE,
    CTRL_DUALSHOCK3,
    CTRL_DUALSHOCK4,
    KEY_CTRL_TYPE,
    KEY_DSX_MAC,
    KEY_PSX_MAC,
    SUPPORTED_DEVICES,
    VENDOR_SONY,
)

_LOGGER = logging.getLogger(__name__)

_USB_TIMEOUT_MS: int = 3000


def _format_mac(raw_bytes: Sequence[int]) -> str:
    """Format a byte sequence as an uppercase MAC address."""
    return ":".join(f"{byte:02X}" for byte in raw_bytes)


def _has_min_length(data: Sequence[int], expected_len: int, report_name: str) -> bool:
    """Validate report length before slicing to avoid malformed reads."""
    if len(data) < expected_len:
        _LOGGER.warning(
            "USB report '%s' is shorter than expected: got %s bytes, need at least %s",
            report_name,
            len(data),
            expected_len,
        )
        return False
    return True


def _extract_one(dev, controller_type: str) -> dict[str, str] | None:
    """Extract MAC addresses from a single USB controller device."""
    import usb.core
    import usb.util

    kernel_driver_detached = False
    try:
        if dev.is_kernel_driver_active(0):
            try:
                dev.detach_kernel_driver(0)
                kernel_driver_detached = True
            except usb.core.USBError:
                _LOGGER.exception("Failed to detach kernel driver")
                return None
    except (NotImplementedError, usb.core.USBError):
        pass

    try:
        dsx_mac: str | None = None
        psx_mac: str | None = None

        if controller_type == CTRL_DUALSHOCK3:
            msg_ds = dev.ctrl_transfer(
                0xA1, 0x01, 0x03F2, 0, 17, timeout=_USB_TIMEOUT_MS
            )
            if not _has_min_length(msg_ds, 10, "dualshock3_controller"):
                return None
            dsx_mac = _format_mac(msg_ds[4:10])

            msg_host = dev.ctrl_transfer(
                0xA1, 0x01, 0x03F5, 0, 8, timeout=_USB_TIMEOUT_MS
            )
            if not _has_min_length(msg_host, 8, "dualshock3_host"):
                return None
            psx_mac = _format_mac(msg_host[2:8])

        elif controller_type == CTRL_DUALSHOCK4:
            msg = dev.ctrl_transfer(0xA1, 0x01, 0x0312, 0, 16, timeout=_USB_TIMEOUT_MS)
            if not _has_min_length(msg, 16, "dualshock4"):
                return None
            dsx_mac = _format_mac(msg[1:7][::-1])
            psx_mac = _format_mac(msg[10:16][::-1])

        elif controller_type in (CTRL_DUALSENSE, CTRL_DUALSENSE_EDGE):
            msg = dev.ctrl_transfer(0xA1, 0x01, 0x0309, 0, 20, timeout=_USB_TIMEOUT_MS)
            if not _has_min_length(msg, 20, "dualsense"):
                return None
            dsx_mac = _format_mac(msg[1:7][::-1])
            psx_mac = _format_mac(msg[10:16][::-1])

        if dsx_mac is not None and psx_mac is not None:
            return {
                KEY_DSX_MAC: dsx_mac,
                KEY_PSX_MAC: psx_mac,
                KEY_CTRL_TYPE: controller_type,
            }

    except usb.core.USBError:
        _LOGGER.exception("USB error while reading feature report")
        return None
    except Exception:
        _LOGGER.exception("Unexpected error while reading USB feature report")
        return None
    finally:
        usb.util.dispose_resources(dev)
        if kernel_driver_detached:
            with contextlib.suppress(NotImplementedError, usb.core.USBError):
                dev.attach_kernel_driver(0)

    return None


def extract_psx_bt_macs() -> list[dict[str, str]]:
    """Scan all supported controllers and return extracted MAC address sets.

    Returns an empty list if no compatible controller is found.
    Each entry contains KEY_PSX_MAC, KEY_DSX_MAC, and KEY_CTRL_TYPE.
    """
    try:
        import usb.core
    except ImportError:
        _LOGGER.warning("The 'pyusb' library is required: pip install pyusb")
        return []

    results: list[dict[str, str]] = []

    for pid, controller_type in SUPPORTED_DEVICES.items():
        found = usb.core.find(find_all=True, idVendor=VENDOR_SONY, idProduct=pid) or ()
        for dev in found:
            result = _extract_one(dev, controller_type)
            if result is not None:
                results.append(result)

    return results
