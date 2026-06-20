"""Constants for the pywakepsx_on_bt library."""

from __future__ import annotations

# USB Vendor ID for Sony Corporation
VENDOR_SONY: int = 0x054C

# USB Product IDs
PID_DUALSHOCK3: int = 0x0268
PID_DUALSHOCK4_V1: int = 0x05C4
PID_DUALSHOCK4_V2: int = 0x09CC
PID_DUALSENSE: int = 0x0CE6
PID_DUALSENSE_EDGE: int = 0x0DF2

# Controller String Identifiers
CTRL_DUALSHOCK3: str = "dualshock3"
CTRL_DUALSHOCK4: str = "dualshock4"
CTRL_DUALSENSE: str = "dualsense"
CTRL_DUALSENSE_EDGE: str = "dualsense_edge"

# Result Dictionary Keys
KEY_DSX_MAC: str = "dsx_mac"
KEY_PSX_MAC: str = "psx_mac"
KEY_CTRL_TYPE: str = "controller_type"

# Device Mapping Table
SUPPORTED_DEVICES: dict[int, str] = {
    PID_DUALSHOCK3: CTRL_DUALSHOCK3,
    PID_DUALSHOCK4_V1: CTRL_DUALSHOCK4,
    PID_DUALSHOCK4_V2: CTRL_DUALSHOCK4,
    PID_DUALSENSE: CTRL_DUALSENSE,
    PID_DUALSENSE_EDGE: CTRL_DUALSENSE_EDGE,
}
