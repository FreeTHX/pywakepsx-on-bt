"""Concrete spoof strategy implementations and auto-detection.

This module provides MAC address spoofing strategies for various Bluetooth chip
manufacturers (Broadcom, Intel, CSR, TI, Atheros, Qualcomm, Cypress). Each
strategy sends a vendor-specific HCI command to reprogram the controller's BD_ADDR
before issuing HCI wake commands.

**Quick Start:**

Auto-detect and list all compatible adapters::

    from pywakepsx_on_bt import list_compatible_adapters, detect_strategy

    # List adapters with their support ratings
    for adapter in list_compatible_adapters():
        print(f"{adapter.adapter}: {adapter.manufacturer_name} "
              f"(rating {adapter.support_rating}/4)")
        if adapter.compatible:
            print(f"  Strategy: {adapter.strategy_name}")

    # Manually detect and apply a strategy
    strategy = detect_strategy(dev_index=1)
    strategy.apply(dev_index=1, dsx_mac="AA:BB:CC:DD:EE:FF")

**Support Ratings:**

- ``4`` — Broadcom: Perfect, zero surprises across all firmware versions.
- ``3`` — Intel, Cypress: Validated. Intel: AX201 (PCIe), HCI Reset activates address.
  Cypress: CYW43438/43455 (RPi 3/4/5), Reset works reliably.
- ``3`` — CSR: Validated on CSR8510 A10. WARM_RESET may briefly disconnect USB,
  handled gracefully by software.
- ``1`` — TI, Atheros, Qualcomm: Opcode confirmed from kernel source, untested.
- ``0`` — Unsupported: No strategy available. Realtek (RTL8761B, RTL8822C, RTL8852A/B):
  no runtime HCI command — BD_ADDR is in firmware binary config (boot-time only).

See ``README.md`` in this directory for detailed support information and
implementation notes.

**Extending:**

Strategies are loaded lazily via :mod:`importlib`. To add support for a new
manufacturer, create a ``<vendor>.py`` file implementing the
:class:`~pywakepsx_on_bt.spoof.SpoofStrategy` protocol and register the manufacturer
ID in :data:`_VENDOR_MAP` and :data:`_MANUFACTURER_INFO` below.
"""

from __future__ import annotations

import importlib
import logging
import os
import socket
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..spoof import SpoofStrategy, UnsupportedSpoofStrategy
from ._detector import read_hci_manufacturer
from ._hci_io import read_bd_addr

_LOGGER = logging.getLogger(__name__)

if TYPE_CHECKING:
    # Imported only for type checking; not evaluated at runtime.
    from .broadcom import BroadcomSpoofStrategy
    from .csr import CsrSpoofStrategy
    from .cypress import CypressSpoofStrategy
    from .intel import IntelSpoofStrategy
    from .mediatek import MediaTekSpoofStrategy
    from .qualcomm_atheros import QualcommAtherosSpoofStrategy
    from .texas_instruments import TexasInstrumentsSpoofStrategy

# --------------------------------------------------------------------------- #
# Manufacturer info and ratings                                               #
# --------------------------------------------------------------------------- #

_MANUFACTURER_INFO: dict[int, tuple[str, int, str]] = {
    # (manufacturer_id): (friendly_name, support_rating, description)
    0x000F: ("Broadcom Corporation", 4, "Industry-standard, fully guaranteed."),
    0x0002: (
        "Intel Corporation",
        3,
        "Validated on AX201 (PCIe). HCI Reset activates the new address.",
    ),
    0x000A: (
        "CSR / Silicon Labs",
        3,
        "Validated on CSR8510 A10. WARM_RESET may briefly disconnect USB,"
        " handled gracefully.",
    ),
    0x000D: (
        "Texas Instruments WiLink",
        1,
        "Untested. Opcode 0xFC06 confirmed in bdaddr.c. Reset may timeout on some"
        " firmware.",
    ),
    0x0045: (
        "Atheros AR3011/AR3012",
        1,
        "Untested. Opcode 0xFC0B confirmed in btusb.c (btusb_set_bdaddr_ath3012).",
    ),
    0x00E0: (
        "Qualcomm QCA ROME",
        1,
        "Untested. QCA9377/QCA6174 (ROME gen), opcode 0xFC0B per btusb.c."
        " WCN6855+ not supported.",
    ),
    0x0131: (
        "Cypress CYW",
        3,
        "Validated on CYW43438/43455 (RPi 3/4/5). Reset works reliably.",
    ),
    0x0046: (
        "MediaTek Inc.",
        3,
        "Validated on MT7921 (USB 0e8d:223c). 0xFC1A activates address immediately,"
        " no HCI Reset needed.",
    ),
    0x005D: (
        "Realtek Semiconductor",
        0,
        "No runtime BD_ADDR command. Address stored in firmware binary config"
        " (boot-time only).",
    ),
}


# --------------------------------------------------------------------------- #
# Data structures                                                              #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AdapterInfo:
    """Information about a discovered HCI adapter."""

    adapter: str
    """HCI device name (e.g., "hci0", "hci1")."""

    manufacturer_id: int | None
    """Bluetooth SIG manufacturer ID, or ``None`` if undetectable."""

    manufacturer_name: str
    """Human-readable manufacturer or "Unknown"."""

    strategy_name: str | None
    """Strategy class name (e.g. ``BroadcomSpoofStrategy``), or ``None``
    if no strategy is available.
    """

    support_rating: int
    """Support rating from 0 (unsupported) to 4 (best-in-class)."""

    compatible: bool
    """Whether a spoof strategy is available for this adapter."""

    notes: str
    """Additional details about the adapter or strategy."""

    mac_address: str | None = None
    """BD_ADDR of the adapter (e.g. "AA:BB:CC:DD:EE:FF"), or ``None`` if unreadable."""

    @property
    def display_label(self) -> str:
        """Human-readable label for UI display, including rating stars."""
        stars = "⭐" * self.support_rating
        suffix = f" {stars}" if stars else ""
        return f"{self.adapter} ({self.manufacturer_name}{suffix})"


# --------------------------------------------------------------------------- #
# Registry                                                                     #
# --------------------------------------------------------------------------- #

# Maps Bluetooth SIG manufacturer ID -> (relative_module, class_name).
# Values are standardised chip-vendor identifiers returned by
# HCI_Read_Local_Version_Information, independent of the USB dongle OEM.
_VENDOR_MAP: dict[int, tuple[str, str]] = {
    # Cambridge Silicon Radio (CSR) / Silicon Labs — BT SIG ID 0x000A
    0x000A: (".csr", "CsrSpoofStrategy"),
    # Broadcom Corporation (BCM20702, BCM20703, BCM2045, …) — BT SIG ID 0x000F
    0x000F: (".broadcom", "BroadcomSpoofStrategy"),
    # Intel Corporation (USB dongles — btintel firmware path) — BT SIG ID 0x0002
    0x0002: (".intel", "IntelSpoofStrategy"),
    # Texas Instruments WiLink (CC256X family) — BT SIG ID 0x000D
    0x000D: (".texas_instruments", "TexasInstrumentsSpoofStrategy"),
    # Atheros Communications, Inc. (AR3011, AR3012) — BT SIG ID 0x0045
    0x0045: (".qualcomm_atheros", "QualcommAtherosSpoofStrategy"),
    # Qualcomm Inc. (QCA9377, QCA6174, QCA206X) — BT SIG ID 0x00E0
    0x00E0: (".qualcomm_atheros", "QualcommAtherosSpoofStrategy"),
    # Cypress Semiconductor (CYW series) — BT SIG ID 0x0131
    0x0131: (".cypress", "CypressSpoofStrategy"),
    # MediaTek Inc. (MT7921, MT7922, MT7925) — BT SIG ID 0x0046
    0x0046: (".mediatek", "MediaTekSpoofStrategy"),
}

# Exported strategy classes are loaded lazily to keep import side effects low.
_EXPORTED_STRATEGY_CLASSES: dict[str, str] = {
    "BroadcomSpoofStrategy": ".broadcom",
    "CsrSpoofStrategy": ".csr",
    "IntelSpoofStrategy": ".intel",
    "TexasInstrumentsSpoofStrategy": ".texas_instruments",
    "QualcommAtherosSpoofStrategy": ".qualcomm_atheros",
    "CypressSpoofStrategy": ".cypress",
    "MediaTekSpoofStrategy": ".mediatek",
}


def __getattr__(name: str):
    """Lazily resolve exported strategy classes at runtime.

    This keeps compatibility with imports such as:
    ``from ...strategies import BroadcomSpoofStrategy``
    without importing every backend module eagerly.
    """
    rel_module = _EXPORTED_STRATEGY_CLASSES.get(name)
    if rel_module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    module = importlib.import_module(rel_module, package=__name__)
    value = getattr(module, name)
    globals()[name] = value
    return value


# --------------------------------------------------------------------------- #
# Public API                                                                   #
# --------------------------------------------------------------------------- #


def detect_strategy(dev_index: int, **strategy_kwargs: object) -> SpoofStrategy:
    """Return the appropriate spoof strategy for ``hci{dev_index}``.

    Issues an ``HCI_Read_Local_Version_Information`` command to the adapter and
    maps the returned Bluetooth SIG manufacturer ID to a concrete strategy.
    The corresponding module is loaded lazily on first use.

    ``strategy_kwargs`` are forwarded to the strategy constructor when supported
    and silently ignored otherwise (e.g. ``use_transient=True`` is accepted by
    :class:`~pywakepsx_on_bt.strategies.csr.CsrSpoofStrategy`
    and ignored by all others).

    Args:
        dev_index: Integer adapter index (e.g. 0 for hci0).
        **strategy_kwargs: Optional keyword arguments forwarded to the strategy
            constructor. Silently ignored if the strategy does not accept them.

    Returns:
        A ready-to-use :class:`~pywakepsx_on_bt.spoof.SpoofStrategy` instance, or an
        :class:`~pywakepsx_on_bt.spoof.UnsupportedSpoofStrategy` when the manufacturer
        is unknown or the HCI command fails.

    """
    manufacturer = read_hci_manufacturer(dev_index)
    if manufacturer is not None:
        entry = _VENDOR_MAP.get(manufacturer)
        if entry is not None:
            rel_module, class_name = entry
            try:
                module = importlib.import_module(rel_module, package=__name__)
                cls = getattr(module, class_name)
                try:
                    return cls(**strategy_kwargs)
                except TypeError:
                    if strategy_kwargs:
                        _LOGGER.debug(
                            "%s does not accept kwargs %s — using default constructor",
                            class_name,
                            list(strategy_kwargs),
                        )
                    return cls()
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning(
                    "Failed to load strategy %s for hci%d: %s",
                    class_name,
                    dev_index,
                    exc,
                )
                return UnsupportedSpoofStrategy(
                    dev_index=dev_index, manufacturer_id=manufacturer
                )
        # Manufacturer known but not in registry
        return UnsupportedSpoofStrategy(
            dev_index=dev_index, manufacturer_id=manufacturer
        )

    # Manufacturer unknown
    return UnsupportedSpoofStrategy(dev_index=dev_index)


def _discover_hci_indices() -> list[int]:
    """Return sorted list of HCI adapter indices from sysfs."""
    try:
        names = os.listdir("/sys/class/bluetooth/")
    except OSError:
        return []
    return sorted(int(n[3:]) for n in names if n.startswith("hci") and n[3:].isdigit())


def list_compatible_adapters() -> list[AdapterInfo]:
    """List all HCI adapters and their support status.

    Reads adapter indices from ``/sys/class/bluetooth/`` (no guessing, handles
    non-contiguous numbering).  Each adapter is queried via
    HCI_Read_Local_Version_Information, mapped to a spoof strategy, and
    assigned a support rating.

    Returns:
        List of :class:`AdapterInfo`, or empty if nothing found.

    """
    result: list[AdapterInfo] = []

    if getattr(socket, "AF_BLUETOOTH", None) is None:
        return result

    for dev_index in _discover_hci_indices():
        adapter_name = f"hci{dev_index}"
        manufacturer_id = read_hci_manufacturer(dev_index)

        try:
            mac_address: str | None = read_bd_addr(dev_index)
        except Exception:  # noqa: BLE001
            mac_address = None

        if manufacturer_id is None:
            result.append(
                AdapterInfo(
                    adapter=adapter_name,
                    manufacturer_id=None,
                    manufacturer_name="Unknown",
                    strategy_name=None,
                    support_rating=0,
                    compatible=False,
                    notes="Could not read manufacturer ID via HCI.",
                    mac_address=mac_address,
                )
            )
            continue

        friendly_name, rating, description = _MANUFACTURER_INFO.get(
            manufacturer_id, ("Unknown Manufacturer", 0, "No strategy available.")
        )

        entry = _VENDOR_MAP.get(manufacturer_id)
        if entry is not None:
            rel_module, class_name = entry
            try:
                module = importlib.import_module(rel_module, package=__name__)
                cls = getattr(module, class_name)
                cls()  # Validate that the class is instantiable with no args.
                strategy_name = class_name
                compatible = True
            except Exception:  # noqa: BLE001
                strategy_name = None
                compatible = False
        else:
            strategy_name = None
            compatible = False

        result.append(
            AdapterInfo(
                adapter=adapter_name,
                manufacturer_id=manufacturer_id,
                manufacturer_name=friendly_name,
                strategy_name=strategy_name,
                support_rating=rating,
                compatible=compatible,
                notes=description,
                mac_address=mac_address,
            )
        )

    return result


__all__ = [
    "AdapterInfo",
    "BroadcomSpoofStrategy",
    "CsrSpoofStrategy",
    "CypressSpoofStrategy",
    "IntelSpoofStrategy",
    "MediaTekSpoofStrategy",
    "QualcommAtherosSpoofStrategy",
    "TexasInstrumentsSpoofStrategy",
    "detect_strategy",
    "list_compatible_adapters",
]
