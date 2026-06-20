"""Spoof strategy abstractions for adapter-local controller MAC spoofing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from .exceptions import SpoofNotSupportedError

if TYPE_CHECKING:
    from collections.abc import Callable


class SpoofStrategy(Protocol):
    """Protocol for strategies that apply a local controller MAC spoof on an adapter."""

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Apply spoofing configuration on the selected adapter index."""


@dataclass(frozen=True)
class CallbackSpoofStrategy:
    """Adapter spoof strategy backed by a plain callback."""

    callback: Callable[[int, str], None]

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Apply spoofing by delegating to the callback."""
        self.callback(dev_index, dsx_mac)


class UnsupportedSpoofStrategy:
    """Strategy that always fails with a helpful unsupported error.

    Optionally stores device information to provide a more informative
    error message when the user attempts to use an unsupported adapter.
    """

    def __init__(
        self,
        dev_index: int | None = None,
        manufacturer_id: int | None = None,
    ) -> None:
        """Initialize with optional device context for better error messages.

        Args:
            dev_index: HCI adapter index (e.g., 0 for hci0). If provided,
                error message will include device name and suggestion.
            manufacturer_id: Bluetooth SIG manufacturer ID. If provided and
                matches a known manufacturer, message will be more specific.

        """
        self.dev_index = dev_index
        self.manufacturer_id = manufacturer_id

    def apply(self, dev_index: int, dsx_mac: str) -> None:
        """Raise an error indicating spoofing is not implemented."""
        if self.dev_index is not None:
            msg = f"hci{self.dev_index} does not support MAC spoofing"
            if self.manufacturer_id is not None:
                msg += f" (manufacturer ID 0x{self.manufacturer_id:04X})"
            msg += ". Call list_compatible_adapters() to see compatible devices."
            raise SpoofNotSupportedError(msg)

        raise SpoofNotSupportedError(
            "No concrete spoof strategy configured for this adapter. "
            "Call list_compatible_adapters() to see compatible devices."
        )


def normalize_spoof_strategy(
    strategy: SpoofStrategy | Callable[[int, str], None] | None,
) -> SpoofStrategy:
    """Normalise a strategy argument into a concrete :class:`SpoofStrategy`.

    Accepts three forms:

    - ``None`` — returns an :class:`UnsupportedSpoofStrategy` that raises on use.
    - A :class:`SpoofStrategy` instance (has a callable ``apply`` attribute) —
      returned as-is.
    - A plain callable ``(dev_index: int, mac: str) -> None`` — wrapped in a
      :class:`CallbackSpoofStrategy`.

    Args:
        strategy: A strategy instance, a callback, or ``None``.

    Returns:
        A ready-to-use :class:`SpoofStrategy` instance.

    """
    if strategy is None:
        return UnsupportedSpoofStrategy()

    if callable(getattr(strategy, "apply", None)):
        return strategy  # type: ignore[return-value]

    return CallbackSpoofStrategy(callback=strategy)
