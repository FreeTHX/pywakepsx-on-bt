# Spoof Strategies for Bluetooth Adapters

This directory contains concrete MAC address spoofing implementations for various Bluetooth chip manufacturers. Each strategy sends a vendor-specific HCI command to reprogram the controller's BD_ADDR (Bluetooth device address) before issuing the wake command.

## Supported Chipsets

| Rating | Manufacturer | BT SIG ID | Chip Family | HCI Command | Status |
|--------|---|---|---|---|---|
| ⭐⭐⭐⭐ | **Broadcom** | `0x000F` | BCM20702, BCM20703, BCM2045 | `0xFC01` (6 B LE) | Validated — no surprises, reset guaranteed |
| ⭐⭐⭐ | **Intel** | `0x0002` | AX201, AX211 (PCIe integrated) | `0xFC31` (6 B LE) | Validated on AX201. HCI Reset required to activate address |
| ⭐⭐⭐ | **CSR / Silicon Labs** | `0x000A` | CSR8510, CSR8810, CSR8811 | `0xFC00` BCCMD SETREQ | Validated on CSR8510 A10. Transient or persistent write |
| ⭐⭐⭐ | **Cypress** | `0x0131` | CYW43438, CYW43455 (RPi 3/4/5) | `0xFC01` (6 B LE) | Validated on CYW43438/43455 (RPi HAOS) |
| ⭐⭐⭐ | **MediaTek** | `0x0046` | MT7921, MT7922, MT7925 | `0xFC1A` (6 B LE) | Validated on MT7921 (USB 0e8d:223c). No HCI Reset needed |
| ⭐ | **Texas Instruments** | `0x000D` | WiLink CC256X | `0xFC06` (6 B LE) | Untested on hardware. Opcode from `bdaddr.c`. Reset may timeout |
| ⭐ | **Atheros** | `0x0045` | AR3011, AR3012 | `0xFC0B` (10 B tagged) | Untested on hardware. Opcode from `btusb_set_bdaddr_ath3012` |
| ⭐ | **Qualcomm (ROME)** | `0x00E0` | QCA9377, QCA6174 | `0xFC0B` (10 B tagged) | Untested on hardware. ROME gen only — WCN6855+ not supported |
| ❌ | **Realtek** | `0x005D` | RTL8761B, RTL8822C, RTL8852A/B | N/A | BD_ADDR in firmware binary config — no runtime HCI command |

## Rating Scale

- **⭐⭐⭐⭐ (4)**: Validated across multiple firmware versions. Write and reset behaviour is fully predictable. Safe for automated/unattended deployments.

- **⭐⭐⭐ (3)**: Validated on at least one real device. Known limitations (e.g. required HCI Reset, USB briefly reconnecting on CSR) are understood and handled in the implementation.

- **⭐⭐ (2)**: Not currently assigned. Reserved for hardware confirmed functional but with unresolved edge cases.

- **⭐ (1)**: Opcode sourced from kernel or BlueZ reference code, not tested on physical hardware. May work, may not — do not use in unattended deployments.

- **❌ (0)**: Unsupported. The adapter cannot have its BD_ADDR changed at runtime via HCI.

## Auto-Detection

The library automatically detects your adapter's manufacturer via `HCI_Read_Local_Version_Information` (opcode `0x1001`) and selects the appropriate strategy:

```python
from pywakepsx_on_bt import list_compatible_adapters, detect_strategy

for adapter in list_compatible_adapters():
    print(f"{adapter.adapter}: {adapter.manufacturer_name} (rating {adapter.support_rating}/4)")
    if adapter.compatible:
        print(f"  Strategy: {adapter.strategy_name}")
    else:
        print(f"  Not supported: {adapter.notes}")
```

All adapters found in `/sys/class/bluetooth/` are returned. Filtering out adapters already managed by another application (e.g. the Home Assistant Bluetooth integration) is the caller's responsibility.

## Implementation Notes

### Address Write Safety

All strategies follow the same pattern:

1. Normalize and validate the MAC address (colon-separated, 48-bit)
2. Convert to little-endian bytes (all vendor commands use LE order)
3. Send the vendor HCI command over a raw socket
4. Wait for Command Complete event, check the status byte
5. Issue HCI Reset if required by the chipset to activate the new address

If the write fails, an exception is raised. If the reset times out (TI, Cypress), a WARNING is logged and the operation continues, since the address change may still be active within the current socket connection.

### Chipset-specific notes

**Broadcom** (`0xFC01`)
Shares the same opcode and parameter layout as Cypress. Reset via standard `HCI_Reset` (`0x0C03`) is guaranteed and confirmed. Address is active immediately after reset.

**Intel** (`0xFC31`)
Applies to PCIe-integrated controllers (AX201, AX211) under the `btintel` firmware path. HCI Reset is *required* after the write — without it the new address is not applied and the adapter continues advertising the original BD_ADDR. Confirmed on AX201.

**CSR / Silicon Labs** (`0xFC00` BCCMD)
The vendor command uses a 25-byte BCCMD frame (channel byte `0xC2` + 5-word header + 3-word PS-key metadata + 4-word BD_ADDR). Two write modes are available:
- *Transient* (`ps_store=0x0008` + `WARM_RESET`) — recommended for wake operations: writes to chip RAM only, reverts on USB power cycle, leaves flash untouched.
- *Persistent* (`ps_store=0x0000` + `COLD_RESET`) — writes to flash, survives power cycle. COLD_RESET briefly disconnects USB; handled automatically.

Kernel-imposed limitation: vendor events (`0xFF`) cannot be received on raw HCI sockets because `struct hci_filter.event_mask` is only 64 bits (event codes 0–63). Write success is assumed after timeout. Validated on CSR8510 A10 (USB dongle).

**Cypress** (`0xFC01`)
Cypress CYW chips (Broadcom-derived) use the same opcode as Broadcom. Validated on CYW43438 and CYW43455 (Raspberry Pi 3/4/5 integrated chip) running Home Assistant OS. HCI Reset works reliably; a WARNING is logged if it times out (firmware-dependent).

**MediaTek** (`0xFC1A`)
Source: `btmtk_set_bdaddr()` in `drivers/bluetooth/btmtk.c`. The new address is active immediately after the command — no HCI Reset is required or issued. Empirically confirmed on MT7921 (USB `0e8d:223c`): the address also persists through a subsequent HCI Reset, meaning the write targets persistent storage or a register that survives soft reset. Validated on Kali Linux.

**Texas Instruments** (`0xFC06`)
Opcode sourced from `bdaddr.c` (WiLink CC256X family). Reset is attempted; timeout is logged as WARNING and silently suppressed. **Not tested on hardware.**

**Atheros / Qualcomm ROME** (`0xFC0B`)
Both Atheros AR3011/AR3012 and Qualcomm ROME chips (QCA9377, QCA6174) share opcode `0xFC0B` and use a 10-byte tagged parameter frame (`0x01 0x01 0x00 0x06` tag header + 6-byte LE MAC). Payload layout confirmed from `btusb_set_bdaddr_ath3012` in the Linux kernel. **Not tested on hardware.**

Qualcomm WCN6855+ (Alder Lake, Raptor Lake integrated Wi-Fi 6E) uses a different opcode (`0xFC14`) and is not currently supported.

**Realtek** (no strategy)
RTL8761B, RTL8822C, RTL8852A/B and similar Realtek chips store their BD_ADDR in a firmware binary config blob loaded at boot time. There is no documented runtime HCI command to override it. These adapters cannot be used for BD_ADDR spoofing.

## Adding New Strategies

To support a new manufacturer:

1. Create `<vendor>.py` in this directory implementing the `SpoofStrategy` protocol:

   ```python
   from dataclasses import dataclass, field
   from ..spoof import SpoofStrategy

   @dataclass(frozen=True)
   class VendorSpoofStrategy:
       timeout: float = field(default=3.0)

       def apply(self, dev_index: int, dsx_mac: str) -> None:
           ...
   ```

2. Register the Bluetooth SIG manufacturer ID in `_MANUFACTURER_INFO` and `_VENDOR_MAP` in `__init__.py`:

   ```python
   # _MANUFACTURER_INFO
   0xABCD: ("Vendor Name", rating, "Short description."),

   # _VENDOR_MAP
   0xABCD: (".vendor", "VendorSpoofStrategy"),
   ```

3. The module is loaded lazily on first use via `importlib`.

## References

- **Bluetooth SIG Assigned Numbers**: https://www.bluetooth.com/specifications/assigned-numbers/
- **BlueZ bdaddr utility**: https://github.com/bluez/bluez/blob/master/tools/bdaddr.c
- **Linux btusb driver** (btusb_set_bdaddr_*): https://github.com/torvalds/linux/blob/master/drivers/bluetooth/btusb.c
- **HCI Specification**: Bluetooth Core Spec, Vol 4 Part E (Host Controller Interface)
