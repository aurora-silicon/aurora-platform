# Built-in trackpad click settings

Run `make -C trackpad install DESTDIR="$pkgdir"` to package the helper,
polkit action, udev rule and boot unit. Requires Python 3, pkexec, systemd
and the distro's existing host-feedback rule (64-aurora-trackpad-clicks).
Replace Fedora's original helper, action and replay rule together. The
paths, three preset commands and saved level remain compatible with
[fedora-aurora #730](https://github.com/aurora-silicon/fedora-aurora/pull/730).

Use `/usr/libexec/aurora-trackpad-click` directly for reads. For changes
invoke it through `/usr/bin/pkexec --disable-internal-agent` with one
literal argument. Only an active local user is authorized by default.
Reread on completion, including after cancellation. These settings affect
all users. Hide a control when its probe fails.

| Argument | Result |
| --- | --- |
| No arguments | Print the live click level. |
| `light`, `medium`, `firm` | Set the level immediately and save it on successful readback. |
| `--force` | Print the live and requested key names, separated by a space. Different names indicate a pending setting. |
| `force-none`, `force-info`, `force-f13` | Select no key, KEY_INFO (358) or KEY_F13 (183) for the next module load. |
| `--restore` | Replay a saved preset at boot and on HID add/bind. An absent preference leaves the driver alone. |

## Driver contract

[hid-magicmouse](https://github.com/aurora-silicon/linux/blob/ea572252d3dcb8ef51133d6767dc8fe75af589d4/drivers/hid/hid-magicmouse.c)
exports module-wide parameters under `/sys/module/hid_magicmouse/parameters`.
The helper requires a pressure pad with FF_HAPTIC, its sibling actuator,
host feedback (`haptic_press=Y`) and a recognized `haptic_click_level`
(0644, default medium). Older kernels and unsupported external Magic
Trackpads stay hidden. Reconnecting a device retains the module settings.
The helper never switches actuator ownership. Turning off `haptic_press`
returns feedback to firmware and release feedback has a minimum of one
pulse. There is no Silent Click control.

The driver registers `haptic_deep_keycode` (0444) at probe. This unsigned
short must be at most KEY_MAX (767) for an input device to be created.
Zero suppresses key reporting but preserves deep feedback. The default
Info key is used for preview by Aurora's patched Files. F13 can be bound
to a desktop shortcut. A zero `haptic_deep_threshold`, custom keycode or
built-in driver hides key selection. The helper never unloads input
drivers. Early-loading systems pick up changes when their initramfs is
next rebuilt with the new modprobe configuration. A reboot alone may
still use an older embedded setting.

Remove `/var/lib/aurora-trackpad/level` and the generated
`/etc/modprobe.d/90-aurora-trackpad.conf` to relinquish both preferences.
Regenerate any initramfs carrying that file and reboot to use driver
defaults. Package removal alone leaves these preferences on disk.

Run `python3 -m unittest discover -s tests -p test_trackpad.py` from the
repository root. The fixtures use temporary directories and synthetic
input capabilities.
