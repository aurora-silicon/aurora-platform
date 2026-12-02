# HDMI-CEC on the built-in HDMI port

macOS (since 14.4) uses HDMI-CEC on the built-in HDMI port of Macs that have one: when the Mac starts or wakes it turns the TV on and switches the TV to the Mac's input, and when the Mac sleeps it puts the TV in standby. `aurora-cec` provides the same automatic power/input sync plus interactive TV power, input switch, and volume control. It is on by default and needs no setup.

It needs the kernel's CEC adapter for the display coprocessor (`CONFIG_DRM_APPLE_CEC`, aurora-silicon/linux#2230), which appears as `/dev/cecN`, and `cec-ctl` from v4l-utils.

## What it does

- `70-aurora-cec.rules` matches only `apple-dcp` CEC adapters, tags them with `uaccess` (so the local seat user can run `aurora-cec` and `cec-ctl` without root), and starts `aurora-cec@cecN.service`. Macs without an HDMI port, kernels without the adapter, and USB CEC dongles are left untouched.
- `aurora-cec watch cecN` (kept running by `aurora-cec@cecN.service`) claims a Playback logical address named after the Mac's model (`Mac mini`, `MacBook Pro`), then monitors kernel `CEC_EVENT_STATE_CHANGE` events via `cec-ctl --monitor`. Whenever the adapter transitions to a valid physical address and claimed logical address (at cold boot, after resume, on late HPD, or when a TV is plugged in later), it sends Image View On to the TV and broadcasts Active Source with the Mac's physical address. Transmit errors (`Tx, Not Acknowledged`, etc.) are detected from `cec-ctl`'s status output rather than its exit code.
- `aurora-cec-sleep.service` (enabled by a preset, part of `sleep.target`) runs `aurora-cec suspend` before the Mac sleeps: it asks which device is the active source and sends Standby to the TV, unless another device answers as the active source. It takes at most about 1 s and never blocks sleep. After resume it restarts `aurora-cec@*.service`.

For the automatic hooks (`watch`, `wake`, `suspend`), no adapter, no TV, or a TV that does not answer CEC logs nothing and exits 0. Each command that succeeds is logged in one line (`journalctl -u 'aurora-cec*'`).

## Interactive CLI

Because `/dev/cecN` is tagged `uaccess`, the local desktop user can run `aurora-cec` directly:

```
aurora-cec status        # adapter PA/LA, TV power status, audio target (LA 0 or 5)
aurora-cec wake          # turn TV on and switch input to this Mac
aurora-cec input         # switch TV input to this Mac (Active Source)
aurora-cec standby       # put TV in standby
aurora-cec volume-up     # volume up (Audio System LA 5 if System Audio Mode is on, else TV LA 0)
aurora-cec volume-down   # volume down
aurora-cec mute          # mute toggle
```

## Turning it off

`systemctl mask aurora-cec@cec0.service aurora-cec-sleep.service`. On NixOS, `aurora.cec.enable = false;`.

## Tools

`cec-ctl`, `cec-follower` and `cec-compliance` come from v4l-utils (on Fedora `cec-compliance` is in `v4l-utils-devel-tools`). Examples:

```
cec-ctl -d0 -S                 # adapter state and the devices on the bus
cec-ctl -d0 --to 0 --standby   # TV off
cec-ctl -d0 -M                 # watch CEC traffic
```

## Not done yet

The Mac does not yet answer the TV's requests beyond what the kernel answers itself (physical address, name, vendor, CEC version): Request Active Source, Give Device Power Status, Set Stream Path and remote control keys are not handled. Turning the TV on when the display wakes from idle blanking is up to the desktop and is not done here.

Run the checks with `python3 -m unittest tests.test_cec`. They use a stand-in `cec-ctl` and a fake sysfs; they do not need an adapter.
