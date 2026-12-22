# aurora-control

One command for Aurora settings of this Mac:

    aurora-control notch on       use the whole screen, including beside the notch
    aurora-control notch off      keep the desktop below the notch
    aurora-control notch status

The change is immediate, without logging out, and is kept after a restart.
Macs without a notch say `This Mac has no notch.`

Exit codes: 0 done, 1 failed, 2 wrong arguments, 3 no notch, 4 no permission.

## How it works

- The kernel offers `/sys/class/drm/card*-eDP-*/notch`
  (`Documentation/ABI/testing/sysfs-class-drm-apple-notch`). `on` writes
  `shown` there, `off` writes `hidden`.
- Writing needs root. `aurora-control` starts `aurora-control-helper` through
  `pkexec`. The polkit action `org.aurorasilicon.control.notch` lets the person
  at the Mac do it without a password; over ssh an administrator password is
  needed. The action covers only `aurora-control-helper notch`, and the helper
  takes only `on` and `off`.
- The choice is saved in `/var/lib/aurora/control/notch`.
  `aurora-control-restore.service` applies it before the login screen. Without
  that file the service does not run. Delete the file to go back to the default
  at the next restart.
- Plasma Login hides the notch at every start, unless `on` is saved, so the panel
  is switched at most once at a start.

## Another setting

Add a function to `SETTINGS` in `aurora-control`, the privileged part to
`aurora-control-helper`, and a polkit action with its own `argv1`.
