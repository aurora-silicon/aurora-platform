# aurora-control

One command for Aurora settings of this Mac:

    aurora-control notch on       use the whole screen, including beside the notch
    aurora-control notch off      keep the desktop below the notch
    aurora-control notch status

    aurora-control bottom on      use the whole screen, down into the rounded corners
    aurora-control bottom off     end the desktop just above them, in a straight line
    aurora-control bottom status

    aurora-control rectangle on      both off: a picture with four square corners
    aurora-control rectangle off     both on: the whole screen
    aurora-control rectangle status

    aurora-control privacy on              show when the camera or microphone is in use
    aurora-control privacy off             stop showing it; administrator and restart needed
    aurora-control privacy status
    aurora-control privacy style NAME      auto, dot or outline
    aurora-control privacy style list

Changes are kept after a restart. All but `privacy off` are immediate, without
logging out. Text consoles always stay below the notch, whatever the setting.
Without a desktop the command says so. Macs without a notch say `This Mac has no notch.`

Only the MacBook Pro with PROLED XDR display has rounded bottom corners. Hiding
them takes 54 rows of the screen, about 5 mm. `rectangle` works on every Mac
with a notch; where the bottom is square already, it changes only the notch.

Exit codes: 0 done, 1 failed, 2 wrong arguments, 3 this Mac does not have it,
4 no permission.

## How it works

- The kernel offers `/sys/class/drm/card*-eDP-*/notch`
  (`Documentation/ABI/testing/sysfs-class-drm-apple-notch`). `on` writes
  `shown` there, `off` writes `hidden`.
- `bottom` does the same with `bottom_corners` in that directory: the kernel makes
  the file only for a screen with rounded bottom corners, and starts with `shown`.
  `rectangle` writes both files and saves both choices, so `notch` and `bottom`
  can each be changed again afterwards.
- Writing needs root. `aurora-control` starts `aurora-control-helper` through
  `pkexec`. The polkit action `org.aurorasilicon.control.notch` lets the person
  at the Mac do it without a password; over ssh an administrator password is
  needed. The action covers only `aurora-control-helper notch`, and the helper
  takes only `on` and `off`. Every other setting has an action of its own.
- The choices are saved in `/var/lib/aurora/control/notch` and `bottom`.
  `aurora-control-restore.service` applies it before the login screen, and also
  on a system that starts without a desktop. Without
  a saved choice the service does not run. Delete the file to go back to the default
  at the next restart.
- The kernel's own console never uses the area beside the notch. Fedora's text
  consoles are kmscon, which takes the screen over like a desktop; Aurora's build
  leaves that area out by itself.
- Plasma Login hides the notch at every start, unless `on` is saved, so the panel
  is switched at most once at a start. It leaves the bottom corners alone;
  `Environment=AURORA_PLASMA_SQUARE_BOTTOM=1` in a drop-in for
  `plasmalogin.service` makes it hide them together with the notch.

## The privacy indicator

The kernel draws it (`Documentation/ABI/testing/sysfs-module-capture-privacy`).
`style` and `on` write its parameters and are applied again before the login
screen.

Aurora's kernels start with the indicator off, because desktops show an icon of
their own. After `privacy on` it is turned on again at every start. The kernel
then refuses the camera and the microphone while the screen is dark, because it
could not show the indicator.

A running kernel only lets its protection be raised, so that no program can hide
the indicator. `privacy off` keeps that rule: it asks for an administrator
password every time and sets the kernel option `capture_privacy.mode=0` for the
next start, with `grubby` on Fedora and with
`/etc/default/grub.d/60-aurora-control.cfg` on Arch, Omarchy, Debian and Ubuntu.
On NixOS, and wherever it does not know the way, it prints what to add. If a step
fails, it takes the option out again. `privacy on` removes the option. Only a
saved `off` leaves the indicator off at a start: with a damaged file it is on.
The helper runs once at a time and drops the limits of the calling program, so
that no program can spoil the saved choice or the boot files. A desktop
may still show an icon of its own while the indicator is off. Camera lights that
the hardware controls are never touched.

## Another setting

Add a function to `SETTINGS` in `aurora-control`, the privileged part to
`aurora-control-helper`, and a polkit action with its own `argv1`.
