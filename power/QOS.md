# Adaptive QoS placement (`aurora-qos`)

`aurora-qos` implements Step 5 of [`DESIGN.md`](DESIGN.md): macOS-style
QoS-driven placement and foreground responsiveness on Apple silicon Macs
(M1 through M5), using Linux's utilization clamping (`uclamp`), cgroup v2
weights, and work-conserving scheduling hints.

It is pure Python 3 standard library with zero external daemon dependencies,
zero process forks on focus changes (direct `ctypes` `sched_setattr` /
`sched_getattr` / `ioprio_set` / `ioprio_get` syscalls), and automatic crash
recovery via `/run/aurora-qos/state.json`.

## Architecture and 4-tier policy

`aurora-qos` dynamically discovers CPU clusters and per-core capacities from
`/sys/devices/system/cpu/cpu*/cpu_capacity` and `cpufreq/policy*/related_cpus`,
adapting automatically to any M1–M5 asymmetric layout (including offlined
secondary clusters) and degrading gracefully on symmetric CPUs.

Applications are classified into four tiers with minimum-tier overlap
resolution (if a process or app scope owns multiple windows or roles, the
highest-priority / lowest-numbered tier always wins):

| Tier | Scope | Policy |
| --- | --- | --- |
| **Tier 0 (Hard Shield)** | Kernel threads, `systemd`, D-Bus, PipeWire, WirePlumber, portals, display compositors, `aurora-*` (including 15-char truncated `/proc/<pid>/comm` names), and any thread running `SCHED_FIFO` / `SCHED_RR` / `SCHED_DEADLINE` / `SCHED_IDLE` / `SCHED_EXT` | Never modified or demoted. |
| **Tier 1 (Focused)** | Active focused window (or active interactive `app-*.scope` in fallback mode) | Immediate (`< 5 ms`) promotion: `cpu.weight=200`, `io.weight=default 200`, ancestor-guarded `memory.low` (restoring the saved original on exit), and `uclamp.min` (`256` on AC, `128` on battery, **`0` in `power-saver`**). |
| **Tier 2 (Neutral)** | Non-focused visible windows, pinned/sticky windows, active audio streams (native PipeWire clients via `pipewire.sec.pid`, PulseAudio clients via `application.process.id`, both resolved to the host process for Flatpak and other sandboxes), and all non-focused apps when the adapter lacks visibility data | Restored to original scheduler, I/O, and cgroup baselines, together with the programs that a hidden app started and that inherited its demotion. |
| **Tier 3 (Hidden)** | Unfocused, non-visible, non-pinned, non-audio windows **only** when `has_visibility=True`, after a **1.5 s grace period** | Work-conserving demotion: `SCHED_BATCH`, `nice >= 10`, `IOPRIO_CLASS_IDLE`, `cpu.weight=20`, `io.weight=default 20`. Applies smart E-core `uclamp.max` **only** when the foreground is busy or on battery, exempting hidden terminals on AC power (`terminal_ac_exempt = on`) and skipping cgroup `cpu.uclamp.max` whenever any member thread is RT/DEADLINE. |

Every Tier-3 thread receives a live `sched_getattr` recheck immediately before
demotion so threads that self-promoted to RT or `SCHED_IDLE` are never
touched.

`fork()` hands the values of a Tier-3 thread down to every program that the
hidden app starts. The service takes them back when the app is shown or closed,
when the service stops, and in `--recover`. The E-core `uclamp.max` goes as soon
as the app itself is free of it.

- A program got the values from an app if it started after the app was demoted,
  and everything between the two did as well. Between nested apps the nearest
  one counts.
- If the app is not among its ancestors any more, its cgroup decides, and of
  two cgroups the inner one. In a cgroup that several apps share, only programs
  that lost their parent count. They stay as they are while the app that can
  have started them is hidden.
- What a program added to its nice value itself is kept. So is every value that
  a thread changed itself while it was demoted or promoted, for example the
  realtime policy that it gets from `rtkit` to play sound.
- A program gets what the app would have handed down without the demotion. With
  reset-on-fork, which `rtkit` sets, that is no negative nice value.
- Processes of root and of other users are never touched, so one that a hidden
  app starts, for example through `pkexec`, keeps the values until it ends.

## Strict non-overlap ownership contract

`aurora-qos` is designed to compose cleanly with every other Aurora power
component without competing writers:

| Component | Exclusive knobs owned | Never touched by `aurora-qos` |
| --- | --- | --- |
| **`aurora-power-budget`** | `scaling_max_freq`, `apple-clpc` platform profile | `scaling_max_freq`, `scaling_governor` |
| **`aurora-power-modes`** | `kernel.sched_util_clamp_min_rt_default`, `pcie_aspm`, `kernel.sched_energy_aware`, secondary cluster hotplug, other `platform-profile` handlers | `sched_util_clamp_min_rt_default`, `sched_energy_aware`, `workqueue/cpumask`, `sched_bore` |
| **`gamemode.ini`** | `schedutil` governor default, P-core affinity pinning for opted-in apps | `sched_setaffinity`, `scaling_governor` |
| **`aurora-qos`** | Per-thread `sched_setattr` (`SCHED_BATCH`/nice/uclamp) and `ioprio_set`, per-app `app-*.scope`/`service` cgroup v2 weights/uclamp/ancestor-guarded `memory.low`, optional safe compositor `SCHED_RR` | Never touches any knob in the rows above and never sets `RLIMIT_RTTIME` |

In `power-saver` mode (read-only from `tuned-ppd` / `power-profiles-daemon`),
`aurora-qos` zeroes Tier-1 `uclamp.min` and compositor RT `uclamp_min` so it
never fights the power budget. Setting per-task `uclamp_min` on the promoted
compositor thread overrides `sched_util_clamp_min_rt_default` for that single
thread without modifying the global `kernel.sched_util_clamp_min_rt_default`
sysctl owned by `aurora-power-modes`.

## Compositor adapter matrix

Discovery order under `adapter = auto`:

| Priority | Compositor | Transport | Visibility (`has_visibility`) | Compositor RT |
| --- | --- | --- | --- | --- |
| 1 | **Hyprland** | `.socket.sock` + `.socket2.sock` (`lstat` + `SO_PEERCRED`) | Full (`True`) | Allowlisted (if non-RT & all 4 gates pass) |
| 2 | **Sway** | Pure-stdlib binary `i3-ipc` (`lstat` + `SO_PEERCRED`) | Full (`True`) | Allowlisted (if non-RT & all 4 gates pass) |
| 3 | **Niri** | Pure-stdlib NDJSON AF_UNIX (`lstat` + `SO_PEERCRED`) | Full (`True`) | Allowlisted (if non-RT & all 4 gates pass) |
| 4 | **KWin 6** | UID-dropped pure-stdlib D-Bus observer owning `org.aurorasilicon.QosObserver` (validating `org.kde.KWin`'s unique bus sender) + root-owned `/usr/share/aurora/qos/kwin-observer.js` | Full (`True`) when scripting succeeds; graceful fallback otherwise | **Never touched** (`kwin_wayland` manages its own RT) |
| 5 | **GNOME Shell** | UID-dropped probe of `org.aurorasilicon.QosObserver1`, then `org.gnome.Shell.Introspect` | Full (`True`) if permitted; silent graceful fallback on `AccessDenied` | **Explicitly excluded** (`gnome-shell`) |
| 6 | **Fallback** | `CgroupFallbackAdapter` (cgroup v2 `cpu.stat` + GPU/input hints) | None (`False`) — boosts active `app-*.scope`, **never guesses hidden windows or demotes apps** | None |

## Safe compositor RT promotion and watchdog

When `compositor_rt = auto` (default), `aurora-qos` promotes an allowlisted
non-RT compositor (`Hyprland`, `sway`, `niri`) main thread to `SCHED_RR`
priority `5` with `SCHED_FLAG_RESET_ON_FORK` and battery-safe `uclamp_min`
(`0` in `power-saver` or idle, `512` on AC active, `256` on battery active)
**only** when all four safety gates pass:

1. **Trusted binary**: `/proc/<pid>/exe` resolves under `/usr/bin/`, `/bin/`,
   `/run/current-system/sw/bin/`, or `/nix/store/`, its mapped `(st_dev, st_ino)`
   matches the resolved path, and the binary is a root-owned regular file that
   is neither group- nor world-writable. `gnome-shell` and `kwin_wayland` are
   explicitly excluded.
2. **Not already RT**: No thread of the compositor already uses `SCHED_FIFO`,
   `SCHED_RR`, or `SCHED_DEADLINE` (already-RT compositors are never touched or
   downgraded).
3. **Hardware DRM render node**: At least one `/sys/class/drm/renderD*` node
   backed by a hardware driver (not `vgem` or `vkms`).
4. **Active kernel RT starvation protection**: Either legacy RT throttling
   (`0 < sched_rt_runtime_us < sched_rt_period_us`) or Linux 6.12+/7.x
   `fair_server` is active.

The `schedstat` runaway watchdog is the primary safety net for compositor RT
promotion: it monitors the promoted compositor thread on every tick (even when
compositor IPC stops responding) and immediately demotes it back to its original
CFS scheduling policy for the rest of the session if it consumes `> 1.5 s` of
CPU time within `<= 2.0 s` of wall time, without killing it. `RLIMIT_RTTIME` is
never modified. Per-task `uclamp_min` on the promoted compositor thread
overrides `sched_util_clamp_min_rt_default` for that single thread only, leaving
the system-wide sysctl untouched.

## Configuration (`/etc/aurora/qos.conf`)

All defaults apply when `/etc/aurora/qos.conf` is absent or commented out:

```ini
#compositor_rt = auto                # auto | off
#memory_low = on                     # on | off
#tier3_ecore_cap = auto              # auto | off
#background_slice_ecore_cap = off    # off | on
#terminal_ac_exempt = on             # on | off
#adapter = auto                      # auto | hyprland | sway | niri | kwin | gnome | fallback
```

CLI flags supported by `/usr/libexec/aurora/aurora-qos`:

- `--status`: Print current daemon, topology, and enforcement status as JSON
  (`/run/aurora-qos/status.json` is written `0644` for unprivileged reads;
  `/run/aurora-qos/state.json` remains `0600`).
- `--once`: Run a single discovery and enforcement cycle with
  `compositor_rt=off`, without touching `state.json`, then restore cleanly and
  exit.
- `--recover`: Restore all recorded thread, compositor, and cgroup baselines
  from `/run/aurora-qos/state.json` (verifying `/proc/<tid>/stat` `starttime`
  to avoid touching reused PIDs).
- `--check-conflict`: Exit `0` if safe to run, `1` if
  `omarchy-mac-focus-boost.service` is active, enabled, or holds a live state
  PID. Used by `ExecCondition=` in `aurora-qos.service`.
- `--config PATH`: Load an alternate configuration file.
- `--no-compositor-rt`: Disable safe compositor RT promotion for this run.

## SELinux note (Fedora)

`aurora-qos.service` runs with `ProtectSystem=strict`, `ProtectHome=read-only`,
`PrivateTmp=yes`, `NoNewPrivileges=yes`, `ProtectKernelTunables=yes`,
`ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `LockPersonality=yes`,
`CapabilityBoundingSet=CAP_SYS_NICE CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_PTRACE`,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, and
`ReadWritePaths=/sys/fs/cgroup /run/aurora-qos`.

On SELinux-enforcing Fedora installations, the service needs permission to
write per-app cgroup v2 attributes under `/sys/fs/cgroup/user.slice`, invoke
`sched_setattr` / `ioprio_set` across user sessions, connect to user Wayland
compositor sockets under `/run/user/<uid>`, and spawn dropped-privilege
`pw-dump` / `busctl` helpers. Downstream Fedora packaging should either ship
a targeted policy module for `/usr/libexec/aurora/aurora-qos` or label the
entrypoint alongside `selinux/aurora_firstboot.fc` so systemd runs it in an
unconfined service domain until a dedicated `aurora_qos_t` policy is added.

## Coexistence, recovery, and opt-out

- **Legacy conflict guard**: If `omarchy-mac-focus-boost.service` is active,
  enabled, or has a live PID in `/run/omarchy-mac-focus-boost-state.json`,
  `aurora-qos.service` skips startup cleanly via `ExecCondition=` without
  failing.
- **Stop and restore baselines**:
  ```sh
  sudo systemctl disable --now aurora-qos.service
  ```
  `ExecStopPost=-/usr/libexec/aurora/aurora-qos --recover` restores every
  modified thread, compositor, and cgroup attribute back to its recorded
  original value automatically, and takes the demotion from programs that a
  hidden app started meanwhile. You can also run recovery manually at any time:
  ```sh
  sudo /usr/libexec/aurora/aurora-qos --recover
  ```
