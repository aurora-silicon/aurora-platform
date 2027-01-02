# Power saver on Apple silicon

`aurora-power-budget` gives the desktop's **Power Saver** profile a real CPU
power limit, the way macOS Low Power Mode does. In Balanced and Performance it
caps nothing, except on a laptop whose GPU is saturated and short of power or
cooling (see "GPU headroom in Balanced and Performance"); on a desktop it only
waits on D-Bus. Where the kernel has its own power modes, the daemon hands the profile to
them instead (see "When the kernel budgets Power Saver itself").

## What macOS Low Power Mode does

Apple describes Low Power Mode as reducing energy use and fan noise
([About Power Modes on your Mac](https://support.apple.com/en-us/101613)).
We measured it on a 14-inch MacBook Pro M4 Pro (macOS 27.0, AC, CPU-only
counting loads, `powermetrics` at 250 ms, Automatic vs Low Power, two rounds):

| Load | Automatic | Low Power |
| --- | --- | --- |
| 1 thread | 7.8 to 9.6 W, 1651 to 1662 M iterations | 2.9 to 3.0 W, 968 M iterations (-41%); the busy P core held at 2868 MHz (0.64 of 4512) |
| 10 threads | 61 W, P clusters 3852 MHz | 12.7 W, P clusters 1800 MHz (0.40), E 1677 to 1849 MHz |
| 14 threads | 57 to 62 W, P 3616 to 3758 MHz, E 2592 MHz | 13.0 W, P 1800 MHz, E 2592 MHz (its maximum) |

Published measurements on an M4 Pro Mac mini agree on the shape: CPU-only load
held near 14 W instead of about 32 W within 0.1 to 0.2 s, and CPU plus GPU held
under 13.5 W with the GPU below 1 GHz
([CPU](https://eclecticlight.co/2025/01/16/how-low-power-mode-controls-cpu-cores/),
[CPU+GPU](https://eclecticlight.co/2025/01/22/m4-pro-full-on-when-cpu-and-gpu-draw-over-50-w-and-how-low-power-mode-changes-that/)).

So Low Power Mode is a short-window power budget shared between the clusters
(and the GPU), spent first on the efficient E cores, plus a ceiling on a busy
P core. It is not a governor change and does not move work off the P cores.

## What the daemon does

The power profile daemon (tuned-ppd on Fedora, power-profiles-daemon on Arch
Linux ARM and NixOS) publishes the active profile on D-Bus. While it is
`power-saver`, every 100 ms `aurora-power-budget`

1. reads each CPU's busy time from `/proc/stat` and each cluster's current
   frequency,
2. estimates each cluster's power demand from the device tree energy model
   (`opp-microwatt` on the cluster's operating points), asking for what
   schedutil would (1.25 x the current frequency x the busiest CPU's load),
3. if the demand exceeds the budget, spends the budget step by step on the
   frequency increase that buys the most CPU capacity per milliwatt (the E
   cores keep their clock and the P cores give way, as on macOS); an idle
   cluster keeps what one CPU can afford from the rest, and
4. caps each cluster at the operating point it got, through
   `scaling_max_freq`; the biggest cores are also held at the Power Saver
   ceiling.

`scaling_max_freq` is a frequency QoS request, so the strictest of the profile
cap and the thermal limits always wins; nothing here can raise a clock above a
thermal limit. The governor stays `schedutil`. A cap is lowered at once and
raised only after it has held for two periods. When the profile leaves
Power Saver, or the daemon stops, the request is removed (written unbounded),
never "restored" from a read-back value, because reading `scaling_max_freq`
returns the resolved limit including thermal requests.

Under the budget only the ceiling applies. `/run/aurora-power-budget/status.json`
reports the profile, the budget, the estimated CPU power and the caps once a
second while capping.

### The budget and the ceiling

There are no per-Mac numbers; two policy fractions apply to every Mac's own
device tree energy model:

- **Budget:** the energy-model power of every CPU at 0.45 x its cluster's
  maximum frequency (interpolated between operating points), summed.
- **Ceiling:** the biggest cores (highest scheduler capacity) never go above
  the highest operating point at or below 0.64 x their maximum.

Both come from the MacBook Pro M4 Pro measurement above. Run against that
Mac's energy model (`t604x.dtsi`) the policy gives 2868 MHz for one busy P
core, E 2592 + P 1800/1800 MHz for 14 threads, and P 2088/1800 MHz for 10
threads (macOS: 2868; 2592 + 1800/1800; 1800/1800). Energy-model units are
relative: on the M2 they read about half the measured package delta at the top
of the P table and about the same in the middle, so the budget is a ratio of
the model, not a wattage. `/etc/aurora/power-budget.conf` can change both:

```
# fraction of each cluster's maximum frequency that sets the budget
fraction = 0.45
# or an absolute budget in energy-model milliwatts
# budget_mw = 2500
# fraction of the biggest cores' maximum frequency; 1 turns the ceiling off
ceiling = 0.64
```

Machines whose device tree has no energy model get no CPU budget; the daemon
says so in the journal. GPU headroom, below, works without one.

### When the kernel budgets Power Saver itself

Where the kernel's CLPC driver knows a CPU ceiling for low power, it registers
a platform profile that applies it: `/sys/class/platform-profile/*/name` reads
`apple-clpc`. The ceiling comes from the boot loader's device tree
(`apple,low-power-frequency-max-mhz`) or from the driver's own value for the
M4 Max (T6041), the M5 (T8142) and the M5 Pro and Max (T6050). On the T6050
low-power means 2808 MHz and macOS Low Power Mode's measured package power, on
the T6041 2808 MHz only. `choices` reads `low-power balanced`. Only a Mac with
High Power mode (`apple,high-power-mode` in its device tree) lists
`performance` too, which sends macOS's High Power mode record to the SMC.

The daemon hands that handler every profile, by the name its `choices` file
lists (power-saver: `low-power`, else `quiet`, as power-profiles-daemon 0.30
picks them; performance: `performance`, else `balanced`, so that the low-power
ceiling goes away on a Mac without High Power mode too). tuned-ppd, on Fedora,
drives only ACPI's `/sys/firmware/acpi/platform_profile`, which a device tree
boot never has, so without this the handler would stay at `balanced`.
power-profiles-daemon, with Aurora's class-device patch on Arch Linux ARM and
NixOS, writes the handler before it announces a profile; the daemon then finds
the value there and writes nothing.

In Power Saver the daemon does not cap the CPU while the handler reads back
its power-saver value, since a second budget would cap the CPU twice. If the
handler refuses the write, reads back something else, or offers no
power-saver choice, the daemon's own budget applies, as on Macs without a
handler. Each change is logged once, for example
`apple-clpc (platform-profile-0): low-power for power-saver`, and
`/run/aurora-power-budget/status.json` lists `kernel_profiles`. When the
daemon stops, a handler it set goes back to `balanced`, the kernel's default,
so a low-power ceiling never outlives it (under tuned-ppd nothing else writes
the class). A handler that reads a value this daemon did not write, such as
one power-profiles-daemon set, keeps it. aurora-power-modes leaves
`apple-clpc` alone, so the handler has one writer.

## GPU headroom in Balanced and Performance

A laptop's CPU and GPU share one power and cooling envelope. In a game that
saturates the GPU, the fastest CPU cores can spend part of it on clocks the
frame rate does not need, while the GPU drops a performance state.

The evidence so far is one run per row (n=1) of Cyberpunk 2077 on a 16-inch
MacBook Pro M5 Max, with the Super cluster's maximum set by hand. The daemon's
own control was not running, and **its A/B on hardware is still to be done**.

| Game threads | Super cluster maximum | Frame rate | Samples at 1620 MHz | System power | Die, maximum |
| --- | --- | --- | --- | --- | --- |
| All 18 cores (default) | 4.61 GHz | 67.24 fps | 67 of 70 | 137.3 W | 97.7 °C |
| All 18 cores (default) | 3.83 GHz (0.83) | 65.97 fps | 64 of 64 | 130.1 W | 92.3 °C |
| Super cores only, `WINE_CPU_TOPOLOGY=6:12..17` | 4.61 GHz | 70.62 fps | 64 of 72 | 141.0 W | 98.0 °C |
| Super cores only, `WINE_CPU_TOPOLOGY=6:12..17` | 3.83 GHz (0.83) | 71.17 fps | 73 of 73 | 136.1 W | 93.8 °C |

GPU state, power and temperature come from 1 Hz samples with the GPU at least
80 % busy. `6:12..17` is short for `6:12,13,14,15,16,17`.

- In both pairs the cap took 5 to 7 W and 4 to 5 °C (maximum) off and kept the
  GPU at 1620 MHz in every sample.
- It has not been shown to raise the frame rate. With the default topology the
  capped run was 1.27 fps slower; both of those runs had the hitches the game
  shows with threads on all 18 cores (99th percentile frame time 50 ms, against
  18 ms on six), so one run each cannot tell the cap's effect from noise.
- The 0.55 fps gain is from the restricted topology, which is not what a player
  gets by default, and its two runs are from different sessions.

In `balanced` and `performance`, on a Mac with a battery and an `agx_stats`
file from the GPU driver (`/sys/class/drm/card*/device/`), the daemon

1. samples the GPU every 2 s, and every 0.5 s once it is at least 85 % busy
   (the average since the last sample where the driver counts `busy_ns`, else
   `util_device_percent`, which covers only about two frames),
2. calls it pressure when the `macsmc_soc_die` temperature is 90 °C or more, or
   when it is 84 °C or more and the busy GPU runs below the highest performance
   state seen since the profile was selected. On a cooler die a lower state does
   not count: the GPU is not short of cooling,
3. under pressure lowers the most power-hungry cluster kind by one operating
   point per sample, down to the lowest one at or above 0.83 x its maximum. The
   device tree energy model picks the clusters; without one the highest
   capacity, then the highest frequency does. Other clusters are never capped,
   and a machine with only one kind of cluster gets no control,
4. gives one operating point back for every 5 s with the die below 84 °C, and
5. drops the caps at once when the GPU is under 75 % busy for two samples
   (loading, shader compilation, a CPU-bound scene) or its statistics stop, and
   when the profile changes (also from one of these two to the other, which
   starts over with its own highest state) or the daemon stops. If the kernel
   refuses, as it does while a cluster is offline, the daemon keeps trying.

Without a die sensor any state below the highest one seen counts as pressure,
and a cap is given back only while the GPU is at that state. Such a machine can
stay capped for as long as the GPU is saturated below its highest state.

Between 84 and 90 °C the caps hold, so they do not come and go with the
temperature they lower. The caps are the same `scaling_max_freq` requests as in
Power Saver, and dropping them also removes a maximum someone else wrote there
by hand; set `gpu_headroom = off` to keep your own. GPU drivers that report no
`utilisation_status` (M1 and M2) or have no `agx_stats` file get no control.

`status.json` has a `gpu_headroom` object where the control runs: `state`
(`idle`, `watching` a saturated GPU, or `capping`), the caps and, for a
saturated GPU, its utilisation, state and highest state and the die
temperature. Where it does not run, the journal says why. Settings in
`/etc/aurora/power-budget.conf`:

```
# auto (default): on Macs with a battery | on: on desktops too | off
gpu_headroom = auto
# never cap below this fraction of the cluster's maximum frequency
gpu_headroom_floor = 0.83
# die temperatures in degrees Celsius: cap from, give back below (default: 6 less)
gpu_headroom_temp = 90
gpu_headroom_release_temp = 84
# seconds without pressure before each operating point is given back
gpu_headroom_hold = 5
```

## Games

Games that ask for Feral GameMode run on the P cores with the governor left
at `schedutil`; see [GAMEMODE.md](GAMEMODE.md).

## The other legs: `aurora-power-modes`

`aurora-power-modes` runs next to the budget and gives each profile the parts
of a power mode that are not CPU clocks. It follows the same D-Bus profile and
writes only what a profile changes; every value it touches is read at start
and put back outside those profiles and when the service stops.

| Leg | Power Saver | Balanced (battery) | Balanced (AC / desktop) | Performance |
| --- | --- | --- | --- | --- |
| `rt_floor` (`kernel.sched_util_clamp_min_rt_default`) | `0`: realtime threads (threaded IRQs, PipeWire) no longer run their CPU at its top clock | at most `256` (never raised above the boot baseline): stops RT wakeups spiking clusters to max clock while keeping audio headroom | as found | as found |
| `aspm` (PCIe ASPM policy) | `powersupersave`: Wi-Fi, Bluetooth and SD reader links use L1.1/L1.2 | `powersupersave` | as found | as found |
| `eas` (`kernel.sched_energy_aware`, when the kernel reports EAS available via `sched_is_eas_possible()`; does not check for a registered energy model) | `1`: packs work onto efficiency/medium cores | `1` | as found | as found |
| `platform` (every `/sys/class/platform-profile` handler except `apple-clpc`) | `low-power` | `balanced` | `balanced` | `performance` |
| `wifi_ps` (802.11 power save on `brcmfmac`, `apple_centauri`, `apple_centauri_t6050` managed station interfaces; respects per-connection NetworkManager overrides while superseding global `conf.d` defaults) | `on` | `on` | `off` | `off` |
| `secondary_clusters` (opt-in, off by default; gated on `apple_sleep.cluster_power_down=Y` and `/sys/kernel/debug/apple-sleep/clusters`) | as found (`offline` when `secondary_clusters = on`) | as found | as found | as found |

When a profile is active, `/run/aurora-power-modes/status.json` lists the station interfaces covered by Wi-Fi policy in `wifi_ps_interfaces`. Other automatic power-save hooks should leave those interfaces to this service and NetworkManager. An explicit per-connection setting still takes precedence. Set `wifi_ps = off` to disable this policy or restrict `wifi_ps.drivers` to a space-separated list of drivers.

The `platform` leg is there because tuned-ppd drives only the ACPI
`platform_profile` file, which Apple device tree boots do not have.
power-profiles-daemon writes the class itself when its `Profiles` property
lists the `platform_profile` driver; the leg then writes nothing, not even at
stop, so a restart of this daemon (every package upgrade) never puts its
start-time value back over power-profiles-daemon's choice. `apple-clpc` is the exception: aurora-power-budget hands it the profile,
because its own Power Saver cap depends on whether the handler holds it (see
above). A leg here would also put back its start-time value when this daemon
stops, under the profile `aurora-power-budget` had just given the handler.

`secondary_clusters` is off by default. It only activates when configured in
`/etc/aurora/power-modes.conf` (for example `secondary_clusters = on` or
`secondary_clusters.power-saver.battery = offline`) and only offlines a cluster
when `/sys/module/apple_sleep/parameters/cluster_power_down` is enabled (`Y`)
and `/sys/kernel/debug/apple-sleep/clusters` lists that cluster as `ready=1` and
not `faulted`. This avoids offlining CPUs on kernels or SoCs without dynamic
cluster power-down, where leaving cores parked in WFE increases draw instead of
saving power. If `cluster_power_down` is disabled at runtime, the daemon
re-onlines its clusters on the next profile, power-supply or sleep event (it
does not poll the parameter). If a write fails partway through a cluster,
already-offlined CPUs in that cluster are brought back online immediately.
While any cluster is offlined, the daemon holds a logind sleep `delay`
inhibitor (`systemd-inhibit`) and listens for `PrepareForSleep`: on
`PrepareForSleep(true)` it brings offlined clusters back online before suspend
and releases the inhibitor (covering dark-wake re-entry, ANE wakes, and
back-to-back suspends), and on `PrepareForSleep(false)` it re-applies the
active profile (also bouncing one CPU `1` then `0` as a backstop if a cluster
is still offline with `stopped=0`). Suspends triggered directly through sysfs
that bypass logind still keep the kernel's `-EBUSY` caveat.

### Low Power Mode on battery

macOS lets the user run Low Power Mode never, always, only on battery or only
on the power adapter. `/etc/aurora/power-modes.conf` (installed with every
line commented out, so the defaults apply) has the same setting:

```
# never (default, as on macOS) | always | battery | adapter
low_power_mode = battery
# turn a leg off, or change its value for one profile (optionally .battery / .adapter)
# aspm = off
# rt_floor.balanced.battery = 0
# eas.balanced.adapter = 1
```

When the power source starts to match, the profile switches to Power Saver;
when it stops matching, the previous profile comes back, unless the user
picked a profile in between. GNOME's own "Automatic Power Saver" (Power
Saver at low battery, `power-saver-profile-on-low-battery`) is separate and
stays on.

### Measured (MacBook Pro 16-inch M4 Pro, Fedora 45, kernel 7.3.0-aurora-fleet75, AC)

Same boot, SELinux enforcing, panel off. SMC `Total System Power`, 60 s idle
rows; loads as in the budget results (perl counting threads) plus a GPU ALU
row. "Stock" is tuned-ppd plus `aurora-power-budget`; "with modes" adds
`aurora-power-modes`.

| Row | Balanced | Power Saver, stock | Power Saver, with modes |
| --- | ---: | ---: | ---: |
| idle | 5.43 to 5.60 W | 5.10 W | 4.55 W |
| 1 thread | 15.4 to 16.9 W | 9.47 W | 10.0 W |
| 14 threads | 74.9 to 79.8 W | 21.4 W | 20.9 W |
| GPU ALU | 37.9 W, 7516 GFLOPS | 37.5 W, 7516 GFLOPS | 37.1 W, 7518 GFLOPS |

The two legs take another 0.55 W off Power Saver at idle (-11 %), so Power
Saver idles 1 W (-19 %) under Balanced. Under load they change nothing. macOS
Low Power Mode on the same Mac does not lower idle power. Leaving Power
Saver put the values found at start back (`rt_floor` 1024, `aspm` default).

The GPU row shows the leg that is still missing. On this Mac, macOS Low Power
Mode lowers GPU power by a third (16.4 to 11.0 W on the same ALU load, -12.5 %
throughput) and holds CPU plus GPU near 12 W. Linux has no GPU power control
to drive yet.

## Charge to Full Now: `aurora-charge-full-now`

macOS offers "Charge to Full Now" in the battery menu while its charge limit
holds the battery below full: the battery charges to 100 % once, then the
limit applies again. On Linux the limit belongs to UPower 1.91: GNOME
Settings > Power > Preserve Battery Health calls the battery's
`EnableChargeThreshold` method, UPower writes `charge_control_*_threshold`
(on Apple silicon `macsmc-battery`, 80 % from the udev `CHARGE_LIMIT`) and
keeps the on/off state in `/var/lib/upower/charging-threshold-status`.

```
aurora-charge-full-now start           # charge to 100 % once
aurora-charge-full-now start --by 07:30  # hold the limit, be full by the next 07:30
aurora-charge-full-now cancel          # stop now and clear a schedule; the limit is back on
aurora-charge-full-now status [--json]
```

`start` asks systemd for `aurora-charge-full-now.service`. The polkit rule
`50-aurora-charge-full-now.rules` lets the active local user start and stop
that one unit, start the planner `aurora-charge-full-now-schedule@HHMM.service`
and stop the schedule timer without a password, as UPower's own
`org.freedesktop.UPower.enable-charging-limit` action does
(`allow_active=yes`); anyone else is asked for an administrator password.

The service lifts the limit only through UPower, so GNOME always shows what
the battery does (Settings shows "Maximize Charge" during the one-shot):

1. It writes `/var/lib/aurora/charge-full-now/active`, then calls
   `EnableChargeThreshold(false)`.
2. It waits on D-Bus signals, not a timer: UPower's `PropertiesChanged` on the
   battery and on UPower itself (`OnBattery`), UPower restarts, and logind's
   `PrepareForSleep`, so a resume from s2idle is seen at once.
3. It ends when the battery is full (`State` fully-charged or 100 %), when the
   adapter goes away (macOS keeps the request until full; here a one-shot
   never outlives the charge session it was asked for), on `cancel`, or after
   12 hours counted on `CLOCK_BOOTTIME`, so time in suspend counts.
   `RuntimeMaxSec=13h` is a backstop.
4. It calls `EnableChargeThreshold(true)` and removes the marker. If the user
   turns Preserve Battery Health back on during the one-shot, the one-shot
   ends and UPower's limit is left as the user set it.

While the marker exists, every way out restores the limit: `ExecStopPost`
runs `aurora-charge-full-now restore` when the process ends however it ends
(also on a crash or kill), and `aurora-charge-full-now-restore.service`
(enable it) runs it at boot after a power loss or a hard reset, when UPower
has come up with the limit off. `restore` waits up to 60 s for UPower to
list the battery.

Nothing happens, with a message and exit status 0, when there is no battery
(desktop Macs), when UPower cannot limit the battery, when the limit is off,
when the battery is already full, or on battery power. Nothing in it is
specific to a Mac: it works on any laptop whose battery UPower reports with
`ChargeThresholdSupported`.

GNOME 51.1 has no equivalent: Settings offers only the persistent choice
between Maximize Charge and Preserve Battery Health, and the Shell reads
`ChargeThresholdEnabled` only to draw the plugged-in battery icon.
[`gnome/`](../gnome/README.md) has an optional quick settings toggle that calls
`aurora-charge-full-now start` and `cancel`; it is not installed by default.

### Full by a time: `start --by HH:MM`

Like macOS Optimised Battery Charging, the limit holds overnight and the
battery reaches 100 % just before the usual unplug time. `start --by 07:30`
starts the planner, which picks the next 07:30 in local time and starts
the one-shot at

    07:30 - (EnergyFull - Energy) / rate - 30 min

The charge rate is conservative: the lower of 0.6 x the `input_power_limit`
of the online adapter in `/sys/class/power_supply` and UPower's `EnergyRate`
while charging, never below 10 W (also the value used with no adapter
connected). If that start time has already passed, the one-shot starts at
once. Otherwise the planner arms a transient timer,
`aurora-charge-full-now-schedule.timer` (`systemd-run --on-calendar`,
`AccuracySec=1min`), that starts `aurora-charge-full-now.service`. The plan is
in the planner's journal and in `status`.

- The planner never touches the limit. Only the one-shot lifts it, with the
  restore paths above, and it repeats its own checks when the timer fires:
  with the adapter unplugged, the limit off or the battery full at that
  moment, nothing happens.
- The timer does not wake the Mac. A start time that passes during suspend
  fires at resume (systemd catches up calendar timers that elapsed while the
  clock was suspended).
- A schedule does not survive a reboot or power-off: the transient timer is
  gone and the limit simply keeps holding (the battery stays at the limit,
  which is the safe side). Set it again after a restart.
- `start` without `--by` and `cancel` clear a pending schedule.

## Not covered yet

- **GPU and ANE.** macOS also lowers the GPU's power target in Low Power Mode.
  Linux has no qualified GPU power-limit interface yet (the absolute power
  request in the GPU driver is still being qualified), and none for the ANE.
- **Display refresh and brightness.** macOS Low Power Mode and High Power
  Mode leave the panel's refresh range and brightness unchanged on the
  MacBook Pro M4 Pro, so the profiles do not change them either.
- **Fans.** The SMC keeps its own fan policy. Where the kernel sends macOS's
  High Power mode record to the SMC (the performance profile), the SMC lets
  the fans use their full range; aurora-power-budget makes that reachable on
  Fedora.
- **Measured feedback.** The model is feed-forward. A one-second correction
  from the SMC package power sensor, and a kernel coordinator (DTPM or a
  platform-profile provider) that owns the CPU and GPU legs together, are the
  next steps; see [DESIGN.md](DESIGN.md).

## Results (MacBook Air M2, Fedora 44, kernel 7.3.0-aurora-fleet25, AC)

One boot, SELinux enforcing, panel on. Each pass: 40 s settled idle, then 1, 4
and 8 unpinned counting threads for 12 s. Power is the SMC `Total System
Power` mean; "M iters" counts busy-loop iterations (throughput). Means of the
passes; balanced and Power Saver passes alternated.

| Profile | Idle | 1 thread | 4 threads | 8 threads | 8 threads, M iters per W above idle |
| --- | ---: | ---: | ---: | ---: | ---: |
| Balanced (6 passes) | 3350 mW | 6342 mW, 492 M | 12776 mW, 1912 M | 16480 mW, 2854 M | 217 |
| Power Saver, stock tuned-ppd (2) | 3387 mW | 6707 mW, 508 M | 12732 mW, 1915 M | 16494 mW, 2818 M | 215 |
| Balanced, daemon running (2) | 3318 mW | 6594 mW, 506 M | 12834 mW, 1917 M | 16541 mW, 2890 M | 219 |
| Power Saver with this daemon (2) | 3019 mW | 5277 mW, 432 M | 7042 mW, 1233 M | 6378 mW, 1428 M | 425 |

Stock Power Saver changes nothing. With the daemon, idle drops 330 mW (10%),
one thread costs 17% less power for 12% less work, and eight threads 61% less
power for 50% less work, so twice the work per watt above idle. The caps under
eight threads were E 2256 MHz and P 660 MHz. That is the same order of cut as
macOS on the M4 Pro (single thread -41%, all-core power 13 W instead of 60 W).
Running in Balanced, the daemon costs nothing measurable. Raw data, the energy
model sweep and the two earlier allocators (a demand-proportional split
starved the E cores; a 0.6 budget without a ceiling saved only under eight
threads) are kept with the project's traces.

## Optional closed-lid suspend guard

An orderly shutdown can lose unsaved work. This policy is excluded from
the default install. For a system whose owner wants that trade-off,
`make install-lid-guard` installs the helper, service and drop-in.
Reload the system manager after installing or removing them. Requires
Python 3, systemd with login1 lid, dock and power properties, busctl,
systemctl with inhibitor checking and kernel suspend statistics.

After systemd-suspend.service fails, watch for five more kernel suspend
failures in three minutes on battery with the lid closed and undocked.
Allow a minute to open the lid before requesting an orderly poweroff.
The warning goes to the journal. The guard samples every five seconds.
A successful suspend or observing an open lid, a dock or external power
cancels the watch. A missing property or read failure stops the guard.
A new sleep in progress at the final check prevents poweroff. Shutdown
inhibitors can block it. Direct writes to the kernel sleep interface
alone do not start this service.

Run `python3 tests/test_lid_guard.py` to simulate failures and
cancellations without suspending or powering off.
