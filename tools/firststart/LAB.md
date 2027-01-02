# Internal first-start trial

## Scope

Use one approved J316s, J473 or J615 with three dedicated, disposable
partitions on the internal SSD. The trial starts through the default stub,
which spends an `aura-try` marker before loading the delivery's configured
raw Stage 1. No change to boot policy, default Stage 1 or host menu is needed.
Do not repartition a live installation or reuse another installation's ESP.
The check stops before user setup. Continue running the ordinary setup and
second-boot rows and the separate physical Neo checks.

The lab runner takes every known alias lock before accessing the target.
It prints both measured firmware versions before the storage verdict.
Keep all output private. Use one fresh directory per trial.

The production system needs `aurora-bless`. Before arming, the default and
next boot selections must agree and the name must identify exactly one
marked volume in `--list-volumes`. The runner saves the name's SHA-256 in
the private journal. It checks the selection again immediately before the
first write to the host ESP and during the return or recovery inventory.
Before arming and again before reboot it checks each trial partition and
filesystem UUID against the current device list. Each must uniquely resolve
to the expected unmounted internal device. Pending rotation UUIDs must
still be unused. A device change after the final check is still possible.
The utility reports names. This check cannot distinguish a replacement
volume with the same name. The runner also checks the running ESP partition
UUID, installed loader and saved menu entry. The private inventory records
the production root source, filesystem UUID, type and mount root with
`findmnt`. The production root UUID must differ from both disposable
filesystems. The return must match the saved host and the new boot ID from
the return poll before the controller can complete or the marker is removed.
Keep the reservations on any mismatch and investigate before recovery.

## Prepare the files offline

Use the same authenticated delivery as the [emulation row](README.md).
`CATALOG` names the downloaded JSON, with its signature at
`$CATALOG.sig`. `METADATA` is the corresponding installer-data JSON.
Use the GPT partition UUIDs reserved for the disposable installation.
Record the dedicated ESP capacity from the inventory. The plan's
`esp_blocks` is the installer size in 4096-byte sectors. A lab ESP of a
different size is reported separately. Keep its measured size unchanged
over the trial. Do not resize it to match a model.
The read-only `--inventory` command below prints these three IDs for the
lab, including unformatted partitions. Keep the output private. Do not use the FAT serial or the filesystem UUIDs as partition UUIDs.
Check space on the local host and private storage first. The output must be a new
directory under an existing private directory with room for the complete
uncompressed filesystems.

```sh
df -h / "$STORE"
python3 -B tools/firststart/lab_stage.py \
  --board "$BOARD" --archive "$ZIP" --catalog "$CATALOG" \
  --catalog-key "$DIST/keys/catalog.ed25519.pub" --models "$DIST/keys/supported-models.json" \
  --metadata "$METADATA" --esp-partuuid "$ESP" --boot-partuuid "$BOOT" \
  --root-partuuid "$ROOT" --out "$STAGING"
```

The staging tool checks the signature, board inventory, ZIP parts, complete
ZIP and installer metadata. The installer entry must name the same profile
as the signed catalog. The tool writes ordinary files and reads them back.
It never mounts a partition or contacts a Mac. Require a complete, parseable
`provision.json` and a successful exit. The output is a provisioning plan.
It cannot earn a hardware receipt. Staging requires `board-file-v1` and
`common-raw-v1`. The unencrypted dual-boot configuration uses
`lane=testing`, as in a native Testing install.

Most images require `install-ids-v1`. For Ubuntu GNOME and minimal only,
signed `ubuntu-btrfs-v1` metadata without the `aurora_install_ids` field
keeps the original Boot and Root UUIDs. The plan has `install_ids` set to
null and `fixed_esp_serial` derived from the signed EFI volume ID.
The fixed plan also saves `boot_partuuid` and `root_partuuid`. Restage older
fixed plans if those fields are missing. The two-ESP rehearsal reads back
the staged Boot partition UUID. Its disk omits Root. A model run with
signed installer metadata reads back the fixed serial at Stage 1 and
U-Boot. The lab must report the same serial for export.
On rotating layouts, preflight checks the original ESP serial in the
staged `install-ids` against the supplied installer metadata. The
initramfs uses this serial to update guest configuration.
For a fresh set of unformatted partitions, compare the staged plan with
the locked inventory before copying any files.

```sh
python3 -B tools/firststart/lab.py --board "$BOARD" --inventory --provision "$STAGING"
```

This read-only check compares the GPT IDs, order, labels, unmounted state
and space for the installer layout. It checks for existing copies of the
proposed filesystem IDs and any new IDs to be written by the initramfs.
A plain inventory lacks these proposed IDs. The comparison uses the local
plan as supplied and releases the locks on exit. It cannot approve a
write. Recheck the signed inputs and the live reservation under the
provisioner's locks. Never stage a second copy of an existing filesystem.
A device with no filesystem signature may still contain data.

For GRUB, verify the image's Boot marker is unique on the selected disk.
GRUB searches GPT slots 1 through 128 for a path such as
`/grub/aurora-boot-<boot_uuid>`. A second empty file with the same name
can stop the menu even on a volume with a different filesystem UUID.
The plan comparison, preflight, arm and restart checks look in `grub`
and `grub2` at mounted internal partition roots. They do not mount extra
volumes or see unmounted partitions, hidden filesystem roots or subvolumes.
Check the other GRUB-readable partitions separately under the reservation.
If uniqueness cannot be established, stop and leave the host unchanged.

Have the authorized lab provisioner write only its reserved volumes under
all target locks. Read and record the firmware versions before any device
work. Keep the partition order ESP, Boot, Root and check each PARTUUID
against the plan before writing.

| GPT partition label | Source and verification |
| --- | --- |
| `QA-FIRSTSTART-ESP` | Fresh FAT32 ESP with 4096-byte sectors and serial `install_ids.esp_serial` or `fixed_esp_serial` from the plan. Copy the contents of `esp/`, merging case variants of the same FAT directory. Retain installer-supplied vendor files for this machine privately. |
| `QA-FIRSTSTART-BOOT` | Exact `boot.img` bytes. Check the digest over the image length. Keep the image's filesystem UUID. |
| `QA-FIRSTSTART-ROOT` | Exact `root.img` bytes. Check the digest before applying the observer to the Btrfs `root` subvolume. Keep the image's filesystem UUID. |

Apply the contents of `guest-overlay/` to the disposable OS root only.
Install `etc/aurora-firststart/esp-clean.pending` as an empty regular
file owned by root (UID and GID 0), mode 0600, with one link. Keep
`esp-clean` absent. Preflight refuses stale records and links, including
links in the directory path. Use the target's SELinux labels and preserve
the relative symlink in
`usr/local/lib/systemd/system/sysinit.target.wants/`. This directory avoids
writing through NixOS's `/etc/systemd/system` link into its immutable store.
Use a guest with systemd, `udevadm wait` (systemd 251 or newer), util-linux
and coreutils. The observer uses the activated NixOS system path when
present. It starts before setup and gives udev up to 20 seconds in total
to initialize both the root device and the trial ESP. It checks both
partition labels and parent disks before mounting the ESP. A timeout or
mismatch fails the service and requests a reboot without mounting it.
Preflight uses the installed host's `systemd-analyze cat-config`
with `--root` on the read-only guest. It resolves both the service and
its `sysinit.target.wants` dependency. Both must match the observer,
including any unit-specific configuration. This does not exercise generators or runtime dependencies.
Keep every test volume unmounted on the installed host. Both the marker
write and reboot request recheck all three volumes after inventory.
`configured-stage1.bin` is an offline reference. Let the runner regenerate
the trial file from the original ZIP. Never install it as the host's stub.

## Perform one trial

Use an independently tested recovery controller that works before Linux and
during a hung initramfs. It must allow at most one recovery attempt and
avoid resetting a restored host. The foreground runner polls for a normal
return for 420 seconds. If that poll times out, it records an abnormal
return, keeps every lock and leaves the independent controller armed.
A poll timeout alone never authorizes a cable restart. A timer running
only in the installed system cannot cover this interval.
The trial watchdog in Stage 1 protects the early loader. The production
kernel command line lacks the ordinary QA watchdog timeout override.

The executable passed as `--deadman` takes three arguments and must return
one line with a zero exit status within 12 seconds. A busy board must
refuse another reservation. Keep the same controller executable throughout
the run. Its digest is checked before each request.

The runner verifies the target alias owners against the trial nonce after
acquisition, at each critical handoff, before each return poll and during
release. A missing or changed owner stops further trial work. Reconcile
the reservations before cleanup. These checks cannot prevent a change
between a successful check and the corresponding operation. The shared
lock tool checks only the lane name when releasing a lock.

After the shared prestart check, the runner requires a fresh `prepare`
reply before writing the marker. After marker readback it requires a
fresh `launch` reply before reboot. Each authorization can succeed once.
At each check the controller must revalidate target and peer reservations
and its recovery route in under ten seconds, leaving more than 480 seconds
before clean completion closes. This budgets 420 seconds for the return
poll and 60 seconds for launch and return checks. A slow trial may still
time out. Neither request moves the deadline. The runner also rejects a
local delay of 12 seconds or more from request to use, including suspend.

If a check fails, the runner skips the reboot. With confirmed target locks,
it attempts to remove trial files and cancel the reservation. Automatic rollback after an interrupted arm or
refused reboot requires the original boot and inventory. It checks host
health after cleanup before releasing the locks. If the host changed,
cleanup failed or the controller cannot confirm it is idle, keep the locks
and follow the interrupted-run procedure.

The shell checks the boot ID, firmware selection and mounted production
ESP partition UUID against the inventory before writing or removing trial
files. Arming also requires successful reads of the saved GRUB entry and
the next entry. After controller confirmation the reboot shell repeats
these checks and verifies the trial loader digest and exact armed marker.
An independent reset that spent the marker must never cause a second restart.
After an interrupted cleanup, recovery retries the ESP flush before
deleting a remaining loader and again before reporting success even if
both files are already absent.

| Request | Required reply |
| --- | --- |
| `status BOARD NONCE` before arming | `idle BOARD NONCE` |
| `arm600 BOARD NONCE` | `arm600 BOARD NONCE` |
| `status BOARD NONCE` before the shared check | `status BOARD NONCE` |
| `prepare BOARD NONCE` before writing the marker | `prepare BOARD NONCE` |
| `status BOARD NONCE` after marker readback | `status BOARD NONCE` |
| `launch BOARD NONCE` before reboot | `launch BOARD NONCE` |
| `complete BOARD NONCE` on an unassisted return | `complete BOARD NONCE` |
| `cancel BOARD NONCE` on cleanup or recovery | `cancel BOARD NONCE` |
| `status BOARD NONCE` after either disarm | `idle BOARD NONCE` |

The controller must implement `complete` as an atomic check and disarm.
Only a launched, unexpired reservation matching both identifiers
may succeed. Once a reset has been selected or attempted, or the timer
has expired, return an error even if the host is back. A separate status
probe followed by unconditional cancellation would miss a reset between
the two operations. Cancel remains idempotent for the named trial, even
after expiry. It can reconcile a failed trial but cannot earn a pass.

Keep `before.json`, `after.json` and the original records private.
The exporter and recovery require the saved host root identity. A journal
without those observations cannot establish a return to the original host.
The exporter checks the controller digest and the prepare, launch, completion
and idle replies against the board and nonce, along with marker consumption
and the guest log.
The runner uses `arm600` so that a controller with the old five-minute
timer refuses the request before arming. Never translate it to `arm`.
Controllers must implement all four of `arm600`, `prepare`, `launch` and
`complete`. Old records missing either authorization cannot qualify. Confirm
the controller refuses completion after a simulated timeout, an actual
recovery and a second completion of the same reservation.

A mock or an acknowledgement alone cannot establish real recovery.
Do not run a physical trial until that board and controller have been
qualified together.

```sh
python3 -B tools/firststart/lab.py --board "$BOARD" --inventory
python3 -B tools/firststart/lab.py --board "$BOARD" --archive "$ZIP" \
  --catalog "$CATALOG" --metadata "$METADATA" --payload-sha256 "$CATALOG_DIGEST" \
  --catalog-key "$DIST/keys/catalog.ed25519.pub" --models "$DIST/keys/supported-models.json"
python3 -B tools/firststart/lab.py --board "$BOARD" --archive "$ZIP" \
  --catalog "$CATALOG" --metadata "$METADATA" \
  --catalog-key "$DIST/keys/catalog.ed25519.pub" --models "$DIST/keys/supported-models.json" \
  --payload-sha256 "$CATALOG_DIGEST" --kernel-release "$RELEASE" \
  --out "$RESULT/lab" --execute --deadman "$DEADMAN" --prestart-unit "$SITE_UNIT"
```

Use the same private result directory as the direct run. The runner
checks this board's Stage 1, handoff, Boot hash, menu and Linux records.
It requires a single kernel and initrd selection for all observed variants
of the board. This allows local diagnosis of a board even if a different
one failed. Export still requires every case to pass.

Before writing any production ESP file, the runner sends the local
prestart checker (`--prestart-checker`, or `$AURORA_SWARM_DIR/tools/prestart-check.sh`) to the locked target.
In a private mount namespace it reads the guest's Btrfs root and ext4
Boot or FAT ESP read-only. GRUB files must match the measured kernel
and initrd digests. For Limine the checker uses the kernel and initrd
extracted from the measured unified image in a temporary directory in
/run. The modules and any built-in driver config must come from the
guest. An unsupported layout, failed mount or missing module tree stops
the trial. The checker may also refuse on a host unable to read labels
or list that guest's initrd. Never relabel a guest or add a watchdog
archive to obtain a passing result.

Set `SITE_UNIT` to the qualified target-side recovery unit approved for
this trial. The shared check sees the target's running service manager,
so this check alone cannot establish guest recovery. A generic host
service or the QA overlay's initrd timer is unsuitable. Without a
qualifying unit and an independent peer controller, stop at preflight.
The latter must separately confirm the exact reservation before and
after the check. Confirm that a normal host return is safe for both.

For a NixOS guest the validated command line selects one system through
`root=fstab` and `init=/nix/store/…/init`. The runner resolves the system's
`kernel` and `kernel-modules` links inside the guest. The linked kernel
must match the measured image. The release link must resolve to the same
release under the guest store, with both modules.dep and modules.order.
A second installed generation cannot supply missing files. The initrd
has its own module set and a separate /lib link. Confirm the shared
checker can verify that layout before considering execution. An earlier
Stage 2 diagnostic without a direct loader and measured initrd cannot
supply these inputs.

The runner requires zero exit and a single final `PRESTART_CHECK=GO`
with the requested release, guest path and unit. It keeps the exact
checker, output and errors under `lab/`. Export verifies both recorded
digests and repeats the comparison with the direct boot files.
Review those private records and site eligibility before use.

Supply all four catalog and metadata arguments to authorize preserved IDs.
The runner requires an exact signed serial and both original filesystem UUIDs.
It refuses an ESP `install-ids` file or a Boot `install-ids.applied` marker
on that path. The guest must see the expected Root UUID and a fresh trial.

For `install-ids-v1` the initramfs replaces the Boot and Root filesystem UUIDs.
Before a reboot the runner checks the installer file against the reserved
GPT partitions, the two image UUIDs and the test ESP serial. On return it
requires precisely the two new UUIDs, the matching `install-ids.applied`
marker, stable GPT identities and unchanged host state. Reusing this
installation for another trial without reprovisioning must fail.

## Independent timer for a site controller

[deadman.py](deadman.py) implements the one-shot protocol on a Linux
supervisor that stays awake independently of the Mac and trial runner.
It supplies no hardware actuator. A lab-specific adapter must implement
all three operations below and qualify them on that board before use.

* `ready(board, nonce)` returns exactly `True` within ten seconds only
  after verifying the target and any tether peer, every alias lock,
  the trial nonce, and availability of an independent reset path.
  Repeat those checks on arm, prepare and launch for the same reservation.
  Do not reacquire the route or extend its deadline on a repeated check.
* `observe(board, nonce)` must return a fresh `Observation` within ten
  seconds. All three timestamps use the supervisor's Linux `CLOCK_BOOTTIME`
  in seconds. Record the independently observed start of the identified
  test, the beginning of continuous silence since that start or the last
  reply, and the time of this check. A marker write or an SSH disconnect
  alone cannot establish that the test started. Refuse missing history,
  observation gaps, a changed trial or an unverified return. Verify that
  the guest still needs recovery, the original host key is absent at other
  addresses, the saved entry is the known normal system and the target and
  peer locks are still held exclusively for this reservation.
* `recover_if_pending(board, nonce, until)` must recheck the same conditions,
  including 600 seconds of uninterrupted silence and current cable identity,
  immediately before acting. Permit at most one normal cable restart before
  the absolute `CLOCK_BOOTTIME` deadline. Never reset an original or returned
  production boot. Stop on ambiguity. Do not retry or enter DFU. Log the
  time and target of any cable restart and respect the shared cooldown.

For each trial start a single independent process with
`serve(endpoint, Reservation(board, route))`, using a fresh socket path
in a private 0700 directory. Keep an exclusive reservation on the reset
route until reconciliation. The fixed executable passed to `--deadman`
prints `exchange(endpoint, action, board, nonce)` and exits nonzero on
any exception. Keep the endpoint fixed in that executable and retain the
running supervisor and wrapper through return or recovery. Do not restart
it or remove a stale socket to clear a reservation. Loss of the process
requires independent recovery and investigation. No pass is possible.

The single event loop serializes completion with timeout and cancellation.
At 600 seconds after arming, even without the runner, clean completion
closes and the supervisor checks eligibility. Arming precedes writing
the marker. A late start or later reply therefore delays the earliest
possible restart. At that point it checks all evidence again. If the
supervisor cannot confirm eligibility, or 900 seconds have passed since
arming, no recovery action is permitted by this reservation. This local
cutoff bounds stale actions. It grants no new permissions. Keep locks
until reconciliation even after the cutoff. A failed or declined reset
also consumes the attempt. The adapter must bound its own calls and record
the outcome privately. The offline tests use a simulated clock and a pipe
for this callback and cannot qualify a board.

## Check the guest handoff

Use `findmnt` from util-linux with support for `UUID`, `FSTYPE` and `FSROOT`.
The production filesystem can be mapped and can have another layout.
Before arming, the runner checks the disposable Btrfs volume read-only
with log replay disabled and verifies its mounted UUID and subvolume.
The guest log must report `root_type=btrfs` and `root_path=/root` for
the filesystem mounted at `/`. Both fields travel with the lab row in
the QA receipt. Export rechecks them against the original log.
A correct partition and UUID alone cannot
distinguish subvolumes. Keep the original image UUID in the plan even
when the mounted volume has received a new UUID.

Keep the private `bootargs_hex` observation in the original guest log.
Before controller arm, execution checks the model against the original
image root, Boot size and digest, menu and any supplied installer metadata.
The check repeats under the armed controller. The private prestart record
includes the kernel and normalized command digests. A local pass and
receipt export both require the observed kernel and command to match the
direct start for every modeled variant of that board. GRUB can include a partition locator at the
start of `BOOT_IMAGE`. Only its GPT partition number may differ because
the test layout adds an ESP. The drive, kernel path and arguments must
match. Restage an older observer before arming a trial.

The observer uses `od` from coreutils to read the binary measurements under
`/chosen/aurora,boot-security`. It records the stage, component and full SHA-256
value of each entry in `guest.log`. A missing, reordered or additional entry
prevents a pass. Preserve the original log even if the measurement probe fails.

The observer first tries `dmesg`. If it yields no text, the observer requests
only kernel records from the journal for the running guest's boot ID. The
host matches this ID against the guest observation. Both sources require
the expected Linux version, U-Boot EFI message and a complete log without
failure markers. Partial output from a failed `dmesg` is retained and fails
the row. Missing journal access or missing early records also prevent a pass
when the ring buffer is empty.

The observer runs after `systemd-remount-fs.service` when scheduled.
Some images start with a read-only root. The pending file must resolve
directly under the writable Btrfs root subvolume at observation time.
The observer never remounts it or changes the image's boot arguments.
If the guest policy blocks the write or rename, the trial cannot pass.

The observer appends `--- complete` after collection and an initial
filesystem sync. Every ordinary exit after mounting attempts a final
sync and unmount, even for partial logs. Both operations must succeed
before the observer writes the trial name, boot ID and SHA-256 of the
entire ESP log to the pending file. It syncs that file before renaming
it to `esp-clean` in the same directory. The last rename relies on
orderly reboot for durability.

On return, the runner checks the same production boot again, verifies
the trial root is unmounted, then reads its `root` subvolume read-only
with log replay disabled. A pending file or absent final record fails
the trial. Keep `lab/guest.log` and `lab/esp-clean` byte for byte.
The exporter checks the record against the guest log, trial and boot ID.
Only its SHA-256 goes into the portable lab row as `esp_clean_sha256`.
Never recreate a missing record or reuse a trial directory. A record
cannot establish recovery on its own. The independent return checks
still apply.

The nested trial requires six records for direct GRUB or Limine and seven
for Fedora's shim layout. The first five must identify the configured trial
Stage 1, the board payload, its selected device tree, its decompressed U-Boot
and the default EFI application. For shim the sixth record must repeat the
shim digest. The final record must be a distinct kernel. For Limine it must
match the single distinct unified kernel on the ESP. GRUB loads its kernel
from the verified `boot.img`. The lab script does not extract that kernel.

For Limine, keep the original `limine.conf` private with the trial logs.
Before arming, the host computes the expected configuration digest using
the installer’s Boot and Root UUID replacements followed by the ESP serial
replacement. A fixed layout keeps the original digest. On return, the
host mounts the disposable ESP read-only and checks the file against that
prediction. The first kernel must still have received the original command
line because rotation runs later in the initramfs. Export compares the
original EFI and Limine file sets across both rows and recomputes the
expected digest from the saved configuration and the installation plan.

The repeated shim digest alone cannot establish that GRUB executed on the
Mac. For Fedora, the lab obtains GRUB's digest from the two matching EFI files
verified on disk. Receipt export compares this with the GRUB image executed
in emulation. It also compares the U-Boot, default EFI application and kernel
measurements across every modeled variant of the lab board. The Linux
version, absence of the ordinary QA command line and verified return to the
host are still required.

## Recover an interrupted run

If return is uncertain, retain all locks. Never start a second trial.
Once the original host is back and the controller can answer, reconcile
the interrupted run with its original output directory and executable.

```sh
python3 -B tools/firststart/lab.py --board "$BOARD" --recover \
  --out "$RESULT/lab" --deadman "$DEADMAN"
```

The command requires the original reservations for every alias and an
inactive runner. It verifies the controller and trial files against the
saved record, checks which installation is running, cancels recovery,
removes only a matching marker and loader, and checks the restored system.
It accepts an interrupted conversion of either disposable filesystem.
A successful reconciliation writes `recovered.json` and releases the
locks. If the original process exited without recording the abnormal
return, recovery first records it for the shared cooldown. It cannot
reboot the board or produce `lab.json`. If a check fails,
keep the remaining reservations and review `before.json` with the lab owner.
Observe the cooldown after any abnormal return.
