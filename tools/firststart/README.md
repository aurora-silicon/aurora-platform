# First start from a delivery image

Existing VM and Mac rows still test setup, updates and the next boot. These two
additional rows check the path from an image's own loader to Linux. They use the
same complete ZIP. The release gate requires both for **each** profile.

## Emulate the delivery

Use the signed delivery catalog, its detached `.sig` file and the complete
ZIP matching its `payloadDigest`. Keep inputs, output and logs on private storage. The only
portable results are the reviewed receipt fields. Firmware inputs, ADTs,
serial logs and handed-off trees stay in the lab. Check disk space first.
Allow 8 GiB of temporary space per active ZIP in addition to the ZIP itself.

Use Python 3.11 or newer and the [FWABI proof environment](stage2.md) with
its model data and matching Aura symbols. Put mtools, dosfstools and sfdisk
with 4096-byte sector support and OpenSSL on PATH. This command never mounts a filesystem,
accesses a Mac or invokes the hardware runner. Use a fresh output directory.

```sh
python3 tools/aurora-firstboot-qa first-start \
  --archive "$ZIP" --catalog "$CATALOG" --metadata "$INSTALLER_JSON" \
  --catalog-key "$DIST/keys/catalog.ed25519.pub" \
  --models "$DIST/keys/supported-models.json" --fwabi "$PROOF" \
  --symbols "$AURA" --stage1-symbols "$STUB" \
  --kernel-release "$RELEASE" --jobs 8 --out "$RESULT"
```

For bounded jobs, add `--batch-size N` to the first command and every repeat.
Each invocation runs up to N cases in one phase, first the Stage 1 and 2
matrix, then the U-Boot, menu and kernel continuations. N limits case count,
not elapsed time. Exit 3 means more cases or another phase are pending.
Repeat with the same private output directory and inputs. The worker count
and batch size may change. Leave the proof environment and source unchanged.
The runner preserves the ESP partition UUID and checks the ZIP, earlier
output, raw ADTs, FWABI model files, symbol builds and local runner sources
against the saved hashes in `progress.json` before resuming. It checks the
runner sources again when each phase returns. Start fresh after a source
change or with a checkpoint that predates the source hashes. A matrix
with no U-Boot handoff stops with exit 1.
Each continuation batch rebuilds a fresh boot disk from the ZIP.

A failed case stays in the results while other cases continue. Only exit 0
creates the guest overlay. The lab row is still required. On an interrupted
batch, changed inputs or output mismatch, keep the diagnostic files and start
in a fresh directory. A checkpoint cannot serve as a receipt.

Use the public key and model inventory from the reviewed distributions
checkout. The verifier reads the signature at `$CATALOG.sig`, checks every
model including holds and requires every part URL to identify the same
release as the ZIP. It verifies every part and the complete ZIP in
one pass. `delivery.json` records the profile, tag, repository, catalog and
ZIP identities for later matching. This offline check also works when
every model is held. It never enables an offer. A metadata-only
`-models65` tag is eligible alongside the original ZIP tag only if every
signed metadata URL identifies that refresh in the same repository.
Pass the installer metadata to model the delivered ESP size. The verifier
matches its digest on every signed row, checks the profile, package and
partition layout and passes the same sector count to Stage 1 and U-Boot.
The signed Boot partition size must equal the length of `boot.img`.
After assembly the runner reads back the GPT, including its checksums,
partition ranges and types, and the FAT32 sector counts before U-Boot starts.
Export compares the signed installer, catalog and Boot image with the lab plan.
A 500 MiB EFI partition uses 128000 sectors of 4096 bytes. The two-ESP
rehearsal accepts that value via `trial.py --esp-blocks 128000` for the
guest. Its host ESP remains 512 MiB. Omitting the metadata retains the
512 MiB model. If the trial used signed metadata, export checks this default
against the installer even when the model used only a catalog or ZIP digest.
Rerun the model with `--metadata` if the sizes differ. A signed trial missing
the installer size requires new trial evidence. The dedicated lab ESP may
have a different capacity and must keep that capacity through the trial.
The model reproduces partition length without reproducing the absolute
disk offsets or the physical SSD.

For an independently authenticated
digest or a smaller diagnostic run, replace the catalog and metadata options with
`--payload-sha256 "$CATALOG_DIGEST"`.

The model list must be the reviewed release inventory. The runner expands
all public FWABI CPU/GPU pairs for each model and crosses both J700 encoders
with reader present and absent. Some GPU-only configurations have identical
ADTs. The model supplies GPU identity registers where supported. Coverage of
core-count selections does not establish working graphics or individual fuses.

* With `--stage1-symbols`, `matrix.py` configures the ZIP's raw Stage 1 for
  an unarmed boot on each model. It requires a matching ELF in
  `$STUB/build/aura-raw.elf`. Stage 1 selects the installed board payload
  on a disposable GPT disk. The runner checks its bytes at entry, then
  supplies the observed command line and variables to the image Stage 2
  on a fresh copy of the same model. Omitting this option starts directly
  at Stage 2 with the ZIP's Stage 1 version and virtual ESP partition UUID.
  Keep the same starting stage across the whole matrix. For release
  evidence, run every case with `--stage1-symbols`. A Stage 2 start can
  miss a rejected CPU configuration before the first storage read.
  The runner checks the measured image tree, decompressed U-Boot, its entry,
  its first branch, both firmware versions and the chosen ESP. The
  [Stage 2 details](stage2.md) explain how to compare a different modeled
  system version in a separate diagnostic run.
* `chain.py` reopens the ZIP, checks the recorded identities, and builds a
  4 KiB GPT disk with the same ESP UUID, EFI files and intact `boot.img`.
  It reads the original filesystem UUID from the header of `root.img`.
  The virtual disk omits the root partition. A new Unicorn instance restarts
  at the measured U-Boot entry with the recorded x0, exact handed-off DTB
  and exact U-Boot. The model provides memory mappings, power, clocks,
  mailbox and a private NVMe overlay. No EFI payload is jumped to directly.
* The U-Boot run must transfer the complete expected EFI application and
  branch into its measured entry point with matching ARM64 instructions
  and an EFI system table. The emulator then requires adjacent formatted
  CPU and kernel banner records, the board's
  machine name and the U-Boot EFI vendor. The stop is before device probe.
  On arm64 the current kernel preserves the physical FDT pointer in x21.
  At the first high virtual instruction fetch the runner records this
  pointer. It saves the tree in `linux.dtb` and checks the selected ESP,
  EFI metadata and the ordered SHA-256 measurements of the board tree,
  U-Boot, EFI menu and kernel. A direct Stage 1 run also requires its
  measurement of the board payload. On Fedora the firmware records shim
  twice. The runner separately checks the complete GRUB transfer and
  requires the observed entry into GRUB after shim. For Limine the runner
  reads the first menu entry and finds its unique unified kernel image
  (UKI) in the selected ESP. The current model requires a contiguous
  file. It tracks each 4 KiB block, including repeated reads of the
  header, and checks that the guest enters the measured EFI application
  after Limine. Linux must report the same UKI digest and the original
  embedded command line including the final NUL. A changed logging option
  fails even when Linux prints the expected version.
  Keep each EFI transfer's byte count and first
  and last 4 KiB block. Export checks these against the source sizes,
  selected ESP and private write overlay. Where the UART prints EFI
  digests, their order and prefixes must agree with the Linux tree.
  Older diagnostics without transfer lengths or the Limine UKI record
  cannot qualify.
  For GRUB, export also compares the original EFI directory from the model
  and the lab plan, including the fallback loader and vendor configuration.
  An identical GRUB executable can select a different Boot filesystem through
  a different configuration file. A missing selector, an added EFI file or
  conflicting FAT path spellings invalidate the comparison. Board-specific
  Stage 2 and the trial installation IDs are checked separately.
  With standalone GRUB or shim the emulator hashes the Linux EFI initrd from
  mapped guest memory at the printk stop. Export requires one consistent
  size and digest per selected kernel within the delivery. This tests
  selection consistency. A separate comparison with the unmodified
  boot filesystem establishes whether the bytes match the shipment.
* The Linux command line in the final tree must select the original
  `root=UUID=…` and `rootflags=subvol=root`. Reject duplicate selectors
  and QA overrides. Single-user, rescue and emergency entries do not
  qualify even if the kernel and root match. NixOS uses GRUB, `root=fstab` and an init path under
  `/nix/store`. Export checks this exception against the profile. Early
  kernel messages cannot prove that the initramfs resolved or mounted
  the right root. The internal trial checks the mounted filesystem.
  At execution and again during export, compare both firmware labels,
  both boot identifiers, both loader versions and the ESP with the
  Stage 2 tree. The Aurora and Asahi aliases must agree across both trees.
  Only a nested trial may carry a trial path, which must also be unchanged.
  The runner counts enabled CPUs in the Linux tree, checks that their
  register IDs and phandles are unique, and requires exactly one reference
  per enabled CPU in the CPU map. The count must match the selected variant.
  Export rereads the ordered measurements and CPU count from the saved
  Linux tree. It compares board compatibility and the entire CPU subtree
  with the Stage 2 tree. Every board must preserve all DART nodes, including
  unreferenced ones, and its IOMMU routes through EFI. Device and parent
  status must also match. J700 adds the encoder and reader nodes. This
  comparison cannot establish that a bank answers on physical hardware.
  Rerun older captures without these records or the direct Stage 1 handoff.
  The J700 handoff check independently rejects active encoder-1 DARTs,
  a missing working encoder-0, an inconsistent reader and malformed mappings.
  It also checks both pairs of DART banks from the ADT independently of
  the codec links. A detached enabled bank is still visible to Linux.
  Direct runs repeat this inspection on the final Linux tree after EFI.
  The reader, encoder, active DARTs, tunable counts and findings must agree.
  The runner continues collecting other diagnostics even when one case fails.
* Check `matrix/matrix.json`, `chain/chain.json` and each failing case's
  `stage2.log`, `uboot.log`, JSON and stderr. Return code zero requires
  both stages green. On the current Beta 4 signed deliveries, five variants
  stop before Linux: `j833ct` 10-core (`10c-10g`, Stage 1 topology rejection),
  `j873s` 15-core and 18-core (`15c-16g` and `18c-20g`, Stage 2 missing
  `dcpext0` alias), and `j575d` 28-core and 32-core (`28c-60g` and `32c-80g`,
  U-Boot unsupported `t6032`). A reduced model list is useful for diagnostics
  and will fail release validation. `menu.py` on its own uses QEMU virt and
  AAVMF. Its output cannot provide either required row.

CPU state outside the specified handoff is reconstructed. Storage and display
responses are modeled. Failures on unmodeled peripherals such as USB and
keyboard can appear in the logs. The result cannot establish physical register
access, firmware behavior, the SError itself, the first root mount, the picture
or input. Retain the original captures for review.

## Rehearse the one-shot path offline

Run this before qualifying an internal trial. Use the image Stage 1 release
debug archive for `STUB`, with its raw ELF at `build/aura-raw.elf`.
Use the same authenticated ZIP digest and Stage 2 symbols as the matrix.
Select the lab board and a supported CPU/GPU pair, for example J473 below.

```sh
"$PROOF/venv/bin/python" -B tools/firststart/trial.py \
  --fwabi "$PROOF" --symbols "$STUB" --stage2-symbols "$AURA" \
  --archive "$ZIP" --payload-sha256 "$CATALOG_DIGEST" \
  --board j473 --variant 8c-10g --kernel-release "$RELEASE" --out "$REHEARSAL"
```

To rehearse a specific offline installation prepared by `lab_stage.py`,
add `--provision "$STAGED" --metadata "$INSTALLER_JSON" --esp-blocks "$BLOCKS"`.
Use the same ZIP and installer JSON as the staging command. Restage older
rotating-ID outputs missing the top-level `image_esp_serial` field. Specify the
installer EFI size in 4096-byte sectors. The runner compares the configured
Stage 1, board loader, EFI files, Boot image and install settings against the
image and staging record. It uses the staged guest ESP files and checks the
FAT serial and the guest BOOT partition UUID when specified by install-ids.
The modeled disk ends after BOOT. It cannot test Root or actual ID rotation.
A successful rehearsal never substitutes for a physical return.

The rehearsal builds a private GPT disk with two FAT32 ESPs. Both stubs
use the ZIP's raw Stage 1 code, with separately configured targets. The
model supplies NVMe block operations. The loader reads its own GPT and
FAT directories, writes and flushes the spent marker and reads it back.
The job checks the inner loader bytes at entry, the actual ESP read for
each start, the selected Stage 2 and a fresh start back on the original
ESP with no second write. It preserves the inner command line and ordered
variables for the Stage 2 run, checks the trial path and selected ESP in
the resulting tree, and continues through the normal menu to Linux.
Omit both `--stage2-symbols` and `--kernel-release` for selection only.

Each loader starts in a fresh hardware model. In a full rehearsal all
stages see the same GPT. Both ESPs contain identical EFI applications.
The second ESP contains the image's menu configuration. The runner checks
the menu's NVMe sectors against the second partition as well as the file
digest. U-Boot can update the trial ESP or a file such as `grubenv` in
the trial boot partition. Writes to the host ESP or outside both trial
partitions fail the rehearsal. The Linux tree must also record
the configured trial stub and the board payload before the other four
measurements. Fedora has a seventh record for the second shim measurement.
GRUB must also come from the trial ESP. Keep the private sector and tree
records for review.

Stage 1 persists the spent marker. U-Boot writes go to a private overlay
discarded before the next Stage 1 start. The last step checks loader
selection even if menu execution fails. It stops at the original Stage 2
entry. The test cannot qualify a physical watchdog, real SSD, installed
host stub, return to userspace or recovery controller. `trial.json` is
diagnostic and cannot supply a lab receipt.

## One internal SSD trial

Read [staging and recovery](LAB.md) first. The offline staging command
prepares the ZIP's boot files, verified filesystems, install IDs and observer
in a new directory. It requires the signed installer metadata and the
actual reserved partition IDs. It never writes disks or acquires locks.

This row needs a previously provisioned **disposable** internal installation and
a tested independent one-shot recovery controller. The current runner accepts
only J316s, J473 or J615. It takes the lab locks (`--swarm-dir` or `$AURORA_SWARM_DIR`) for every alias before SSH.
It never partitions storage, changes the default boot target, rewrites a host
GRUB entry or installs the image over an existing system. Running the commands
below requires the lab operator's authorization for that board.

Follow [the provisioning, trial and recovery procedure](LAB.md). The
disposable ESP is FAT32, Boot is ext4 and Root uses the Btrfs subvolume
`root`. Only the disposable root gets an observer. Keep the EFI and boot
files and the command line intact. The independent controller must report
`idle BOARD NONCE` before arming and after disarming. A clean return requires
`complete BOARD NONCE` to disarm an unexpired timer atomically. Cancellation
is reserved for cleanup and recovery. Test doubles provide offline checks only.

Execution requires the shared prestart script to approve the measured
guest files and the qualified site unit. See [lab prerequisites](LAB.md).
A 420-second return timeout keeps the locks. The independent controller
requires at least 600 seconds of observed silence from the trial start
or most recent reply and must confirm the pending trial again before any
recovery attempt.

During inventory or trial, the runner reads the Mac's system and stub firmware
from the chosen device-tree properties. The first two lines show both versions.
Unknown labels require an exact iboot1 or iboot2 version. The guest uses the
same reader and must agree with the original and restored hosts. The lab record
includes both versions, the observed Stage 2 version and a UTC timestamp.
An older firmware pair provides regression evidence only. The observer returns
before setup, so this trial cannot substitute for setup and a second start
on the required physical Neo variants.

The default stub consumes a unique `aura-try` marker before starting the
image's raw Stage 1. Only its installer configuration block is filled for
the test ESP. That loader selects the image Stage 2, U-Boot and normal menu.
The installed stub is still the first entry point. In this nested boot the
outer Stage 1 version wins in `/chosen`, while the configured inner ESP wins.
Check the trial image hash, spent marker, trial path and ESP together.
The test does not exercise installation of a new boot policy by Recovery.

The host checks three distinct boot IDs, saved boot state, loader hashes,
the guest root and ESP, kernel and EFI evidence, and the recovered production
system before writing `lab/lab.json`. If recovery is uncertain the locks stay
held. Use `lab/before.json` to identify the exact trial, confirm the controller
state, recover the default system and check its boot state and hashes before
releasing the locks. Never retry on top of an armed or unknown marker.
A timeout, changed target or missing observation yields no pass.

Restage older overlays. The disposable guest must be able to update
`/etc/aurora-firststart/esp-clean.pending` on the writable root and
rename it after ESP sync and unmount. Keep the resulting `lab/esp-clean`
with the exact guest log. Attachment and export require every profile
to have its own directory. The release gate requires the lab record's
`esp_clean_sha256`. See [lab setup and return checks](LAB.md).

## Attach to the existing QA receipt

To keep reviewed family evidence, gap notes, scope and separate Neo records,
use the schema-1 receipt as a read-only input. Supply one run directory per
profile. Each run needs its catalog-backed `delivery.json` and a matching
signed installer trial. Set `--lab` to the lab that ran the SSD trial. Existing
family rows keep their own lab names.

```sh
python3 tools/aurora-firstboot-qa receipt --lab ryan-lab \
  --base-receipt "$REVIEWED_QA" --first-start "$PROFILE=$RESULT" \
  --out "$RECEIPT"
```

Use a base with no `first_start` fields. Each profile needs its repository,
tag and all seven family rows. Use a catalog run that recorded
`delivery.json` and a matching lab trial with the signed installer metadata.
The exporter checks the profile, repository, tag, ZIP and original catalog
against the run and trial records. A later Testing catalog can be re-signed.
The release tools separately verify any `testing_catalog_sha256` on the
reviewed receipt. This mode refuses raw QA files, `--gap-issue`
and `--evidence`. To build the family rows from raw results, use this form.

```sh
python3 tools/aurora-firstboot-qa receipt --lab ryan-lab \
  --gap-issue "$GAP_ISSUE" --evidence "$EVIDENCE" \
  --first-start "$PROFILE=$RESULT" --out "$RECEIPT" "$HW_RESULT" "$VM_RESULT"
```

In either form, repeat `--first-start` once per profile.
Use a new receipt path for every attempt. Keep the complete run directory.
The exporter writes compact UTF-8 JSON. It checks the distribution
gate's 2 MiB limit before creating the file.
The CLI and distribution gate pin the same FWABI board and CPU/GPU
inventory. Update both pins together after reviewing a roster change.
The QA command rechecks the raw emulator
logs, handoffs, EFI entry, recorded guest boot and return evidence before
exporting hashes. Each run must use the same raw Stage 1 template as
the lab trial. Configuration differs because each environment has its own
ESP partition UUID. Older captures without entry measurements require a
new run. Rerun captures missing the image root UUID or guest mount fields.
The image UUID must match the lab plan before any install-time changes.
A catalog run must match the QA profile, repository and tag.
If the release catalog names installer metadata, prepare the lab trial
with that metadata. The release gate requires its digest on every model.
For these trials the exporter includes
`first_start.metadata_sha256` from the matched lab plan. Keep this digest
when promoting or restoring the same image. A changed installer can specify
a different ESP length even when the ZIP is identical.
Review the private records before approving the receipt. The distribution scripts check
the required roster and bind every row to the signed catalog. A family gap
cannot substitute for either row. The separate real-device Neo checks still
apply at promotion.

Run offline tests from the platform repository root.

```sh
python3 -B -m unittest discover -s tools/firststart
python3 -B -m unittest discover -s tests -p test_firstboot_qa.py
systemd-analyze verify tools/firststart/lab-guest.service
```

For a private one-line-per-board report, including successes on other
variants of a failing board, use the joined matrix and chain output.

```sh
python3 -B tools/firststart/report.py "$RESULT" > "$RESULT/models.tsv"
```

Add `--diagnose` to check raw and modeled ADT identities across all
recorded cases, including failures. Each board must use one distinct raw
ADT and only GPU variants may share a modeled tree. The release exporter
also checks these identities. The diagnostic requires a complete set of
tree hashes. It verifies retained log digests before describing recognized
topology, FDT alias and U-Boot stops, including whether storage I/O had
begun. The TSV counts and pass criteria stay the same. An early stop in
this model does not establish the behavior of the physical device.


Use `--verify-passes` to recheck the evidence for individual Linux starts
in a complete delivery matrix, even if another model stopped. This includes
the diagnostic checks above, then replays the exporter's checks on each
passing record, including its direct Stage 1 selection, loader transcripts,
EFI transfers, final Linux tree and command. Use the original private
directory. This reads the catalog run record without rechecking a signature.
It does not write an overlay or a receipt.

```sh
python3 -B tools/firststart/report.py --verify-passes "$RESULT"
```

Exit 0 means the full emulation passed. Exit 1 keeps a held matrix on hold
and prints the verified counts with all failure rows. Exit 2 means the
evidence could not be verified. The lab trial and release checks remain
mandatory in every case.
