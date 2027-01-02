# Replaying the image loader

This component of first-start QA runs the selected raw ESP image in the private FWABI
Unicorn machine model. Keep the entire output directory private. The device trees
and UART logs can contain machine information. No live Mac, guest mount, root
privilege or network connection is needed.

Use the Python environment of the FWABI proof tree, with Unicorn 2.1.4 and
pyelftools. It needs `tool/emu.py`, its ADT, FDT, model and fill modules, the
private donors and firmware metadata, and the sibling `tmp/rawall` ADT index.
Use an independent, reviewed copy of the distribution model catalog and a
fresh directory for results. `ESP` is the extracted image's `esp` directory.

```sh
export PYTHONDONTWRITEBYTECODE=1
"$PROOF/venv/bin/python" tools/firststart/matrix.py \
    --fwabi "$PROOF" --esp "$ESP" --models "$DIST/keys/supported-models.json" \
    --out "$PRIVATE/matrix" --jobs 9 --symbols "$AURA" --esp-partuuid "$PARTUUID"
```

`PARTUUID` is the test disk's GPT ESP partition UUID. The adapter appends
two Stage 1 configuration lines in guest memory for this simulated handoff.
It checks the exact UUID and Stage 1 version in the resulting `/chosen`.
The image file remains unchanged. Omitting `--esp-partuuid` runs a loader-only
probe with no Stage 1 variables and cannot establish ESP selection.

Add `--stage1-symbols "$STUB"` to execute the installed raw Stage 1
before Stage 2. The runner matches the ZIP template against the ELF's
`.init` and `.text`, configures its ESP and installed filename, then checks
the selected bytes, allowing only the raw loader's run-base field to change.
It requires an unarmed start with exactly one next-stage measurement and
keeps `direct.log`, `direct.cmdline` and `direct.vars` for review. U-Boot
and Linux use a separate disk built with the same partition identity.
Only the nested rehearsal in `trial.py` keeps both ESPs on one GPT.

In direct mode both loaders receive the model's DRAM size in the revision
3 boot arguments. FWABI leaves this field empty. Aurora otherwise infers it
relative to a fixed 32 GiB base, overestimating the size on machines with
DRAM at 1 TiB. The model checks the address range, records the supplied
size and requires the same ADT and firmware pair at both stages. No memory
or device state from Stage 1 is carried into Stage 2 beyond the observed
handoff data.

The catalog drives coverage. The runner expands each board into every CPU and
GPU combination from FWABI. J700 additionally runs with each reader
choice and each encoder choice independently. The matrix verifies the regular
and CTXR files agree where both apply. It checks the source ADT name, the
selected image DTB measurement, the modeled ADT digest, the handoff DTB,
register arguments and the decompressed image U-Boot byte for byte in guest
memory. It observes execution of U-Boot's first branch. The machine model
supplies startup state from private templates and donors. It simulates
privileged instructions, device polling, secondary CPUs, storage and display
processor responses. It cannot demonstrate that physical register accesses
succeed.

Use a Stage 2 symbol build that matches the image compiler, source revision,
options and loader layout. The directory supplied to `--symbols` must contain
`build/aura-raw.elf` and `build/aura.bin`. The default is `$PROOF/aura-b23.2`.
If the full prefix matches, the report records `exact`. Otherwise `hook-offsets`
means the adapter checked the machine model's hook locations against instruction
prefixes after masking link-time relocations. This weaker check permits a
locally rebuilt symbol map when the package omitted its ELF. It does not prove
full binary equivalence. The emulator always reads its Stage 2 executable,
compressed U-Boot and DTBs from the specified image. A symbol mismatch stops
the row. Rebuild the symbols with the matching compiler before retrying.

To reproduce a single case, use the same inputs and a new private directory.

```sh
"$PROOF/venv/bin/python" tools/firststart/stage2.py \
    --fwabi "$PROOF" --symbols "$AURA" --boot "$ESP/m1n1/boot-j700.bin" \
    --board j700 --variant 6c-5g --reader noreader --encoder ave1 \
    --out "$PRIVATE/replay" --esp-partuuid "$PARTUUID"
```

The result records both system and OS firmware labels and raw boot identifiers.
At U-Boot entry the adapter compares both lines from Stage 2 with the handed-off
device tree. If both property namespaces are present they must agree. An
unrecognized label remains unknown. Use the accompanying raw identifier
when comparing runs.

For a diagnostic comparison, repeat the single case in a fresh directory
and add `--system-iboot "$SYSTEM_IBOOT"`. Use the raw system identifier
from a private measurement. This changes only the system version string in
the model's chosen node, keeping the stub version and field length fixed.
To start at the image stub, also supply `--stage1-symbols "$STAGE1"`
and `--stage1-version "$VERSION"` with the image ESP and its partition ID.
This mode requires the indexed board ADT. Both stages see the same
substitution. The report records the ADT hashes before and after it.
Compare the first hash to the original case and verify the version lines
in each log, including on an early stop.
The loader can branch on the string, but no new firmware executes.
The `diagnostic-version-input` scope is excluded from the release matrix.

`stage2.py` reports whether U-Boot entry occurred and lists handoff regressions
separately. `matrix.py` fails on any regression or missing evidence. An active
J700 encoder 1 DART with setup tunables reproduces the hazardous handoff seen
in the field. The diagnostic counts entries and records no tuning values.
The model does not simulate the physical SError. Revisit that guard when a
qualified loader and kernel can safely power and program the encoder.

`matrix.json` and per-case JSON files are scoped to `fwabi-uboot-entry`. A
PASS here still requires continuing U-Boot through the image menu and kernel
and running a recovered internal-SSD trial before release. Never relabel a
component report as full first-start evidence.

Run the offline tests with `python3 tools/firststart/test_stage2.py`.
