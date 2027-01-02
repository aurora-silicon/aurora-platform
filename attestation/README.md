# Aurora TPM_GUEST lab verifier

This reference service answers a narrow question. Did the pinned P-256 key sign this fresh challenge with the expected boot PCRs and the approved log? A successful answer carries the lab profile and release name. It confers no game entitlement. Treat a timeout, refused boot or missing TPM as no evidence. Only a returned decision on a received quote counts as a verifier result.

## Run the local tests

Use Python 3.11 or later with cryptography and cbor2. From this directory run `python3 -m unittest -v`. The tests start an HTTP server on loopback, generate software keys in memory and send signed synthetic quotes. No host TPM, system changes or internet connection are required.

## Prepare reference values offline

The profile uses [CoRIM draft 12](https://www.ietf.org/archive/id/draft-ietf-rats-corim-12.html) with one inline CoMID and [COSE Sign1](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.2). Prepare a trusted directory for one device, release and AK. Do not accept any of these files from the client.

* `manifest.json` contains `release` (a unique string), `expires` (Unix seconds) and `values` with exactly four lowercase SHA-256 hex strings. For the P1b signed image, hash the Stage 2 body covered by the outer signature as `stage2`. This includes the inner payload signature and compressed payloads. Exclude the outer signature record, length and footer. For `uboot`, decompress the U-Boot gzip member and hash the complete seeded binary that the monitor measures at its entry point. Hashing the gzip bytes here gives a different PCR 0. Compute `uki-authenticode` using the EFI Authenticode algorithm and `db-der` over the authorized certificate in DER. The UKI binds the embedded kernel, initrd and command line. This subset omits the full release inventory.
* `publisher.pem` is the independently trusted P-256 reference signing public key. Run `python3 reference.py manifest.json publisher.pem request.bin` in this directory. On the offline signer verify the inputs and sign the exact request with ECDSA P-256 and SHA-256, hashing once. Return a 64-byte, big-endian, zero-padded r followed by s. Run `python3 reference.py manifest.json publisher.pem release.cbor --signature response.bin` to validate and wrap the signature. Only public material enters the verifier. Pin one currently authorized release, replace the directory atomically and restart to revoke it.
* `ak.pem` is the enrolled AK public key. Authenticate this binding separately. No EK chain, activation or Apple key attestation is implemented.
* `policy.json` is a local installation record with three lowercase SHA-256 hex values. `stage1-coih-sha256` hashes the decoded bytes of the approved Stage 1 LocalPolicy hash. `event-log` hashes the exact approved firmware log. `pcr1` is the approved final SHA-256 PCR1 value. Approve these independently on a controlled boot. Keep each record private. Never learn these pins from the quote being checked. Different logs, even legitimate differences across reboots, require fresh approval.

## Collect and verify

Run `python3 verifier.py /path/to/pins`. This single-process reference endpoint binds only to 127.0.0.1 port 8099. Use a dedicated authenticated tunnel for another host. Keep the development server off public networks. Do not share its nonce store across workers. It allows 256 outstanding one-use challenges with 60-second lifetimes. One instance handles one enrolled device. On the enrolled Linux guest run `aurora-quote /path/to/ak.ctx` with access to the TPM resource manager, securityfs and a writable runtime directory. The client requires tpm2-tools and an existing context for that boot.

1. POST an empty body to `/challenge`. Read the release and the 32-byte hexadecimal nonce.
2. POST JSON to `/quote` with that `nonce` and three base64 fields, `msg` (TPMS_ATTEST), `sig` (TPMT_SIGNATURE), and `log` (binary_bios_measurements). The request limit is 2 MiB.
3. Consume the verdict at the verifier over a trusted connection. Do not trust the client's printed result. No signed portable result token is issued.

For the original P1b profiles, the [Linux firmware log](https://docs.kernel.org/security/tpm/tpm_event_log.html) starts after the monitor extends PCR0 and PCR1. This profile reconstructs locality 3, the approved Stage 1 binding, Stage 2 and U-Boot before replay. It pins the terminal PCR1 because the DT event is missing. It checks exactly one SHA-256 bank, PCRs 0–7, 9, 12 and 14, SecureBoot=1, the db authority and a single authorized UKI. It rejects additional applications. The base profile omits PCR10. No profile proves IMA coverage, FEX execution, DMA isolation or counter freshness. An owner controlling the attesting key could fabricate matching evidence. This service does not establish exclusive SEP custody. It uses standard TPM objects and a separate HTTP API. See [Keylime measured-boot policy](#keylime-measured-boot-policy) below for Keylime 7.14.3 compatibility.

For packaging, the optional Makefile targets `install-attestation-client` and `install-attestation-verifier` stage the respective tools under DESTDIR. They leave boot policy and installed services unchanged.

## Optional fixed IMA inventory

For a separate controlled test, add the fifth value `ima-inventory`, the SHA-256 hash of the exact bytes of an independently approved `inventory.json`. The file is an ordered JSON array of two-string arrays containing the file name and lowercase SHA-256 digest. Start with `boot_aggregate` and include at least one module. Include every measured item in order. Any additional files, alternate order, missing events or unsupported templates fail closed. This experiment requires a stable early boot sequence. The fixed list is unsuitable for a changing desktop.

Use `aurora-quote --ima /path/to/ak.ctx` only with a trusted verifier. The IMA log discloses private file paths. This profile requires the Linux `binary_runtime_measurements_sha256` little-endian ima-ng format, with SHA-256 file digests and a signed quote including PCR10. The additional JSON field `ima` carries the base64 log. The verifier checks each template digest, the inventory and the recomputed PCR10 in the signed quote. The total size limit still applies. A changing log during collection can cause rejection.

Require independent evidence that the booted kernel and policy measure all relevant loads before drawing conclusions. A local refusal before measurement generates no guarantee of a changed quote. The tests simulate a measured module change and omitted or spliced evidence. These tests do not qualify a physical Mac.

## Combined firmware log with IMA

Use the separate `https://aurorasilicon.org/attestation/lab/combined-ima/1` profile only when Linux receives one continuous log from the monitor through EFI. This is a fixed lab configuration. A guest cannot select the profile. The signed reference fields determine it.

1. Include the four image and certificate digests above, `ima-inventory` and `event-log` in the manifest. The last digest covers the exact approved binary firmware log, including the locality record. Prepare the signed CoRIM using the same offline procedure. Exact log and inventory hashes can vary by installation or boot, so this profile may require separate approvals for a single release.
2. In `policy.json` provide exactly `stage1-coih-sha256` and `device-tree` as lowercase SHA-256 hex strings. The second is the digest of the tree measured at the monitor handoff. A later Linux device tree may have changed. Keep both pins private and approve them independently.
3. Prepare the fixed IMA inventory described above. Its first digest must be SHA-256 over the concatenated SHA-256 PCR values 0 through 9 after firmware replay. Run the client with `--ima`.

The verifier requires locality 3 followed by Stage 1, Stage 2 and U-Boot in PCR 0 and the device tree in PCR 1. It replays each extension once, including later EFI events in PCR 1. It requires the PCR 7 separator between the Secure Boot variables and the db signing authority. It reserves PCR 10 for IMA. A missing early log, extra locality record or mismatched aggregate fails verification. There is no fallback to the P1b terminal PCR 1 value.

The profile covers the same quoted PCR selection as P1b with IMA. The approved firmware log also contains records outside that selection. Those PCRs are not directly authenticated by the quote. A successful lab result makes no assertion about Apple key attestation, exclusive SEP custody, DMA isolation or game compatibility.

## Combined firmware log with IMA and quoted UKI sections

Use `https://aurorasilicon.org/attestation/lab/combined-ima/2` to include SHA-256 PCR 11 in the AK signature. This profile adds one field, `uki-pcr11`, to the six signed values in version 1. Enter the final 32-byte PCR value as lowercase hex. Keep the same two local policy pins and the fixed IMA inventory. Prepare and sign a new CoRIM. Version 1 signatures remain valid only for version 1.

Derive this value independently from approved release artifacts and the exact measurement order of the deployed stub. For the six-section lab UKI, start with 32 zero bytes. Process `.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname` and `.sbat` in that order. For each section, extend first with SHA-256 of its ASCII name plus a single zero byte and then with SHA-256 of the measured section contents. Each extend replaces the current value with SHA-256 of the current value concatenated with the digest. Validate the resulting log and any later measurements in a controlled boot. Never adopt the candidate's measurements as the approval record.

On the enrolled test system, run `aurora-quote --ima --pcr11 /path/to/ak.ctx`. The client requires both flags and a matching challenge. The verifier derives the required selection from the publisher-signed fields, checks the full log and PCR 11 pin, and verifies the quoted aggregate including PCR 11. An empty PCR 11, an extra extension, or a quote omitting PCR 11 fails this profile. A machine with additional measurements in PCR 11 needs its own approved reference and log. This remains a lab profile with the same enrollment and platform limits.

## Compare Stage 1 with a combined quote

Use this diagnostic endpoint to test the [Stage 1 verifier](sep_stage1/README.md)
alongside the combined UKI profile. **It always refuses hardware admission.**
The proposed v1 device challenge commits to the server nonce, enrolled key and PCR
composite. Anyone with those public inputs can compute it. A match alone
cannot prove exclusive monitor control of the device proof or the quote key.
The lab quote still uses P-256 and the reference
still uses its lab publisher. Hybrid signing here covers only the Stage 1
manifest. No production enrollment, protected transport or DMA isolation is
implied.

Run the tests with OpenSSL 3.5 or later providing ML-DSA-87. The optional
`make install-attestation-stage1 DESTDIR=...` stages the verifier and its
Python dependencies from this repository. It does not install credentials,
start a service or change the default installation.

Use a private, independently provisioned directory for **one device and one
release**. Keep the existing combined UKI pins at the top level. Place the
following operator inputs under `stage1/`. Do not accept these files from an
HTTP request. Keep the enrollment directory and logs out of public artifacts.

| Files | Operator checks |
|---|---|
| `manifest.json`, `keys.json` | Platform hybrid manifest and independent signing keys for the selected channel. Its release ID must equal the approved reference release. Use SPKI DER SHA-384 pins. |
| `stage1.macho`, `prefix.bin`, `payp.bin` | Exact approved Stage 1 and its IM4P envelope parts, including an empty suffix file where applicable. |
| `roots.json`, `leaf.der`, `issuer.der` | Pinned trust anchors and enrolled dcrt chain. Both leaf expiry exceptions are disabled. |
| `localpolicy.im4m`, `fuos.im4m` | Signed policy and installation receipt. Check the SHA-256 of the raw 48-byte coih against the first measured event. |
| `device.json` | Private integer fields `expected_ecid`, `expected_chip` and `expected_bord`. Require independent confirmation for the enrolled platform before setting the boolean `osks_oracle_confirmed_safe`. Leave the service unconfigured without that evidence. |

### Offline review before device enrollment

Take the release ID and channel from the independent release approval. Supply
the matching channel pins separately from the downloaded manifest. Both
commands exit without listening, requesting a challenge or reading a device
identity, policy file or attestation key.

```sh
python3 stage1_service.py "$pins" --channel "$channel" --check-image "$release"
python3 stage1_service.py "$pins" --channel "$channel" --check-release "$release"
```

The first command needs just `stage1/keys.json`, `stage1/manifest.json` and
`stage1/stage1.macho`. The image must be the exact uncompressed
`aura-boot.macho` selected for installation. The distribution v1 profile
uses Ed25519 and ML-DSA-87 in order, with their public keys and declared
record sizes of 128 and 7261 bytes respectively. Each ASIG frame occupies
8192 bytes including zero padding. The v1 signatures cover the payload,
excluding the signature records. The verifier reconstructs both frames
from the verified keys and signatures and checks the exact used sizes.
The service also matches any signed chip and board IDs to the enrolled
device. Offline comparison has no enrolled identity or rollback floor.
Neither this check nor the detached JSON size proves the layout of a linked
boot image.

The second command also requires the top-level `manifest.json`,
`publisher.pem`, `release.cbor` and `inventory.json` from the combined UKI
lab profile. It verifies the signed reference, the inventory commitment and
the shared release ID. Keep these files private. The lab log reference can
depend on the individual installation.

Exit zero yields a private comparison receipt with the image SHA-384,
exact manifest file SHA-256, channel and earliest expiry in Unix seconds.
Compare each entry in `asig_sha256` to the SHA-256 of the complete padded
frame for that algorithm from the independent release build.
`lab_reference` is `unchecked` for the first command and `matched` for the
second. Compare both digests with the independently reviewed package.
A nonzero exit yields no receipt. Even a match leaves
`hardware_admission` false. It cannot establish enforcement of a Stage 2
key by the installed loader or authorize a Recovery visit.

### Run the loopback service

Run `python3 stage1_service.py /path/to/pins --channel edge` for an Edge
test. This replaces the original loopback listener for that test. Send
the usual combined fields to `/quote` with one additional field,
`attestation_der`, containing the base64 device response. A request with
a recognized nonce spends it even when evidence decoding or appraisal fails.
The existing quote-only client cannot provide the device response.

The proposed [monitor binding v1](https://github.com/aurora-silicon/aurora-platform/pull/89)
uses the raw 32-byte challenge N for TPM extraData. The signed device
challenge must be SHA-256 of the following bytes concatenated in order.

1. ASCII `Aurora/EL2/AK-Binding/v1` and one zero byte.
2. N.
3. SHA-256 of the enrolled P-256 AK in DER SubjectPublicKeyInfo form with
   the named curve and uncompressed point.
4. The 32-byte pcrDigest from the authenticated quote, checked against
   replay of SHA-256 PCRs 0–7, 9–12 and 14. Include this digest once.

There is no fallback to N for the device response. This verifier checks
the evidence only. The monitor calls and their allocation remain proposals.

An incomplete proof returns HTTP 400 and `REJECT`. If both component checks
succeed the response also reports `stage1` and `quote` as `verified` and
gives the reason `quote-key-binding-unproven`. Never treat either component
as authorization. The verifier omits private device details from the response.

## Linux-native collector (`aurora-attest-collect`)

`aurora-attest-collect` reads kernel security posture (`/sys/firmware/aurora/boot_security/*`, BPF LSM, lockdown, `kexec_load_disabled`, `module.sig_enforce`), read-only `/dev/sep-key` system-key public keys and `oskc2` certification requests (`--sep-syskeys`, `--sep-certs` with optional `--cert-salt <hex>`), read-only `/dev/sep-pnon` boot-policy queries (`--sep-pnon`: blessed digest `0x0E`, Owner Identity Certificate `0x26`, and booted LocalPolicy IM4M `0x36`), and monitor-bound v1 attestation bundles from `/dev/aurora-attest` (`--monitor --nonce <64-hex>`). Raw blobs and per-device key digests are omitted unless `--include-blobs` is passed. Missing, permission-denied, or prerequisite-unmet device paths emit structured refusal JSON and return a non-zero exit status when explicitly requested.

## Keylime measured-boot policy

`keylime_aurora_policy.py` provides an opt-in Keylime `elchecking.policies.Policy` plugin (`AuroraPolicy`) and CoRIM-to-refstate converter (`refstate_from_release`) for Aurora's combined TCG 2.0 event log. Stock Keylime's built-in `example` policy assumes an x86 `shim -> grub -> kernel` sequence (three PCR 4 applications, one `EV_NO_ACTION`, and no PCR 11 check). `AuroraPolicy` checks `StartupLocality=3`, PCR 0 Stage 1 `coih`, Stage 2 `aura`, and U-Boot (`EV_EFI_PLATFORM_FIRMWARE_BLOB2`), PCR 1 Device Tree (`EV_PLATFORM_CONFIG_FLAGS`), PCR 7 `SecureBoot=Yes`, `EV_SEPARATOR`, and `db` signing authority, single PCR 4 UKI, and PCR 11 UKI sections, rejecting any PCR 10 firmware entries.

```sh
python3 keylime_aurora_policy.py from-release /path/to/pins > refstate.json
python3 keylime_aurora_policy.py evaluate refstate.json parsed_bootlog.json
```

When Keylime is installed in the environment, `keylime_aurora_policy.register_policy("aurora")` registers `AuroraPolicy` in `keylime.mba.elchecking.policies`. Verified with unmodified Keylime 7.14.3 (`tpm2-tools` 5.8 + `libefivar`):

* `keylime.tpm.tpm_util.checkquote()` and `Tpm._tpm2_checkquote()` verify Aurora P-256 TPM 2.0 quotes directly (physical J413 P1b captures and live `swtpm` quotes).
* `tpm2_tools_elparser.parse_binary_bootlog()` parses Aurora's combined EL2 + U-Boot + UKI log with `StartupLocality=3` PCR 0 replay. Older P1b U-Boot logs containing `EV_POST_CODE` (`\tDTB DATA`) fail `tpm2_eventlog --eventlog-version=2` YAML parsing (`ScannerError`); the combined log avoids that event.
* `keylime.cert_utils.verify_ek()` validates an Aurora TCG EK-profile P-256 certificate when its direct issuing CA is placed in `tpm_cert_store` (it does not walk unstored multi-tier intermediates).

Keylime wire-format and policy compatibility does not establish exclusive SEP EK/AK custody, Apple key attestation, DMA isolation, or fleet hardware admission.

### SEP CSR measured boot

Run `aurora-attest-collect --sep-csr --nonce "$NONCE_HEX" --include-blobs`
with a fresh server challenge of 16 to 32 bytes (32 bytes recommended) and permission to use
`/dev/sep-attest`. When combined with `--monitor`, the challenge must be
exactly 32 bytes. All-zero challenges are rejected before either request.

The collector checks ABI 1 `ATTEST_INFO_CMD` for a locked Aurora slot
(`csr_locked == 1` and flags exactly `0x00` or `0x06`). It reads up to 1 MiB
of log data with `ATTEST_MBL_READ_CMD`, checks the header against INFO and
compares every byte with sysfs `measured_boot_log` when present. It uses
`ATTEST_PNON_RO_CMD` to read the booted LocalPolicy (operation `0x36`) when
INFO advertises PNON, then requests `oska(DAK)` for the cached machine key
with `ATTEST_OSKA_DAK_CMD`. Any failed request returns a nonzero exit and a
reason in `sep_csr`.

With `--include-blobs`, decode `sep_csr.oska_dak_b64` and
`sep_csr.measured_boot_log_b64` as binary files for the offline verifier.
When available, `sep_csr.booted_local_policy_b64` supplies the binary
LocalPolicy for `--lpol`. Treat these files as sensitive. Collection alone
gives no trust decision.

On the verifier, use the [Stage 1 verification procedure](sep_stage1/README.md)
with the same challenge, the target ECID, pinned trust anchors and approved
Stage 1 policy. Pass the decoded DAK response to `--attest`. Add
`--measured-boot-log FILE` and one `--require-component NAME:VERDICT:SHA384`
per required component. Supply the numeric verdict and SHA-384 hex digest
from trusted release records. Every event must have type 1 through 9 and
a unique NUL-terminated ASCII name with zero padding. The signed slot and
the log must agree on UUID, flags and final replay digest.

* **Subset appraisal** checks the digest and verdict for each required
  component. Additional distinct components and changes in order are allowed.
  In Python, supply matching nonempty `expected_components` and
  `required_verdicts` maps.
* **Complete appraisal** also pins `--expected-event-log-digest HEX` to the
  trusted SHA-384 replay digest (`expected_event_log_digest` in Python).
  Alternatively, supply `expected_event_sequence` as an ordered list of trusted
  `MblEntry(event_type, verdict, component, component_sha384)` values.
  All supplied constraints must match. Inserting, removing, reordering or
  changing any measured event fails this policy. The wire format excludes
  source length (`data_len`) from the event digest.

The verifier checks the signed Aurora slot, its lock state and the replayed
SHA-384 digest. A successful CSR verification sets `gates.measured_boot`
to true. Without a CSR policy or log the verifier checks Stage 1 alone.
Use `--require-sealed-hashes-bound` only for keys provisioned with
keyOptions bit 8 (sealed hashes bound). This setting concerns the
attested key. It makes no claim about a separate disk key.

### SEP CSR HTTP reference verifier (`sep_csr_service.py`)

`sep_csr_service.py` provides an opt-in WSGI reference verifier pairing a
signed `https://aurorasilicon.org/attestation/sep-csr/1` SHA-384 CoRIM
(`reference.py`) with `sep_stage1.verifier.verify_stage1_attestation()`:

* `GET /health` returns `200` with release metadata while the signed CoRIM is
  valid, or `503` once expired.
* `POST /challenge` issues a stateless 32-byte authenticated challenge
  (`<64-hex>`) bound to wall-clock and monotonic deadlines via an ephemeral
  HMAC-SHA256 key, allocating no per-challenge queue state.
* `POST /sep-csr-attest` authenticates the challenge and records it in a
  bounded, monotonic-pruned replay cache before appraisal (so replays fail
  closed even after malformed submissions, non-loopback peers are capped
  per `REMOTE_ADDR` so one client cannot exhaust the cache for others,
  loopback reverse-proxy peers skip the per-peer cap while staying within
  the global cache bound, `X-Forwarded-For` is never trusted, and entries
  are never evicted before their monotonic deadline) and accepts either the
  flat wire schema or a direct `aurora-attest-collect --sep-csr --include-blobs`
  `sep_csr` envelope.
  Behind a Unix socket `REMOTE_ADDR` is usually empty, so all clients then
  share one per-peer limit.

A release directory holds `manifest.json`, `publisher.pem`, `release.cbor`,
optional `stage1.macho`, and optional `stage1_pins.json` (`expected_coih`,
`expected_ecid`, `expected_chip`, `expected_bord`, `expected_event_log_digest`,
`allowed_aon_security_values`, and `extra_components`). Any non-default entry
in `allowed_aon_security_values` (such as `0x0000002f` on M2/M3 chips where
hardware slot `[8]` omits bit 27) requires `expected_chip` in the same
`stage1_pins.json` so policy never relaxes across chip generations. Signed `sep-csr/1`
CoRIMs pin either the payload boot pair (`dtb`, `kernel`, optional
`initramfs`), the direct-ESP Stage 2 boot pair (`esp-dtb`, `esp-kernel`,
optional `esp-initramfs`), or a U-Boot chain (`u-boot`, optional `uki` /
`dtb` / `esp-dtb`), together with core `stage1-info` and `secboot-policy`,
an optional `cmdline`, and optional `prev-stage-N` chain records. Stage 2
logs `cmdline` only when `/chosen/bootargs` is set when it runs, so U-Boot
and GRUB boots have none; their kernel, initramfs and command line come from
the UEFI/UKI event log. Unpinned or duplicate `AURMBL01` components fail
closed with HTTP 403, so a release that lists `cmdline` requires it and one
that omits it refuses a log that adds it.

```sh
python3 attestation/sep_csr_service.py /path/to/release_dir \
  --trust-anchors /path/to/apple-basic-attestation-anchors.pem \
  --host 127.0.0.1 --port 8089 --require-sealed-hashes-bound \
  --allow-expired-oic-leaf
```

The reference HTTP service requires a sealed-hashes-bound attested key by
default, whether constructed in Python or launched through the CLI. The
existing `--require-sealed-hashes-bound` option remains accepted. This does
not attest a separate disk key, nor does it turn measured-only policy into
OS enforcement. Keep the reference service loopback-only unless protected
by authenticated admission and request rate limiting: the stateless challenge
and bounded replay cache do not replace admission control or front-end rate
limiting.

Run `sep_csr_service.py` in one process; threads are fine. The challenge key and
the replay cache live in that process, so a service that was created before a
WSGI server forked its workers answers every request with `503`. Workers that
each create their own service do not accept each other's challenges. Serving from
several processes needs a shared key and an atomic shared replay store, which
this reference does not have.

Pass `--allow-expired-oic-leaf` when verifying installed Macs whose
`LocalPolicy` `OIC` leaf certificate has passed its 72-hour issuance window
(Sub CA validity is still enforced), and `--allow-expired-leaf` only when
explicitly permitting expired persisted device leaf certificates.

By default, `sep_csr_service.py` requires an enforcing, verified boot policy
in the hardware-quoted `AURMBL01` log (`secboot-policy` and `stage1-info` and
all boot components except `cmdline` at verdict `0` / `verified`, no unsigned
direct-ESP components, and a `secboot-policy` SHA-384 matching a recognized
enforcing Stage 2 policy string or a hash-matched `secboot_policy` pin in
`stage1_pins.json`) before returning `ACCEPT`. A policy string must hold
exactly the fields `stage`, `policy`, `state` and `flavour`; one with any other
field is refused, pinned or not. Non-enforcing or audit-only
releases fail closed at load unless `--allow-measured-only` is passed, in which
case valid measured-only evidence returns `MEASURED_ONLY` (`enforcing_policy_verified: false`)
rather than `ACCEPT`. Both are HTTP `200`, so clients must check `decision`
and not only the status code.

`sep_csr_vector.json` provides a shared `sep-csr/1` test vector covering the
five core components and all eight `enum secboot_verdict` codes (`0..7`).
Install `sep_csr_service.py` via the opt-in `install-attestation-stage1`
target; the default install is unchanged. This verifier checks cryptographic
attestation evidence only and does not establish DMA isolation, release-key
custody, or upstream game runtime support.
