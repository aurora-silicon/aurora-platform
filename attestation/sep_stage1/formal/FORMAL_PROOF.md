# Machine-Checked Formal Security Proof — SEP `DAK` (`oska`) Stage 1 Remote Attestation Protocol

**Model:** [`aurora_sep_stage1_attest.spthy`](aurora_sep_stage1_attest.spthy)

**Negative Mutation Sanity Checks:** [`negative_check_no_tbpm.spthy`](negative_check_no_tbpm.spthy), [`negative_check_uncertified_osk.spthy`](negative_check_uncertified_osk.spthy), [`negative_check_no_domain_sep.spthy`](negative_check_no_domain_sep.spthy)

**Prover:** Tamarin Prover `1.12.0` (Maude `3.5.1`, symbolic Dolev-Yao multiset-rewriting model)

**Status:** **ALL 8 LEMMAS VERIFIED** (`All wellformedness checks were successful.`, 0 warnings, 0 sorry/admitted) + **ALL 3 NEGATIVE MUTATION CHECKS AUTOMATICALLY FALSIFIED WITH EXPLICIT ATTACK TRACES**

---

## 1. Verbatim Tamarin Prover Verification Output

### 1.1 Main Protocol Proof (`aurora_sep_stage1_attest.spthy`)

Command:
```bash
LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=/usr/share/maude \
  tamarin-prover --derivcheck-timeout=60 --prove aurora_sep_stage1_attest.spthy
```

Verbatim summary:
```text
/* All wellformedness checks were successful. */

==============================================================================
summary of summaries:

analyzed: aurora_sep_stage1_attest.spthy

  processing time: 83.03s

  boot_latch_lifecycle (all-traces): verified (6 steps)
  executability_factory (exists-trace): verified (35 steps)
  executability_online_baa_and_reboot (exists-trace): verified (38 steps)
  executability_gate5_and_nondak_threat_reachable (exists-trace): verified (15 steps)
  injective_stage1_authenticity (all-traces): verified (99 steps)
  anti_substitution_gate5_case3 (all-traces): verified (2 steps)
  cross_device_isolation (all-traces): verified (2 steps)
  aa_blob_oracle_non_forgeability (all-traces): verified (121 steps)

==============================================================================
```

### 1.2 Negative Sanity Checks (Mutation Testing — Automatic Attack Discovery)

To verify that the symbolic model is **sensitive** and does not pass vacuously, three single-point mutations derived from `aurora_sep_stage1_attest.spthy` (with `[reuse]` removed from `injective_stage1_authenticity` so every security lemma is evaluated independently without assuming a falsified lemma) were checked with `tamarin-prover --prove` with zero changes to the security statements:

| Mutation File | Single-Point Defect Injected | `injective_stage1_authenticity` | `anti_substitution_gate5_case3` | `cross_device_isolation` | `aa_blob_oracle_non_forgeability` |
| --- | --- | --- | --- | --- | --- |
| [`negative_check_no_tbpm.spthy`](negative_check_no_tbpm.spthy) | Omit `Eq(tbpm_hw, h_tbpm(coih, policy_meta))` in `Verifier_Step2a_Verify_LocalPolicy` | **`falsified - found trace (27 steps)`** | **`falsified - found trace (26 steps)`** | **`falsified - found trace (31 steps)`** | `verified (83 steps)`* |
| [`negative_check_uncertified_osk.spthy`](negative_check_uncertified_osk.spthy) | Omit `Eq(verify(osk_sig, osk_tbs, pk_dak), true)` in `Verifier_Step1b_Verify_OSKBlob_{Factory,OnlineBAA}` (accepts uncertified OSK) | **`falsified - found trace (26 steps)`** | **`falsified - found trace (26 steps)`** | **`falsified - found trace (32 steps)`** | **`falsified - found trace (25 steps)`** |
| [`negative_check_no_domain_sep.spthy`](negative_check_no_domain_sep.spthy) | Collide `'sks '` -> `'ssca'` across `aaBlob` signing and verification (removes domain separation between `aaBlob` and `oskBlob`) | **`falsified - found trace (28 steps)`** | **`falsified - found trace (28 steps)`** | **`falsified - found trace (32 steps)`** | **`falsified - found trace (27 steps)`** |

*\*In `negative_check_no_tbpm.spthy`, `oskBlob` is still verified under DAK, so `aa_blob_oracle_non_forgeability` still holds while Gate 5 Case 3 substitution succeeds (`anti_substitution_gate5_case3` falsified in 26 steps).*

Verbatim mutation summaries (`All wellformedness checks were successful.` on all three):
```text
analyzed: negative_check_no_tbpm.spthy
  boot_latch_lifecycle (all-traces): verified (6 steps)
  executability_factory (exists-trace): verified (37 steps)
  executability_online_baa_and_reboot (exists-trace): verified (40 steps)
  executability_gate5_and_nondak_threat_reachable (exists-trace): verified (15 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (27 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (26 steps)
  cross_device_isolation (all-traces): falsified - found trace (31 steps)
  aa_blob_oracle_non_forgeability (all-traces): verified (83 steps)

analyzed: negative_check_uncertified_osk.spthy
  boot_latch_lifecycle (all-traces): verified (6 steps)
  executability_factory (exists-trace): verified (35 steps)
  executability_online_baa_and_reboot (exists-trace): verified (38 steps)
  executability_gate5_and_nondak_threat_reachable (exists-trace): verified (15 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (26 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (26 steps)
  cross_device_isolation (all-traces): falsified - found trace (32 steps)
  aa_blob_oracle_non_forgeability (all-traces): falsified - found trace (25 steps)

analyzed: negative_check_no_domain_sep.spthy
  boot_latch_lifecycle (all-traces): verified (6 steps)
  executability_factory (exists-trace): verified (36 steps)
  executability_online_baa_and_reboot (exists-trace): verified (39 steps)
  executability_gate5_and_nondak_threat_reachable (exists-trace): verified (15 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (28 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (28 steps)
  cross_device_isolation (all-traces): falsified - found trace (32 steps)
  aa_blob_oracle_non_forgeability (all-traces): falsified - found trace (27 steps)
```

---

## 2. Formal Threat Model & Adversary Capabilities

The Tamarin model analyzes the protocol under a **Compromised Application Processor (AP) + Full Dolev-Yao Network Adversary** with all of the following capabilities:

1. **Full Dolev-Yao Network Control:** The adversary intercepts, replays, reorders, splices, drops, and fabricates arbitrary messages between any number of devices and the Remote Verifier, and can generate arbitrary self-signed Root CAs, Sub CAs, leaf certificates, OSK keypairs, and refkeys.
2. **Both Factory `dcrt` AND Online-BAA `dcrt` + Adversary Non-DAK BAA Certificates:** The model explicitly includes:
   - `Provision_Device_Factory` (`FactorySubCA3` certifying `role='role_dak'` + `$ecid`),
   - `Provision_Device_OnlineBAA` (`UserSubCA2` certifying `role='role_dak'` + `CN=h(pk(~sk_dak))` with no ECID in the certificate CN; hardware ECID is bound strictly via DAK-signed `oskBlob` slot `[3]`), and
   - `Adversary_Obtain_NonDAK_BAA_Cert` (the adversary obtains arbitrary non-DAK BAA user certificates with `role='role_other'` under the **exact same** `UserSubCA2` AND holds their private keys `~sk_other` directly in `Out(~sk_other)`).
3. **Arbitrary Multi-Boot Reboot Sequences (`BootLoader_Hardware_Boot` + `Device_Reboot_Clear_Latch`):** Any provisioned device may boot arbitrarily many distinct boot epochs (`~boot_id`), switching between Official Stage 1 (`s1`) and locally authorized modified Stage 1 (`s2 != s1`) across hardware resets. `executability_online_baa_and_reboot (38 steps)` proves a concrete multi-boot reboot trace (`s1 -> Reboot(b1) -> s2 -> VerifierAccept(s2)`) is reachable.
4. **Arbitrary Local Stage 1 Policy Authorization (`Authorize_Local_Stage1`):** On *any* enrolled device `$ecid`, the adversary can locally authorize OIK-signed `LocalPolicy` + `fuos.im4m` manifests for **both** Official Stage 1 (`official_s1`) **and** arbitrarily many modified Stage 1 binaries (`mod_s1 != official_s1`). All resulting manifests and signatures are emitted to `Out(...)`.
5. **Gate 5 Case 3 Substitution Capability (Even After Earlier Official Boot):** Proven reachable by `executability_gate5_and_nondak_threat_reachable (15 steps)` — the adversary simultaneously holds genuine OIC-signed Official `LocalPolicy` + `fuos.im4m` + Official Stage 1 bytes (and adversary non-DAK BAA certs) while booting a distinct modified locally authorized Stage 1 on `$ecid`. `anti_substitution_gate5_case3` proves that even if `$ecid` previously booted `official_stage1` in an earlier boot epoch `b` and then rebooted (`Rebooted(ecid, b) @ #r & #r < #c`), the Verifier still **never** accepts `(ecid, official_stage1, nonce)`.
6. **Multi-Device / Cross-Device Collusion:** The adversary can enroll/compromise a second physical device `$ecid2 != $ecid1` running genuine Official Stage 1 and forward `$ecid1`'s server challenge `~nonce` to `$ecid2`'s SEP.
7. **Unrestricted `oska_dak` & `aaBlob` (`'sks '`) Oracle Access:** The compromised AP can invoke `SEP_OSKA_DAK_Sign` arbitrarily many times within an active boot epoch with attacker-chosen `nonce`, `refkey_pub`, and bogus `tampered_d` blobs, AND can invoke `SEP_AABlob_Oracle` arbitrarily many times to obtain `DAK` signatures over `<'sks ', refkey_pub>` for arbitrary attacker-chosen terms `refkey_pub`.
8. **Full Visibility of Boot Telemetry:** `tbpm`, `sepi`, `aon`, `illb`, `pk(~sk_osk)`, `dcrt`, and `OIC` are all published to `Out(...)`.

---

## 3. Explicit TCB Axioms & Implementation Boundary (Zero Overclaiming)

Because SEP firmware is opaque and hardware-encrypted, this symbolic proof does **not** claim to formally verify proprietary SEP firmware binaries. Instead, it proves that **the Stage 1 remote attestation protocol is cryptographically sound if and only if the following explicit TCB axioms and implementation boundaries hold**:

| # | TCB Axiom / Boundary | Modeled As | Exact Implementation Scope |
| --- | --- | --- | --- |
| **A1** | **Pinned PKI Root & Sub CA Key Secrecy + Role Separation** | `~sk_root`, `~sk_subca_dcrt`, and `~sk_subca_user` are uncompromised CA keys; `UserSubCA2` enforces distinct roles (`'role_dak'`, `'role_oic'`, `'role_other'`). Adversary-controlled `'role_other'` keys are explicitly given to the adversary and rejected by `Verifier_Verify_DCRT_*` and `Verifier_Verify_OIC`. | Operator-configured trust anchors loaded via `--trust-anchors`; `verifier.py` enforces role extension `1.2.840.113635.100.8.5` (`[10]==4, [1201]==1` for `dcrt`; `[10]==3`, `[1201]` absent or `0` + `1.2.840.113635.100.6.1.15` constraints enforced across `[leaf, *intermediates]` for `OIC`). |
| **A2** | **SEP Private Key Hardware Isolation** | Per-device `~sk_dak` (DAK), `~sk_oik` (OIK), and per-boot `~sk_osk` (OSK) never leave SEP hardware (`Out(...)` never emits private keys). | Hardware SEP security boundary. |
| **A3** | **Platform Verified Boot, Write-Once Boot Latches & Reset Clearing** | `BootLoader_Verify_Fuos` + `BootLoader_Hardware_Boot` verify `fuos.im4m` + `LocalPolicy` + `IM4P(stage1)` under OIK, compute `TBPM = h_tbpm(coih, policy_meta)`, and latch `(boot_id, TBPM, sepi, aon, illb, sk_osk)`. `Device_Reboot_Clear_Latch` consumes linear `ActiveBoot` and emits `Rebooted(ecid, boot_id)`; restriction `NoSignAfterReboot` enforces that SEP never signs with a cleared boot epoch's latches after reset. | Stage 0 verified boot hardware-latch & reset invariant. |
| **A4** | **SEP `oska_dak` Hardware Provenance (No AP Measurement Spoofing)** | `SEP_OSKA_DAK_Sign` populates `oskBlob` slots (`sepi`, `ecid`, `aon`, `illb`, `tbpm`) **strictly** from `!HwBootLatch` and ignores caller-supplied `tampered_d`. | Experimental `tampered_d` invariance confirms the tested attack leaves `TBPM` bit-for-bit unchanged; invariance across all possible opaque SEP operations remains an explicit TCB axiom. |
| **A5** | **DAK Non-Oracle & Domain Separation** | `~sk_dak` signs **only** `oskBlob` (`<'ssca', osk_body(...)>`) and `aaBlob` (`<'sks ', refkey_pub>`), with distinct domain prefixes and no arbitrary raw signing oracle (`osks` refused). | Live `osks` refusal and wire-format domain prefixes (`"ssca"` vs `"sks "`, P-384/SHA-384 vs P-256/SHA-256) support this axiom; absence of undocumented signing opcodes in opaque firmware remains an explicit TCB axiom. |
| **A6** | **Cryptographic Idealization (Dolev-Yao)** | ECDSA (P-384/SHA-384 & P-256/SHA-256) is EUF-CMA unforgeable (`builtins: signing`), and SHA-384 (`h`, `h_tbpm`, `h_im4p`) is collision-resistant (`builtins: hashing` + free constructors). | Standard symbolic cryptography idealization; concrete parser canonicality (DER lengths/tags/booleans/integers, ECDSA canonical DER, fixed PKA slot lengths) is enforced in `verifier.py`. |
| **A7** | **Stateful Single-Use Nonce & Target ECID Binding (Caller Responsibility)** | `Verifier_Issue_Challenge` emits linear `VerifierPending($ecid, ~nonce, expected_stage1)` which is consumed once by `Verifier_Step1a_Verify_Outer` (guaranteeing injective single-use nonce agreement bound to target `$ecid`). | **`verifier.py` is intentionally stateless and `expected_ecid` defaults to `None`:** it verifies nonce length (`16..48 B`), `meta[1] == expected_nonce`, and 48 B zero-padded hardware slot `[10]`, plus internal ECID consistency across all artifacts. **To realize `injective_stage1_authenticity` and `cross_device_isolation`, the calling attestation server MUST generate cryptographically random single-use nonces (`>= 128` bits), bind each issued nonce to the target device's enrolled `expected_ecid` (passing `expected_ecid=...` into `verify_stage1_attestation()`), enforce a short TTL, and delete/consume each nonce on first verification.** |
| **A8** | **Stage 1 -> Downstream Chain (Scope Boundary)** | This proof terminates at **`BootedStage1(ecid, boot_id, stage1)`** (hardware-verified Stage 1 Mach-O). Security of Stage 2, U-Boot, UKI, and Linux kernel depends on the approved Official Stage 1 binary enforcing its pinned downstream policy. | Scope boundary by design: Stage 1 hardware verification anchors the downstream `TPM_GUEST` verifier (`../../verifier.py`). |

---

## 4. Lemma-to-Code Traceability Matrix

| Verified Tamarin Lemma | Security Property Proven | Enforcing Code in [`../verifier.py`](../verifier.py) | Corresponding Tests in [`../test_verifier.py`](../test_verifier.py) |
| --- | --- | --- | --- |
| **`boot_latch_lifecycle`** *(verified, 6 steps)* | Every `SEPSignOSKA(ecid, boot_id, tbpm, ...)` occurs strictly after `BootedStage1`/`BootedTBPM` for that exact `boot_id` and before any `Rebooted(ecid, boot_id)`. | Hardware boot-latch invariant (**A3**). | — |
| **`executability_factory`** *(verified, 35 steps)* & **`executability_online_baa_and_reboot`** *(verified, 38 steps)* | Both factory `dcrt` and online-BAA `dcrt` (including multi-boot reboot from `s1` to `s2 != s1`) reach `VerifierAccept` honestly (non-vacuous). | Full `verify_stage1_attestation` pipeline (Steps A–H), both `factory_cert_and_oskblob_ecid` and `online_baa_dak_oskblob_ecid` modes. | `test_verdict_1_accept_official_stage1`, `test_matrix_cell_1_booted_official_submitted_official_accept`, `test_online_baa_dcrt_binding_accepts_and_checks_cn`. |
| **`injective_stage1_authenticity`** *(verified, 99 steps)* | Every `VerifierAccept(ecid, stage1, nonce)` guarantees a single active boot epoch `boot_id` where `ecid` booted `stage1` at `#b`, SEP signed `nonce` in `boot_id` at `#s` after `#b` and `#c` with no reboot before `#s`, and no two accepts reuse `nonce` (subject to **A7** server-side single-use nonce consumption). | **Step A** `verify_x509_chain` + `_check_cert_role_dcrt`; **Step B** full DAK->`oskBlob`->`outer` & DAK->`aaBlob` ECDSA verification (pinned `sig_alg_oid`, canonical ECDSA DER, mandatory `aaBlob`/`meta[8]`/`meta[9]`/`meta[13]`, no unsigned `tbpm_holder`) + fail-closed `REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`; **Step C** `16..48 B` nonce & 48 B zero-padded slot `[10]`; **Step E/G/H** OIC role + `TBPM` + `fuos.im4m` + `IM4P`. | `test_verdict_4_reject_wrong_nonce_replay`, `test_verdict_5_reject_self_signed_attacker_root`, `test_hard_gate_rejects_uncertified_osk_signing_tbpm`, `test_hard_gate_rejects_certified_leaf_signing_outer_over_uncertified_osk`, `test_tampered_byte_in_oskblob_or_meta_rejected`, `test_review10_finding_2_*`, `test_review10_finding_5_*`, `test_invariant_7_*`. |
| **`anti_substitution_gate5_case3`** *(verified, 2 steps)* | If every earlier boot of `official_stage1` on `ecid` rebooted before `#c`, Verifier **never** accepts `(ecid, official_stage1, nonce)` — even when the adversary holds genuine OIC-signed Official `LocalPolicy` + `fuos.im4m` + Official Stage 1 bytes and boots modified Stage 1. | **Step E** `compute_tbpm_from_manp_entries` + `LocalPolicy` `MANP` security-tag policy + `att.tbpm_bytes != lpol.tbpm`; **Step G/H** fail-closed Gate 5 `SHA-384(fuos.im4m) == LocalPolicy.coih` + strict `verify_im4p_stage1_digest`. | `test_verdict_2_*`, `test_verdict_3_*`, `test_matrix_cell_2_*`, `test_matrix_cell_3_*`, `test_matrix_cell_4_*`, `test_finding_1_gate5_fails_closed_*`, `test_review10_finding_3_*`. |
| **`cross_device_isolation`** *(verified, 2 steps)* | Genuine attestations from another physical device `ecid2 != ecid1` running Official Stage 1 (even over `ecid1`'s exact `nonce`) can **never** yield `VerifierAccept(ecid1, official_stage1, nonce)` under either factory or online-BAA `dcrt`. | **Step F** cross-artifact `ECID`/`CHIP`/`BORD` consistency across device cert (factory or online-BAA CN check), DAK-signed `oskBlob` slot `[3]`/`[12]`, `LocalPolicy`, fail-closed `LocalPolicy` + `fuos.im4m` OIC ECID binding, and `expected_ecid`. | `test_verdict_6_reject_genuine_attestation_from_another_device`, `test_cross_device_isolation_both_ways_factory_vs_online_baa`, `test_review10_finding_2_cross_cert_role_confusion_and_fuos_oic_ecid`. |
| **`aa_blob_oracle_non_forgeability`** *(verified, 121 steps)* | Arbitrary adversary calls to `aaBlob` (`'sks '`) signing under DAK and arbitrary adversary-owned non-DAK BAA certificates (`'role_other'`) can **never** forge an accepted `oskBlob` (`'ssca'`); every accepted attestation originates from a genuine `SEP_OSKA_DAK_Sign` reading `!HwBootLatch`. | **Step A** `_check_cert_role_dcrt` (`[10]==4, [1201]==1`); **Step B** `_validate_attest_blob_structure` (`"ssca"` vs `"sks "` prefix, `PKA_FLAG_TO_SLOTS` bijection, `PKA_FIXED_SLOT_LENGTHS` rejecting unfixed slots, strict LE `pka_flags`), `build_attest_blob_preimage` (`PKA_DIGEST_SLOT_ORDER` + curve-selected SHA-384/SHA-256), `oskBlob`-only hardware extraction, and **Step D** `osks_oracle_confirmed_safe` gate. | `test_invariant_1_*` .. `test_invariant_6_*`, `test_review10_finding_2_*`, `test_review10_finding_4_*`, `test_gate_4_rejects_when_osks_oracle_not_safe`. |

---

## 5. Reproducibility

With Tamarin Prover (`1.12.0`+) and Maude (`3.5.1`+) installed:

```bash
export LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=/usr/share/maude
tamarin-prover --derivcheck-timeout=60 --prove aurora_sep_stage1_attest.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_no_tbpm.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_uncertified_osk.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_no_domain_sep.spthy
```

---

## 6. Phase 2 — SEP CSR measured boot and sealed keys (2026-12-15)

[Positive theory](aurora_sep_csr_measured_boot.spthy) and [unlocked-slot mutation](negative_check_unlocked_csr.spthy).
Tamarin 1.12.0 with Maude 3.5.1 on `pc` verified all 12 positive lemmas.
Removing the verifier’s lock check alone falsified two of the same 12 statements.
Both analyses passed the wellformedness checks. No lemma was admitted.

### Scope and assumptions

* This is a separate symbolic theory composed at the trust boundary of the Stage 1 proof.
  `Pinned` represents a DAK already authenticated under the enrolled device identity.
  `tbpm(stage1)` abstracts the validated LocalPolicy, coih and IM4P calculation.
* **Boot lifetime.** Each latch creates a fresh boot identifier, OSK and empty
  Aurora slot. At that instant, `RetirePriorEpochs(d)` retires all previous boots
  of that device. The `LiveEpoch` restriction places every earlier boot's
  `EpochStep` before retirement, including writes, snapshots, signing, key
  enrollment and key use. `retired_epoch_cannot_resume` checks this ordering.
  No EL1/EL2 operation clears the slot while retaining the same latch. A quote
  already on the network may arrive after reboot. Acceptance concerns its source epoch.
* **Stage 2 measurement provenance assumption.** Stage 2 faithfully records
  the components that actually execute before Linux gains control. The model
  permits arbitrary boot inputs but gives the measurer those same inputs.
  It cannot establish the integrity of a compromised pre-measurement loader.
  `h(stream(prefix,linux))` abstracts SHA-384 over the ordered, domain-separated
  AURMBL01 event digests from Stage 2 through Linux. The final event is distinguished
  from the preceding sequence. The verifier pins the complete approved replay, as
  with `expected_event_log_digest` or `expected_event_sequence` alongside component policy.
  Checking only a subset of components makes a narrower claim. The model assumes
  unambiguous encoding, collision resistance and faithful measurements.
  It does not prove the implementation of DER, the event parser, SEP firmware or DMA isolation.
* `Empty` is consumed once. It leads to write-once RO or a ratchet. The final
  ratchet write can lock or leave an open slot. One arbitrary nonempty suffix
  abstracts AP extensions, with a possible final extend-and-lock. Fresh version
  identifiers and `CurrentVersion` prevent stale mutable reads. Locked records
  persist and SKS returns read-only (-1) on attempted writes. The model uses
  flags 0x00, 0x02 and 0x06. The verifier and collector accept exactly 0x00
  (write-once RO) and 0x06 (locked ratchet). The open 0x02 path is a fault.
* DAK signs the OSK, device, TBPM and nonce in the ssca domain. The certified
  OSK signs the outer request containing this certificate, nonce and Aurora
  meta[11] slot. Both signatures are checked against a single-use challenge
  over an adversary-controlled network. `full_chain_measured_boot_authenticity`
  requires the same boot to have measured the approved chain and locked the
  quoted digest before the challenged snapshot.
* **Provisioning assumption.** A separate trusted enrollment step provisions a
  nonexportable disk key with `rko=0x100` only when the approved downstream
  replay is locked. `Enroll_RKO_100` binds the device, flags, digest and current
  state of all other slots. Enrollment policy is an input to this proof.
  Correct measurement alone does not establish who provisioned a key or which
  state they approved. Option 0x100 does not independently bind TBPM.
* **Key use across boots.** SEP checks the entire sealedHashes state at use.
  Signing represents authorized use inside SEP, without exporting the key.
  `executability_equal_state_reboot` witnesses provisioning followed by use
  of the same key in a distinct clean boot with identical measurements.
  `executability_different_boot` witnesses a reachable changed Linux digest.
  `changed_state_reboot_refuses_key` proves that subsequent use requires the
  enrollment flags, locked digest and other slot state to match. The model
  also permits one other-slot addition per boot. Runtime compromise may
  allow key use while the measured state still matches.

### Negative result

The sole policy change removes `RequireLock` and its flag test. The first
counterexample accepts a genuine quote with no prior lock. The second requires
an actual change **after acceptance** in the same boot. Tamarin chose
`Stage2_Missing_Lock` and `Snapshot_Open`, a valid DAK and OSK response for
the issued nonce with flags 0x02, verifier acceptance, and a Linux extension
to a different digest. No signature forgery is required. The hardware
immutability lemma still holds for slots that did reach a lock.

### Reproduction and prover output

Run from the directory containing both models on `pc`.

```bash
export LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=/usr/share/maude
for f in aurora_sep_csr_measured_boot.spthy negative_check_unlocked_csr.spthy; do
    /usr/bin/tamarin-prover --prove --derivcheck-timeout=60 "$f" +RTS -N4 -M3500m -RTS
done
```

The following are the wellformedness lines and final summaries from the two runs.

`aurora_sep_csr_measured_boot.spthy` SHA-256 `3f49646d0f39dcb58dbaa7de67991d0349712ac1040652d9bba3d830c91412c1`

```text
/* All wellformedness checks were successful. */

==============================================================================
summary of summaries:

analyzed: aurora_sep_csr_measured_boot.spthy

  processing time: 110.60s

  executability (exists-trace): verified (31 steps)
  executability_ro (exists-trace): verified (9 steps)
  executability_other_slot_change (exists-trace): verified (10 steps)
  executability_different_boot (exists-trace): verified (8 steps)
  executability_equal_state_reboot (exists-trace): verified (13 steps)
  retired_epoch_cannot_resume (all-traces): verified (2 steps)
  changed_state_reboot_refuses_key (all-traces): verified (154 steps)
  csr_immutability_after_lock (all-traces): verified (50 steps)
  full_chain_measured_boot_authenticity (all-traces): verified (80 steps)
  accepted_measurement_stays_fixed (all-traces): verified (12 steps)
  key_invalidated_on_slot_addition (all-traces): verified (19 steps)
  pcr_sealed_key_protection (all-traces): verified (46 steps)

==============================================================================
```

`negative_check_unlocked_csr.spthy` SHA-256 `dbb7eeca930a2651786e8fe3db82ee524aab068a9d6878b29c9c099e06468520`

```text
/* All wellformedness checks were successful. */

==============================================================================
summary of summaries:

analyzed: negative_check_unlocked_csr.spthy

  processing time: 111.13s

  executability (exists-trace): verified (31 steps)
  executability_ro (exists-trace): verified (9 steps)
  executability_other_slot_change (exists-trace): verified (10 steps)
  executability_different_boot (exists-trace): verified (8 steps)
  executability_equal_state_reboot (exists-trace): verified (13 steps)
  retired_epoch_cannot_resume (all-traces): verified (2 steps)
  changed_state_reboot_refuses_key (all-traces): verified (154 steps)
  csr_immutability_after_lock (all-traces): verified (50 steps)
  full_chain_measured_boot_authenticity (all-traces): falsified - found trace (9 steps)
  accepted_measurement_stays_fixed (all-traces): falsified - found trace (22 steps)
  key_invalidated_on_slot_addition (all-traces): verified (19 steps)
  pcr_sealed_key_protection (all-traces): verified (46 steps)

==============================================================================
```
