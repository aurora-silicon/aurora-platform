# Aurora monitor attestation interface · v1

**Aurora v1 reserves `0xc600a710` through `0xc600a713`.** The [first range check](https://github.com/aurora-silicon/aurora-platform/pull/89#issuecomment-7736556814) and [independent confirmation](https://github.com/aurora-silicon/aurora-platform/pull/89#issuecomment-7736915168) cover the function IDs and the PSCI-selected conduit. A guest must discover a compatible Aurora monitor before making any call. A successful transport call confers no trust.

## Scope and evidence

An enrolled device must attest the same boot, attestation key (AK) and PCR values as a TPM quote over one fresh server challenge. Linux supplies only that challenge. EL2 owns the nonexportable AK and constructs the bound device challenge from its own state. The monitor must be the sole authorized origin for that device proof. A device signature obtainable through a separate arbitrary caller path cannot prove this property.

Use the [combined UKI profile](https://github.com/aurora-silicon/aurora-platform/blob/231d2c88774e3778f937e50dbcf8a0d85508bad1/attestation/verifier.py#L20-L22). All inputs below are raw bytes. H is SHA-256. A string in quotes denotes ASCII. Concatenation has no length prefixes.

- N is a fresh, nonzero, single-use 32-byte server challenge. The quote's extraData is N.
- K = H(DER SubjectPublicKeyInfo of the enrolled P-256 AK). Use id-ecPublicKey with named curve prime256v1 and the uncompressed point. The exact DER is 91 bytes. Pin the public key independently of the transport.
- Select the SHA-256 PCR bank and indices 0 through 7, 9 through 12 and 14 in increasing order. The TPM selection bytes are `00000001000b03ff5e00`. P = H(the 13 concatenated 32-byte PCR values). P is the quote's pcrDigest. Do not hash that digest again.
- D = the 24 ASCII bytes `Aurora/EL2/AK-Binding/v1` followed by exactly one zero byte. **d = H(D || N || K || P)**. The signed device evidence must report d as the 32-byte challenge. The selection, curve and algorithms are fixed for v1. Any change requires another domain and version.

The symbol d names a digest. Supply its 32 bytes to the signed hardware nonce slot (`salt`) of SKS `oska(9,2)`. Never use the SKS field `"d"` for this purpose. The Stage 1 verifier receives `expected_nonce=d`. Require exactly d in `meta[1]` and exactly d followed by 16 zero bytes in the 48-byte signed slot `[10]`. Preserve trailing zeros in d.

## Required isolation

EL2 must trap guest access to the SEP mailbox and the `dart-sep` translation registers through Stage 2. Only the monitor may originate a device proof. A default-deny proxy may forward individually reviewed non-attestation operations. It must never let a guest select the proof inputs or redirect a transfer.

Keep SEP out-of-line DMA buffers in separate EL2-private RAM outside guest Stage 2 mappings. Exclude all DART, SART and UAT masters except the monitor-controlled `dart-sep` stream, restricted to the required buffers and transfer lifetime. Never use the guest bounce page for device DMA. These are implementation prerequisites. A matching digest cannot establish isolation or exclusive origin.

## Monitor calls

Use the [Arm SMCCC encoding](https://github.com/aurora-silicon/linux/blob/07adaadd88abfb8a267ce1dbe38487df10395319/include/linux/arm-smccc.h) for vendor hypervisor fast calls, owner 6, SMC64 calling convention. First require explicit Aurora firmware discovery and a reserved shared region. The discovery contract remains open. The PSCI method alone does not identify an Aurora monitor. Do not probe unrelated hypervisors.

For all four calls use the SMCCC 1.1 conduit selected through PSCI. The [TPM_GUEST virtual EL2 prototype](https://github.com/aurora-silicon/aura/blob/6da71f8f4ef4cb433d0d64d6e24a4ff2e1a489a6/src/tpm_guest.c#L1812-L1825) advertises `smc`, which selects `SMC #0`. An EL1 guest whose monitor advertises `hvc` uses `HVC #0`. Both conduits use the same function IDs and register layout. On Linux use [`arm_smccc_1_1_invoke()`](https://github.com/aurora-silicon/linux/blob/07adaadd88abfb8a267ce1dbe38487df10395319/include/linux/arm-smccc.h#L703-L732). Treat `SMCCC_CONDUIT_NONE` as unavailable. Do not try the other conduit on failure.

X0 holds the function ID at entry and signed 64-bit status at return. All unused input registers X1 through X7 must be zero. Ignore undefined outputs.

| X0 on entry | Operation | Inputs | Outputs on success |
| --- | --- | --- | --- |
| 0xc600a710 | INFO | None | X1 = 1, X2 = 16384, X3 = 66132 maximum bundle bytes |
| 0xc600a711 | BEGIN | X1 = agreed shared page IPA | X1 = nonzero per-guest transaction ID. Request accepted, no evidence yet |
| 0xc600a712 | READ | X1 = same IPA, X2 = ID, X3 = next byte offset starting at zero | X1 = total length, X2 = this chunk length |
| 0xc600a713 | CLOSE | X1 = ID | Release or cancel transaction |

## Transaction lifetime

Calls are nonblocking. Serialize one transaction per guest across all vCPUs. BEGIN assigns a nonzero, strictly increasing per-guest 64-bit ID and sets `expected_offset = 0` in EL2. Retain the high-water mark across CLOSE, expiry and guest restart for this monitor boot. Never wrap or reuse an ID. Refuse new transactions on exhaustion. Scope handles and pending work to the guest instance and boot epoch. READ and CLOSE require the exact live handle. Return `-6` for zero, unknown, expired or foreign IDs without affecting another transaction. CLOSE never acts as a wildcard.

At BEGIN acceptance take one atomic snapshot of the boot epoch, AK identity and generation, selected PCR values and their generation. Use the very same P for `TPMS_ATTEST.pcrDigest` and the input to d. Track every selected PCR extend or reset with a monotonic, nonwrapping generation even if the bytes repeat. Schedule collection against that snapshot. Synchronize state changes with collection and with publication of each READ through the final successful READ. Any boot, key or PCR change in this window invalidates even a cached response. Latch `-7` for READ, stop releasing bytes and require CLOSE. The caller must discard every earlier chunk.

READ requires `X3 == expected_offset`. Pending (`-5`) leaves the cursor unchanged. Once the complete immutable response exists, return the next chunk and advance the EL2 cursor by its length only on success. Reject an offset mismatch or any READ after the last chunk with `-2` and require CLOSE. This includes `X3 == total_len` when the bundle ends exactly on a boundary such as 65280 bytes (four full chunks). Never return an empty success. The caller must CLOSE even after a successful final READ.

Expire the handle 30 seconds after BEGIN acceptance using elapsed EL2 physical counter ticks (`CNTPCT_EL0`) at the platform counter frequency. Guest time and polling cannot move this deadline. Enforce expiry at the boundary even without calls. A guest that loses the ID must wait for expiry. On cancellation, terminal failure or expiry, invalidate pending completions, quiesce transfers, revoke temporary mappings and zeroize private request, response and DMA storage before reuse. A terminal READ error leaves only a closeable error state until CLOSE or expiry. CLOSE releases the handle. Keep resources busy until cleanup finishes. Never publish a late completion.

No signing primitive, caller-specified digest, evidence selector, AK import or private key transfer is part of this interface.

## One 16 KiB bounce page

For every BEGIN and READ require `X1 == guest_agreed_bounce_ipa`. Check 16 KiB alignment and pin and validate the full 16 KiB mapping for the call. Require guest-owned Stage 2 normal cacheable RAM with matching coherent EL1 and EL2 attributes. Reject MMIO, unmapped ranges, conflicting aliases and any overlap with monitor or other guests' memory. Never follow a pointer from the page.

All page fields are unsigned little-endian. BEGIN copies the entire page once to EL2-private RAM. Validate and consume only that snapshot, including N. Check magic, version, header size and every required zero in the header and data. Reject an all-zero N with `-2`. Never reread guest bytes during collection. READ uses only private transaction state for its output. The caller owns the page outside calls. Publish only complete results. Ignore the page on error and treat all returned bytes as untrusted.

| Offset | Width | Value |
| --- | --- | --- |
| 0 | 4 | ASCII AAT1 |
| 4 | 2 | Version 1 |
| 6 | 2 | Header length 64 |
| 8 | 8 | ID, zero on BEGIN |
| 16 | 4 | Bundle length, zero on BEGIN |
| 20 | 4 | Chunk offset, zero on BEGIN |
| 24 | 4 | Chunk length, zero on BEGIN |
| 28 | 4 | Reserved zero |
| 32 | 32 | N, echoed on every successful READ |
| 64 | 16320 | Data, zero on BEGIN. On READ return min(16320, total minus offset) bytes, followed by zeros |

READ overwrites the entire page. Require agreement between the header, expected transaction, N, offset and register lengths. Reject invalid bounds, gaps, overlaps, changes to total length and any trailing bytes. Concatenate just the chunk bytes. The bundle starts with three little-endian u32 lengths followed by the corresponding byte strings in the same order. Check each bound and require `12 + len1 + len2 + len3 == total_len` using widened arithmetic. Allow no padding or trailing bytes inside the bundle. These are the signed TPM TPMS_ATTEST message without a TPM2B size prefix (1–512), TPMT_SIGNATURE in the [existing verifier format](https://github.com/aurora-silicon/aurora-platform/blob/231d2c88774e3778f937e50dbcf8a0d85508bad1/attestation/verifier.py#L59-L74) (1–72) and device attestation DER (1–65536). Internal TPM wire fields retain TPM byte order. Event logs, IMA data and enrollment records stay outside the page protocol. No certificate or stable device identifier belongs in a public test vector.

| Status | Meaning |
| --- | --- |
| 0 | Success for this operation |
| −1 | Unknown call or unsupported version |
| −2 | Bad arguments, page, bounds or framing |
| −3 | Policy, key ownership or isolation prerequisite unmet |
| −4 | BEGIN busy |
| −5 | READ pending, same offset, bounded by expiry |
| −6 | Zero, unknown, expired or wrong-guest transaction |
| −7 | Boot, key or PCR state changed |
| −8 | Evidence exceeds the negotiated bound |
| −9 | Provider or internal failure |

Only pending permits another READ at the same offset. Fail closed on every unknown status. Discard partial evidence on terminal failure. Use a fresh verifier challenge for any new appraisal.

## Verifier change and limit

Consume N once even on failure. Verify the enrolled AK's quote signature, N, exact selection, PCR replay and release policy. Reconstruct d independently from N, the pinned quote key and the verified PCR composite. Verify the device evidence against d, its signed hardware nonce slot, enrolled identity, trusted certificate chain, local policy and approved Stage 1. Require evidence for exclusive monitor ownership separately. [Platform 86](https://github.com/aurora-silicon/aurora-platform/blob/231d2c88774e3778f937e50dbcf8a0d85508bad1/attestation/stage1_service.py#L112-L139) computes d from the verified quote and passes it to the Stage 1 verifier. It still rejects hardware admission. Retain that decision until the new contract, exclusive origin, hardware evidence and independent review are complete. No Apple service, enrollment or deployment is implied.

## Public calculation example

The [test vector](vector.json) uses N = bytes 00 through 1f in sequence. Encode the P-256 standard generator as a public point for arithmetic only. PCR i consists of 32 copies of the single byte i. No signatures or real devices are involved.

```text
domain = 4175726f72612f454c322f414b2d42696e64696e672f763100
nonce = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
spki = 3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
selection = 00000001000b03ff5e00
ak_hash = 5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3
composite = f99ae5bd8afc876798109bd03603b945ebd34002f8e4ebfbbad77d835968158e
d = 4a3b83272c965a453d6ead56aac7297ba6b2b124c188be326dafa76a0168b0ef
```
