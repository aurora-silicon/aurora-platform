# nvidia-fw-extract

Installs the PMU (power management / CBC setup), SEC2 v2 (required by the ACR
dependency map alongside PMU/NVDEC), NVDEC (video decode) and NVENC (video
encode) firmware for NVIDIA GTX 10-series GPUs (Pascal GP102, GP104, GP106,
GP107, GP108) from **your own** NVIDIA Linux driver, so nouveau can use those
engines. Existing `linux-firmware` files (`acr/`, `gr/`, `sec2/*-1.bin`,
`sec2/*.bin`) are never overwritten.

NVIDIA never released this firmware in linux-firmware. It ships only inside
NVIDIA's own Linux driver. This tool copies it out on your machine, as envytools'
`extract_firmware.py` did for the older VP2-VP5 video engines. The firmware is
never part of this repository, and you must not redistribute the files it writes.

License: GPL-2.0-or-later (this directory and `tests/test_nvidia_fw_extract.py`).

## Use

```sh
# from an installer you already have (it is read, never run)
sudo nvidia-fw-extract NVIDIA-Linux-x86_64-580.196.07.run

# or download NVIDIA's installer on this machine and read it
sudo nvidia-fw-extract --download            # newest 580.x NVIDIA lists
sudo nvidia-fw-extract --download 580.178.04

# or from an installed driver source tree (DKMS: /usr/src/nvidia-<version>/) or an extracted installer
sudo nvidia-fw-extract                       # searches /usr/src, newest version first
sudo nvidia-fw-extract /path/to/NVIDIA-Linux-x86_64-580.196.07/

# check what is installed
nvidia-fw-extract --verify
```

Options: `--prefix DIR` (default `/lib/firmware`), `--dry-run`, `--tmpdir DIR`
(where a download is kept while it is read; default `$TMPDIR`, else `/var/tmp`,
because the installer is about 400 MB and `/tmp` is often a small tmpfs).

A plain `--download` reads NVIDIA's download index at run time and takes the
newest 580.x release (580 is the last driver branch for Pascal). If that release
does not carry the firmware, older 580.x releases are tried, newest first, up to
three downloads in total. If the index cannot be read, the tool stops and asks
for `--download VERSION` or a local `.run`. Downloads time out after 60 s
without data, and a body shorter than its Content-Length is reported as an
incomplete download. A chip link directory that is a dangling symlink is left
alone with a warning. Several installed driver
trees are tried newest version first; the first one that carries every file wins.

Exit status: 0 all files written, 2 some engine skipped because the driver lacks
part of its files (the others are written), 1 nothing written (error).

Unpacking an installer needs `zstd` (580 series), `xz` or `gzip`, depending on
how NVIDIA compressed it.

## What it writes

| File | SHA-256 (580.196.07 / 580.196.11) | SHA-256 (580.178.04) |
|---|---|---|
| `nvidia/gp102/nvdec/image.bin` | `5cc462cde68020a74cfee3fca143f29cb53bd66262ccbb914681b5f3f1dc70d0` | same |
| `nvidia/gp102/nvdec/desc.bin` | `381a7e4eaaabc87f2e5fa6afafeefcc443f1628fdce191a897165c313b37adcf` | same |
| `nvidia/gp102/nvdec/sig.bin` | `2ebe0dfe3cf9ea29b0968ace3e296679fda2ec219f98d8a38b42d34ac7605bcf` | same |
| `nvidia/gp107/nvdec/image.bin` | `1a162e65094f5e8cdf70166d8ee6468e132ccf47b703c29ea2a37d453f791fab` | same |
| `nvidia/gp107/nvdec/desc.bin` | `381a7e4eaaabc87f2e5fa6afafeefcc443f1628fdce191a897165c313b37adcf` | same |
| `nvidia/gp107/nvdec/sig.bin` | `684f8d4047b911015f9e4277494856ecda03aea4bdc22dc07f4a3bca5f1e4c16` | same |
| `nvidia/gp102/nvenc/image.bin` | `cd91dce1fe5ceb5cee644a24881ff65d21a07a3ec2b5d8cff052e90a0366e736` | same |
| `nvidia/gp102/nvenc/desc.bin` | `bc5df1cb88aed4629ea6fa9ad0a51748736f1a28eb573e5f8d0663009e377a79` | same |
| `nvidia/gp102/pmu/image.bin` | `c10aa488be131cd9276ba66a513aed6f49cf6283fdc9a83bc5a971b01460dd7f` | `2980c0eea45a0bfcb93a5138b8ab222826e8248672672caef2a88b6eb0a45b5f` |
| `nvidia/gp102/pmu/desc.bin` | `a936ea8e5fcffe290920db851a8a303fbc376cefc61245c2dcfe3e85ebf9a344` | `02f2af6553e42fa4cdb07613799cff5a3abd62056bf59685806f910e68b6733a` |
| `nvidia/gp102/pmu/sig.bin` | `28577ee8c20195bbeddedfd171674bbb1d46f1621b6caf34749e3713a74c2257` | `5f61eef8f1749300e248e7d5aa196d7abfc106d38ee00f3a4a924c9cb32211b5` |
| `nvidia/gp102/sec2/image-2.bin` | `934594289095c4cef05f1c1f92f603ed1e22a2c66d4333631b19b1c02ba64aed` | `7b30debec1182643fd91aa003e8aa3b026a00058e22e3c6f9ada86ed8990868b` |
| `nvidia/gp102/sec2/desc-2.bin` | `88ad6f62376740a6181e364fbf0011740f3d13aa8abc3115807e6a57de66f3a6` | `671429aebb50b2e4b01e8677528b4db1a86edaa3d8a5af0a74b7ab1af5d75d30` |
| `nvidia/gp102/sec2/sig-2.bin` | `4911e235cd633adb55cda04aea70245649ee01058256cf634b3fe1bcd989ec91` | `8403cfdb08fdc589fa671a12483709803a74fac25470decdd9667c42f6de35a8` |
| `nvidia/gp102/acr/bl-1.bin` | `01326cc997716bebb0eab9fe1f463fffa0ee586079e4ca0e5bb096ab6fcfedab` | same |
| `nvidia/gp102/acr/ucode_load-1.bin` | `e098200b6d34bf87e314e16990167e45f5dd0233eda88af483f21c481850fc9c` | same |

`gp104` and `gp106` link to the `gp102` NVDEC files, `gp108` to the `gp107` NVDEC
files, and `gp104`..`gp108` to the `gp102` NVENC, PMU, SEC2 v2 and ACR v1 files
(relative symlinks, the same way linux-firmware shares files between chips).

- `nvdec/{image,sig}.bin`, `nvenc/image.bin`, `pmu/{image,desc,sig}.bin`, and
  `sec2/{image,desc,sig}-2.bin` are NVIDIA's bytes, unchanged (`pmu/desc.bin`
  uses nouveau's `struct nvfw_ls_desc_v2` layout; `sec2/desc-2.bin` uses
  `struct nvfw_ls_desc_v1`).
- `acr/{bl-1,ucode_load-1}.bin` wrap NVIDIA's ACR HS load image, signatures and
  bootloader in nouveau's `nvfw_bin_hdr` + `nvfw_hs_header` / `nvfw_bl_desc`
  container format, leaving `linux-firmware`'s `acr/{bl,ucode_load}.bin`
  untouched.
- `nvdec/desc.bin` and `nvenc/desc.bin` are generated by this tool: nouveau's LS
  firmware descriptor (`struct nvfw_ls_desc_v1`,
  `drivers/gpu/drm/nouveau/include/nvfw/ls.h`) that says where the bootloader,
  code and data sit in `image.bin`.

The tool finds every file by its size and SHA-256 and writes nothing that does
not match a complete pinned recipe in the table above. An engine directory is
written only when every file of one pinned recipe is found, so nouveau never
sees a partial or mixed-version firmware set (and `--verify` rejects mixed sets).
Checked against NVIDIA 580.178.04, 580.196.07 and 580.196.11; other 580-series
drivers work if their firmware matches one of the pinned sets, and unknown
driver versions fail closed. Existing files are replaced atomically; a chip
directory that is already a symlink to the shared one (as in deduplicated
firmware trees) is left alone.

## Updating the pinned firmware

Only the exact bytes listed in `RECORDS` and `ENGINE_RECIPES` are accepted. The
firmware is signed and nouveau's loader is written against these builds, so a
driver release that changes it is refused rather than picked up silently. To add
a new build:

1. Find its records in the new driver object (same packed-record format) and
   add their size and SHA-256 to `RECORDS`, keeping the old ones.
2. Add a new complete recipe entry to `ENGINE_RECIPES` (checking `make_ls_desc`
   if a layout table changed) and list its SHA-256s in the table above.
3. Boot the new files through nouveau on real hardware before merging, and add
   the driver's object hash to `TESTED_DRIVERS`.

## Tests

`python3 -m unittest tests.test_nvidia_fw_extract` builds synthetic driver
objects and installers from random bytes; no NVIDIA data is needed or stored.
