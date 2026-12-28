# nvidia-ngx-extract

Installs the x86_64 Wine NGX PE files (`nvngx.dll`, `_nvngx.dll`, and when
present `nvngx_dlssg.dll`, `nvngx_update.exe`, and
`ngx-builtins/nvngx_dlssd.dll`) from **your own** matching official NVIDIA
Linux x86_64 driver into `<nvidia_lib_dir>/nvidia/wine/`.

NVIDIA's ARM64 Linux driver ships `libnvidia-ngx.so.<version>` and the Vulkan
NGX/Reflex extensions (`VK_NVX_binary_import`, `VK_NVX_image_view_handle`,
`VK_NV_low_latency2`), but omits the x86_64 Wine PE DLLs that Proton's
`find_nvidia_wine_dll_dir()` looks for at
`$(dirname $(realpath libGLX_nvidia.so.0))/nvidia/wine/nvngx.dll`. Placing
those files from the matching NVIDIA x86_64 driver lets Proton auto-discover
them and enable DLSS Super Resolution, DLAA, DLSS Frame Generation, and NVIDIA
Reflex out of the box.

These files are never part of this repository, and you must not redistribute
the files this tool writes.

License: GPL-2.0-or-later (this directory and `tests/test_nvidia_ngx_extract.py`).

## Use

```sh
# download NVIDIA's matching x86_64 installer and extract NGX files (never runs the installer)
sudo nvidia-ngx-extract --download

# or pin a specific version
sudo nvidia-ngx-extract --download 595.45.04

# or read from a local NVIDIA-Linux-x86_64-<ver>.run or extracted directory
sudo nvidia-ngx-extract NVIDIA-Linux-x86_64-595.45.04.run
sudo nvidia-ngx-extract /path/to/NVIDIA-Linux-x86_64-595.45.04/

# verify installed files
nvidia-ngx-extract --verify
```

Options:

- `--dest DIR`: destination directory (default:
  `<dirname(realpath(libGLX_nvidia.so.0))>/nvidia/wine`).
- `--version VERSION`: override the auto-detected installed NVIDIA driver
  version (auto-detection checks `libGLX_nvidia.so.*`,
  `/sys/module/nvidia/version`, and `nvidia-smi`).
- `--tmpdir DIR`: where a downloaded `.run` installer is kept while it is read
  (default `$TMPDIR`, else `/var/tmp`).
- `--dry-run`: list what would be written without modifying `--dest`.
- `--verify`: verify required and installed optional NGX PE files under
  `--dest`.

After extracting on an active session with an eGPU attached, refresh the user
environment with `sudo systemctl start aurora-nvidia-egpu.service` (or log back
in) so `NVIDIA_WINE_DLL_DIR`, `PROTON_ENABLE_NVAPI=1`, and
`DXVK_ENABLE_NVAPI=1` are exported automatically.

Unpacking a `.run` installer needs `zstd`, `xz`, or `gzip`, depending on how
NVIDIA compressed that driver release. The installer script is never executed;
the makeself payload offset is parsed directly and only the NGX PE files are
read from the tar stream, with path traversal and symlink members rejected.

Exit status: `0` on success, `1` on error or failed verification.

## Tests

`python3 -m unittest tests.test_nvidia_ngx_extract` builds synthetic PE images
and `.run` installers in temporary directories; no NVIDIA binaries are needed
or stored.
