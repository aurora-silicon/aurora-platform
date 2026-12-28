# Aurora NVIDIA Thunderbolt / USB4 eGPU Integration

Opt-in platform integration for discrete NVIDIA eGPUs attached over Thunderbolt
/ USB4 PCIe tunneling on Apple Silicon Macs running the open-source NVIDIA
kernel modules (`nvidia-open`) together with matching NVIDIA Vulkan/EGL/GLX/GBM
userspace (`nvidia_icd.json`, `10_nvidia.json`, `nvidia-drm_gbm.so`,
`nvidia-modprobe`).

## Components (`make install-egpu`)

- `aurora-nvidia-egpu.conf` (`/usr/lib/modprobe.d/`): sets `drm_ttm_helper`
  softdep, `nvidia_drm modeset=1 fbdev=1`, and blacklists `nouveau`.
- `70-aurora-nvidia-egpu.rules` (`/usr/lib/udev/rules.d/`): triggers
  `aurora-nvidia-egpu.service` on `10de:` VGA/3D PCI attach, PCI detach, and
  NVIDIA DRM connector changes.
- `aurora-nvidia-egpu-up` (`$(PREFIX)/libexec/aurora/`) and
  `aurora-nvidia-egpu.service`: runs only when an NVIDIA Vulkan ICD is present
  (`ConditionPathExists=`), loads the NVIDIA modules, creates device nodes via
  `nvidia-modprobe`, enables persistence mode when `nvidia-smi` is available,
  and updates active `systemd --user` manager environments on attach/detach.
- `60-aurora-egpu` (`/usr/lib/systemd/user-environment-generators/`) and
  `aurora-egpu.sh` (`/etc/profile.d/`, POSIX sh): export per-variable
  Aurora-owned overrides for `VK_DRIVER_FILES` (automatically selecting
  `aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json` plus
  `EGPU_SHADOW_REAL_ICD` when the optional upload-shadow package is installed,
  unless `AURORA_EGPU_UPLOAD_SHADOW=0` or `/etc/aurora/egpu-upload-shadow.disable` exists), `__GLX_VENDOR_LIBRARY_NAME`,
  `__EGL_VENDOR_LIBRARY_FILENAMES`, `GBM_BACKEND`, `AQ_DRM_DEVICES`, and
  `KWIN_DRM_DEVICES` (NVIDIA primary card first, followed by remaining
  display-capable DRM cards so KDE Plasma KWin presents zero-copy on eGPU
  monitors while keeping built-in/Mac displays usable). If KWin's device list
  includes an `apple-drm` card with connectors, the generator lists a readable
  `50_mesa.json` after `10_nvidia.json` so KWin can open the Apple render node.
  This EGL list applies to all clients inheriting the environment. Vulkan, GLX
  and GBM selection stay unchanged. When x86_64 Wine NGX
  DLLs (`<nvidia_lib_dir>/nvidia/wine/nvngx.dll`) are installed, they also
  export `NVIDIA_WINE_DLL_DIR`, `PROTON_ENABLE_NVAPI=1`, and
  `DXVK_ENABLE_NVAPI=1`. Aurora-owned overrides are cleared cleanly when
  undocked; undocked Macs and user-specified overrides remain untouched.
- `nvidia-ngx-extract` (`$(PREFIX)/bin/`): extracts the matching x86_64 Wine
  NGX PE DLLs (`nvngx.dll`, `_nvngx.dll`, `nvngx_dlssg.dll`,
  `ngx-builtins/nvngx_dlssd.dll`, `nvngx_update.exe`) from your own NVIDIA
  Linux x86_64 driver into `<nvidia_lib_dir>/nvidia/wine/` so Proton enables
  DLSS Super Resolution, DLAA, DLSS Frame Generation, and NVIDIA Reflex out of
  the box. See `tools/nvidia-ngx-extract/README.md`.

## Enabling NVIDIA DLSS / NGX for Proton on ARM64

NVIDIA's ARM64 Linux driver ships `libnvidia-ngx.so` and the Vulkan NGX/Reflex
extensions but omits the x86_64 Wine PE DLLs that Proton looks for under
`$(dirname $(realpath libGLX_nvidia.so.0))/nvidia/wine/`. Extract them from the
matching official NVIDIA x86_64 driver release:

```sh
sudo nvidia-ngx-extract --download
nvidia-ngx-extract --verify
sudo systemctl start aurora-nvidia-egpu.service
```

Or extract from an already downloaded `NVIDIA-Linux-x86_64-<version>.run`
installer (it is parsed safely without executing it):

```sh
sudo nvidia-ngx-extract /path/to/NVIDIA-Linux-x86_64-<version>.run
```

## Packaging

`install-egpu` is intentionally separate from `make install` so default images
without the NVIDIA stack do not blacklist `nouveau`. Distro packaging ships it
in the opt-in `aurora-nvidia-egpu` package alongside `nvidia-open-aurora-dkms`
and requires or gates on the matching NVIDIA userspace stack (which also
provides the `nvidia-drm_gbm.so` GBM backend).
