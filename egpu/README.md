# Aurora NVIDIA Thunderbolt / USB4 eGPU Integration

Opt-in platform integration for discrete NVIDIA eGPUs attached over Thunderbolt
/ USB4 PCIe tunneling on Apple Silicon Macs running the open-source NVIDIA
kernel modules (`nvidia-open`).

## Components (`make install-egpu`)

- `aurora-nvidia-egpu.conf` (`/usr/lib/modprobe.d/`): sets `drm_ttm_helper`
  softdep, `nvidia` open-RM + PowerMizer options, `nvidia_drm modeset=1 fbdev=1
  vblank=1`, and blacklists `nouveau`.
- `70-aurora-nvidia-egpu.rules` (`/usr/lib/udev/rules.d/`): triggers
  `aurora-nvidia-egpu.service` whenever a `10de:` VGA/3D PCI function
  enumerates.
- `aurora-nvidia-egpu-up` (`/usr/libexec/aurora/`) and
  `aurora-nvidia-egpu.service`: loads the NVIDIA modules, creates device nodes,
  enables persistence mode, ensures `nvidia-drm_gbm.so` is linked into the
  system GBM backend search path, and blanks the internal `fb0` console when an
  external display is attached to the eGPU.
- `60-aurora-egpu` (`/usr/lib/systemd/user-environment-generators/`) and
  `aurora-egpu.sh` (`/etc/profile.d/`): export `VK_DRIVER_FILES`,
  `__GLX_VENDOR_LIBRARY_NAME`, `__EGL_VENDOR_LIBRARY_FILENAMES`, `GBM_BACKEND`,
  and `AQ_DRM_DEVICES` when an NVIDIA eGPU with a connected external display is
  active. When undocked, nothing is exported and the built-in Apple GPU stack
  remains unchanged.

## Packaging

`install-egpu` is intentionally separate from `make install` so default images
without the NVIDIA stack do not blacklist `nouveau`. Distro packaging ships it
in the opt-in `aurora-nvidia-egpu` package alongside `nvidia-open-aurora-dkms`.
