# Aurora NVIDIA Thunderbolt / USB4 eGPU Integration

Opt-in platform integration for discrete NVIDIA eGPUs attached over Thunderbolt
/ USB4 PCIe tunneling on Apple Silicon Macs running the open-source NVIDIA
kernel modules (`nvidia-open`) together with matching NVIDIA Vulkan/EGL/GLX/GBM
userspace (`nvidia_icd.json`, `10_nvidia.json`, `nvidia-drm_gbm.so`).

## Components (`make install-egpu`)

- `aurora-nvidia-egpu.conf` (`/usr/lib/modprobe.d/`): sets `drm_ttm_helper`
  softdep, `nvidia` open-RM + PowerMizer options, `nvidia_drm modeset=1 fbdev=1
  vblank=1`, and blacklists `nouveau`.
- `70-aurora-nvidia-egpu.rules` (`/usr/lib/udev/rules.d/`): triggers
  `aurora-nvidia-egpu.service` on every `10de:` VGA/3D PCI attach, and runs
  `aurora-nvidia-egpu-up --sync-env` on PCI detach or DRM connector changes.
- `aurora-nvidia-egpu-up` (`/usr/libexec/aurora/`) and
  `aurora-nvidia-egpu.service`: runs only when an NVIDIA Vulkan ICD is present
  (`ConditionPathExists=`), loads the NVIDIA modules, creates device nodes,
  enables persistence mode, links `nvidia-drm_gbm.so` into the system GBM
  search path, and updates active `systemd --user` manager environments on
  attach/detach without modifying internal panel framebuffer or backlight state.
- `60-aurora-egpu` (`/usr/lib/systemd/user-environment-generators/`) and
  `aurora-egpu.sh` (`/etc/profile.d/`, POSIX sh): export `AURORA_EGPU_ACTIVE`,
  `VK_DRIVER_FILES`, `__GLX_VENDOR_LIBRARY_NAME`, `__EGL_VENDOR_LIBRARY_FILENAMES`,
  `GBM_BACKEND`, and `AQ_DRM_DEVICES` when an NVIDIA eGPU with a connected
  external display is active, and clear Aurora-managed overrides when undocked.
  Undocked Macs and user-specified `VK_DRIVER_FILES` overrides remain untouched.

## Packaging

`install-egpu` is intentionally separate from `make install` so default images
without the NVIDIA stack do not blacklist `nouveau`. Distro packaging ships it
in the opt-in `aurora-nvidia-egpu` package alongside `nvidia-open-aurora-dkms`
and requires or gates on the matching NVIDIA userspace stack.
