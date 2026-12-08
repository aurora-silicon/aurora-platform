# Select the official NVIDIA Vulkan/OpenGL/EGL/GBM stack automatically in login
# shells when an NVIDIA eGPU with a connected external display is active.
# Leaves the environment untouched when undocked or when VK_DRIVER_FILES is
# already explicitly configured.
if [ -z "${VK_DRIVER_FILES:-}" ] && [ -x /usr/lib/systemd/user-environment-generators/60-aurora-egpu ]; then
  while IFS='=' read -r _aurora_k _aurora_v; do
    [ -n "$_aurora_k" ] || continue
    case "$_aurora_k" in
      VK_DRIVER_FILES|__GLX_VENDOR_LIBRARY_NAME|__EGL_VENDOR_LIBRARY_FILENAMES|GBM_BACKEND|AQ_DRM_DEVICES)
        export "$_aurora_k=$_aurora_v"
        ;;
    esac
  done < <(/usr/lib/systemd/user-environment-generators/60-aurora-egpu 2>/dev/null)
  unset _aurora_k _aurora_v
fi
