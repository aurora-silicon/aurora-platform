# Select the official NVIDIA Vulkan/OpenGL/EGL/GBM stack automatically in login
# shells when an NVIDIA eGPU with a connected external display is active, and
# clear Aurora-managed overrides when undocked. Preserves explicit user-set
# VK_DRIVER_FILES when AURORA_EGPU_ACTIVE is not set.
_aurora_egpu_gen="${AURORA_EGPU_GENERATOR:-/usr/lib/systemd/user-environment-generators/60-aurora-egpu}"
if [ -x "$_aurora_egpu_gen" ]; then
  _aurora_egpu_out=$("$_aurora_egpu_gen" 2>/dev/null) || _aurora_egpu_out=
  if [ -n "$_aurora_egpu_out" ]; then
    if [ -z "${VK_DRIVER_FILES:-}" ] || [ "${AURORA_EGPU_ACTIVE:-}" = "1" ]; then
      while IFS='=' read -r _aurora_k _aurora_v; do
        case "$_aurora_k" in
          AURORA_EGPU_ACTIVE|VK_DRIVER_FILES|__GLX_VENDOR_LIBRARY_NAME|__EGL_VENDOR_LIBRARY_FILENAMES|GBM_BACKEND|AQ_DRM_DEVICES)
            export "$_aurora_k=$_aurora_v"
            ;;
        esac
      done <<EOF
$_aurora_egpu_out
EOF
      unset _aurora_k _aurora_v
    fi
  elif [ "${AURORA_EGPU_ACTIVE:-}" = "1" ]; then
    unset AURORA_EGPU_ACTIVE VK_DRIVER_FILES __GLX_VENDOR_LIBRARY_NAME __EGL_VENDOR_LIBRARY_FILENAMES GBM_BACKEND AQ_DRM_DEVICES
  fi
  unset _aurora_egpu_out
fi
unset _aurora_egpu_gen
