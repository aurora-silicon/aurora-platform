# Select the official NVIDIA Vulkan/OpenGL/EGL/GBM stack automatically in login
# shells when an NVIDIA eGPU with a connected external display is active, and
# clear only Aurora-owned overrides when undocked. Preserves any explicit user
# override set either before or after initial eGPU import.
_aurora_egpu_gen="${AURORA_EGPU_GENERATOR:-/usr/lib/systemd/user-environment-generators/60-aurora-egpu}"
if [ -x "$_aurora_egpu_gen" ]; then
  _aurora_egpu_out=$("$_aurora_egpu_gen" 2>/dev/null) || _aurora_egpu_out=
  if [ -n "$_aurora_egpu_out" ]; then
    _aurora_vk_new=
    _aurora_glx_new=
    _aurora_egl_new=
    _aurora_gbm_new=
    _aurora_drm_new=
    while IFS='=' read -r _aurora_k _aurora_v; do
      case "$_aurora_k" in
        VK_DRIVER_FILES) _aurora_vk_new=$_aurora_v ;;
        __GLX_VENDOR_LIBRARY_NAME) _aurora_glx_new=$_aurora_v ;;
        __EGL_VENDOR_LIBRARY_FILENAMES) _aurora_egl_new=$_aurora_v ;;
        GBM_BACKEND) _aurora_gbm_new=$_aurora_v ;;
        AQ_DRM_DEVICES) _aurora_drm_new=$_aurora_v ;;
      esac
    done <<EOF
$_aurora_egpu_out
EOF
    if [ -n "$_aurora_vk_new" ] && { [ -z "${VK_DRIVER_FILES:-}" ] || [ "${VK_DRIVER_FILES:-}" = "${AURORA_EGPU_VK_DRIVER_FILES:-}" ]; }; then
      export VK_DRIVER_FILES="$_aurora_vk_new" AURORA_EGPU_VK_DRIVER_FILES="$_aurora_vk_new"
    elif [ "${VK_DRIVER_FILES:-}" != "${AURORA_EGPU_VK_DRIVER_FILES:-}" ]; then
      unset AURORA_EGPU_VK_DRIVER_FILES
    fi
    if [ -n "$_aurora_glx_new" ] && { [ -z "${__GLX_VENDOR_LIBRARY_NAME:-}" ] || { [ "${AURORA_EGPU_ACTIVE:-}" = "1" ] && [ "${__GLX_VENDOR_LIBRARY_NAME:-}" = "nvidia" ]; }; }; then
      export __GLX_VENDOR_LIBRARY_NAME="$_aurora_glx_new"
    fi
    if [ -n "$_aurora_gbm_new" ] && { [ -z "${GBM_BACKEND:-}" ] || { [ "${AURORA_EGPU_ACTIVE:-}" = "1" ] && [ "${GBM_BACKEND:-}" = "nvidia-drm" ]; }; }; then
      export GBM_BACKEND="$_aurora_gbm_new"
    fi
    if [ -n "$_aurora_drm_new" ] && { [ -z "${AQ_DRM_DEVICES:-}" ] || [ "${AQ_DRM_DEVICES:-}" = "${AURORA_EGPU_DRM_DEVICES:-}" ]; }; then
      export AQ_DRM_DEVICES="$_aurora_drm_new" AURORA_EGPU_DRM_DEVICES="$_aurora_drm_new"
    elif [ "${AQ_DRM_DEVICES:-}" != "${AURORA_EGPU_DRM_DEVICES:-}" ]; then
      unset AURORA_EGPU_DRM_DEVICES
    fi
    if [ -n "$_aurora_egl_new" ] && { [ -z "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" ] || [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ]; }; then
      export __EGL_VENDOR_LIBRARY_FILENAMES="$_aurora_egl_new" AURORA_EGPU_EGL_FILENAMES="$_aurora_egl_new"
    elif [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" != "${AURORA_EGPU_EGL_FILENAMES:-}" ]; then
      unset AURORA_EGPU_EGL_FILENAMES
    fi
    export AURORA_EGPU_ACTIVE=1
    unset _aurora_k _aurora_v _aurora_vk_new _aurora_glx_new _aurora_egl_new _aurora_gbm_new _aurora_drm_new
  elif [ "${AURORA_EGPU_ACTIVE:-}" = "1" ]; then
    [ -n "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && [ "${VK_DRIVER_FILES:-}" = "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && unset VK_DRIVER_FILES
    [ "${__GLX_VENDOR_LIBRARY_NAME:-}" = "nvidia" ] && unset __GLX_VENDOR_LIBRARY_NAME
    [ "${GBM_BACKEND:-}" = "nvidia-drm" ] && unset GBM_BACKEND
    [ -n "${AURORA_EGPU_DRM_DEVICES:-}" ] && [ "${AQ_DRM_DEVICES:-}" = "${AURORA_EGPU_DRM_DEVICES:-}" ] && unset AQ_DRM_DEVICES
    [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ] && unset __EGL_VENDOR_LIBRARY_FILENAMES
    unset AURORA_EGPU_ACTIVE AURORA_EGPU_VK_DRIVER_FILES AURORA_EGPU_DRM_DEVICES AURORA_EGPU_EGL_FILENAMES
  fi
  unset _aurora_egpu_out
fi
unset _aurora_egpu_gen
