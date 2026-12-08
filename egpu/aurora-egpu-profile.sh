# Select the official NVIDIA Vulkan/OpenGL/EGL/GBM stack automatically in login
# shells when an NVIDIA eGPU with a connected external display is active, and
# clear only Aurora-owned overrides when undocked. Each variable tracks its own
# ownership marker so explicit user values set before or after import (even if
# equal to NVIDIA defaults) are never overwritten or unset.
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
    if [ -n "$_aurora_vk_new" ] && { [ -z "${VK_DRIVER_FILES:-}" ] || { [ -n "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && [ "${VK_DRIVER_FILES:-}" = "${AURORA_EGPU_VK_DRIVER_FILES:-}" ]; }; }; then
      export VK_DRIVER_FILES="$_aurora_vk_new" AURORA_EGPU_VK_DRIVER_FILES="$_aurora_vk_new"
    elif [ -n "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && [ "${VK_DRIVER_FILES:-}" != "${AURORA_EGPU_VK_DRIVER_FILES:-}" ]; then
      unset AURORA_EGPU_VK_DRIVER_FILES
    fi
    if [ -n "$_aurora_glx_new" ] && { [ -z "${__GLX_VENDOR_LIBRARY_NAME:-}" ] || { [ -n "${AURORA_EGPU_GLX_VENDOR:-}" ] && [ "${__GLX_VENDOR_LIBRARY_NAME:-}" = "${AURORA_EGPU_GLX_VENDOR:-}" ]; }; }; then
      export __GLX_VENDOR_LIBRARY_NAME="$_aurora_glx_new" AURORA_EGPU_GLX_VENDOR="$_aurora_glx_new"
    elif [ -n "${AURORA_EGPU_GLX_VENDOR:-}" ] && [ "${__GLX_VENDOR_LIBRARY_NAME:-}" != "${AURORA_EGPU_GLX_VENDOR:-}" ]; then
      unset AURORA_EGPU_GLX_VENDOR
    fi
    if [ -n "$_aurora_gbm_new" ] && { [ -z "${GBM_BACKEND:-}" ] || { [ -n "${AURORA_EGPU_GBM_BACKEND:-}" ] && [ "${GBM_BACKEND:-}" = "${AURORA_EGPU_GBM_BACKEND:-}" ]; }; }; then
      export GBM_BACKEND="$_aurora_gbm_new" AURORA_EGPU_GBM_BACKEND="$_aurora_gbm_new"
    elif [ -n "${AURORA_EGPU_GBM_BACKEND:-}" ] && [ "${GBM_BACKEND:-}" != "${AURORA_EGPU_GBM_BACKEND:-}" ]; then
      unset AURORA_EGPU_GBM_BACKEND
    fi
    if [ -n "$_aurora_drm_new" ] && { [ -z "${AQ_DRM_DEVICES:-}" ] || { [ -n "${AURORA_EGPU_DRM_DEVICES:-}" ] && [ "${AQ_DRM_DEVICES:-}" = "${AURORA_EGPU_DRM_DEVICES:-}" ]; }; }; then
      export AQ_DRM_DEVICES="$_aurora_drm_new" AURORA_EGPU_DRM_DEVICES="$_aurora_drm_new"
    elif [ -n "${AURORA_EGPU_DRM_DEVICES:-}" ] && [ "${AQ_DRM_DEVICES:-}" != "${AURORA_EGPU_DRM_DEVICES:-}" ]; then
      unset AURORA_EGPU_DRM_DEVICES
    fi
    if [ -n "$_aurora_egl_new" ] && { [ -z "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" ] || { [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ]; }; }; then
      export __EGL_VENDOR_LIBRARY_FILENAMES="$_aurora_egl_new" AURORA_EGPU_EGL_FILENAMES="$_aurora_egl_new"
    elif [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" != "${AURORA_EGPU_EGL_FILENAMES:-}" ]; then
      unset AURORA_EGPU_EGL_FILENAMES
    fi
    unset _aurora_k _aurora_v _aurora_vk_new _aurora_glx_new _aurora_egl_new _aurora_gbm_new _aurora_drm_new
  else
    [ -n "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && [ "${VK_DRIVER_FILES:-}" = "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && unset VK_DRIVER_FILES
    [ -n "${AURORA_EGPU_GLX_VENDOR:-}" ] && [ "${__GLX_VENDOR_LIBRARY_NAME:-}" = "${AURORA_EGPU_GLX_VENDOR:-}" ] && unset __GLX_VENDOR_LIBRARY_NAME
    [ -n "${AURORA_EGPU_GBM_BACKEND:-}" ] && [ "${GBM_BACKEND:-}" = "${AURORA_EGPU_GBM_BACKEND:-}" ] && unset GBM_BACKEND
    [ -n "${AURORA_EGPU_DRM_DEVICES:-}" ] && [ "${AQ_DRM_DEVICES:-}" = "${AURORA_EGPU_DRM_DEVICES:-}" ] && unset AQ_DRM_DEVICES
    [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ] && unset __EGL_VENDOR_LIBRARY_FILENAMES
    unset AURORA_EGPU_VK_DRIVER_FILES AURORA_EGPU_GLX_VENDOR AURORA_EGPU_GBM_BACKEND AURORA_EGPU_DRM_DEVICES AURORA_EGPU_EGL_FILENAMES
  fi
  unset _aurora_egpu_out
fi
unset _aurora_egpu_gen
