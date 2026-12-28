# Select the official NVIDIA Vulkan/OpenGL/EGL/GBM/KWin/NGX stack automatically
# in login shells when an NVIDIA eGPU with a connected external display is
# active, and clear only Aurora-owned overrides when undocked. Each variable
# tracks its own ownership marker so explicit user values set before or after
# import (even if equal to NVIDIA defaults) are never overwritten or unset.
_aurora_egpu_gen="${AURORA_EGPU_GENERATOR:-/usr/lib/systemd/user-environment-generators/60-aurora-egpu}"
if [ -x "$_aurora_egpu_gen" ]; then
  if [ -n "${AURORA_EGPU_UPLOAD_SHADOW+x}" ]; then
    _aurora_egpu_out=$(AURORA_EGPU_UPLOAD_SHADOW="$AURORA_EGPU_UPLOAD_SHADOW" "$_aurora_egpu_gen" 2>/dev/null) || _aurora_egpu_out=
  else
    _aurora_egpu_out=$("$_aurora_egpu_gen" 2>/dev/null) || _aurora_egpu_out=
  fi
  if [ -n "$_aurora_egpu_out" ]; then
    _aurora_vk_new=
    _aurora_shadow_real_new=
    _aurora_glx_new=
    _aurora_egl_new=
    _aurora_gbm_new=
    _aurora_drm_new=
    _aurora_kwin_new=
    _aurora_wine_new=
    _aurora_proton_nvapi_new=
    _aurora_dxvk_nvapi_new=
    while IFS='=' read -r _aurora_k _aurora_v; do
      case "$_aurora_k" in
        VK_DRIVER_FILES) _aurora_vk_new=$_aurora_v ;;
        EGPU_SHADOW_REAL_ICD) _aurora_shadow_real_new=$_aurora_v ;;
        __GLX_VENDOR_LIBRARY_NAME) _aurora_glx_new=$_aurora_v ;;
        __EGL_VENDOR_LIBRARY_FILENAMES) _aurora_egl_new=$_aurora_v ;;
        GBM_BACKEND) _aurora_gbm_new=$_aurora_v ;;
        AQ_DRM_DEVICES) _aurora_drm_new=$_aurora_v ;;
        KWIN_DRM_DEVICES) _aurora_kwin_new=$_aurora_v ;;
        NVIDIA_WINE_DLL_DIR) _aurora_wine_new=$_aurora_v ;;
        PROTON_ENABLE_NVAPI) _aurora_proton_nvapi_new=$_aurora_v ;;
        DXVK_ENABLE_NVAPI) _aurora_dxvk_nvapi_new=$_aurora_v ;;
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
    if [ -n "$_aurora_kwin_new" ] && { [ -z "${KWIN_DRM_DEVICES:-}" ] || { [ -n "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ] && [ "${KWIN_DRM_DEVICES:-}" = "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ]; }; }; then
      export KWIN_DRM_DEVICES="$_aurora_kwin_new" AURORA_EGPU_KWIN_DRM_DEVICES="$_aurora_kwin_new"
    elif [ -n "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ] && [ "${KWIN_DRM_DEVICES:-}" != "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ]; then
      unset AURORA_EGPU_KWIN_DRM_DEVICES
    fi
    if [ -n "$_aurora_shadow_real_new" ]; then
      if [ -z "${EGPU_SHADOW_REAL_ICD:-}" ] || { [ -n "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ] && [ "${EGPU_SHADOW_REAL_ICD:-}" = "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ]; }; then
        export EGPU_SHADOW_REAL_ICD="$_aurora_shadow_real_new" AURORA_EGPU_SHADOW_REAL_ICD="$_aurora_shadow_real_new"
      elif [ -n "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ]; then
        unset AURORA_EGPU_SHADOW_REAL_ICD
      fi
    elif [ -n "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ]; then
      [ "${EGPU_SHADOW_REAL_ICD:-}" = "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ] && unset EGPU_SHADOW_REAL_ICD
      unset AURORA_EGPU_SHADOW_REAL_ICD
    fi
    if [ -n "$_aurora_egl_new" ]; then
      if [ -z "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" ] || { [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ]; }; then
        export __EGL_VENDOR_LIBRARY_FILENAMES="$_aurora_egl_new" AURORA_EGPU_EGL_FILENAMES="$_aurora_egl_new"
      elif [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ]; then
        unset AURORA_EGPU_EGL_FILENAMES
      fi
    elif [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ]; then
      [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ] && unset __EGL_VENDOR_LIBRARY_FILENAMES
      unset AURORA_EGPU_EGL_FILENAMES
    fi
    if [ -n "$_aurora_wine_new" ]; then
      if [ -z "${NVIDIA_WINE_DLL_DIR:-}" ] || { [ -n "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ] && [ "${NVIDIA_WINE_DLL_DIR:-}" = "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ]; }; then
        export NVIDIA_WINE_DLL_DIR="$_aurora_wine_new" AURORA_EGPU_NVIDIA_WINE_DLL_DIR="$_aurora_wine_new"
      elif [ -n "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ]; then
        unset AURORA_EGPU_NVIDIA_WINE_DLL_DIR
      fi
    elif [ -n "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ]; then
      [ "${NVIDIA_WINE_DLL_DIR:-}" = "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ] && unset NVIDIA_WINE_DLL_DIR
      unset AURORA_EGPU_NVIDIA_WINE_DLL_DIR
    fi
    if [ -n "$_aurora_proton_nvapi_new" ]; then
      if [ -z "${PROTON_ENABLE_NVAPI:-}" ] || { [ -n "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ] && [ "${PROTON_ENABLE_NVAPI:-}" = "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ]; }; then
        export PROTON_ENABLE_NVAPI="$_aurora_proton_nvapi_new" AURORA_EGPU_PROTON_ENABLE_NVAPI="$_aurora_proton_nvapi_new"
      elif [ -n "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ]; then
        unset AURORA_EGPU_PROTON_ENABLE_NVAPI
      fi
    elif [ -n "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ]; then
      [ "${PROTON_ENABLE_NVAPI:-}" = "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ] && unset PROTON_ENABLE_NVAPI
      unset AURORA_EGPU_PROTON_ENABLE_NVAPI
    fi
    if [ -n "$_aurora_dxvk_nvapi_new" ]; then
      if [ -z "${DXVK_ENABLE_NVAPI:-}" ] || { [ -n "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ] && [ "${DXVK_ENABLE_NVAPI:-}" = "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ]; }; then
        export DXVK_ENABLE_NVAPI="$_aurora_dxvk_nvapi_new" AURORA_EGPU_DXVK_ENABLE_NVAPI="$_aurora_dxvk_nvapi_new"
      elif [ -n "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ]; then
        unset AURORA_EGPU_DXVK_ENABLE_NVAPI
      fi
    elif [ -n "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ]; then
      [ "${DXVK_ENABLE_NVAPI:-}" = "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ] && unset DXVK_ENABLE_NVAPI
      unset AURORA_EGPU_DXVK_ENABLE_NVAPI
    fi
    unset _aurora_k _aurora_v _aurora_vk_new _aurora_shadow_real_new _aurora_glx_new _aurora_egl_new _aurora_gbm_new _aurora_drm_new _aurora_kwin_new _aurora_wine_new _aurora_proton_nvapi_new _aurora_dxvk_nvapi_new
  else
    [ -n "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && [ "${VK_DRIVER_FILES:-}" = "${AURORA_EGPU_VK_DRIVER_FILES:-}" ] && unset VK_DRIVER_FILES
    [ -n "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ] && [ "${EGPU_SHADOW_REAL_ICD:-}" = "${AURORA_EGPU_SHADOW_REAL_ICD:-}" ] && unset EGPU_SHADOW_REAL_ICD
    [ -n "${AURORA_EGPU_GLX_VENDOR:-}" ] && [ "${__GLX_VENDOR_LIBRARY_NAME:-}" = "${AURORA_EGPU_GLX_VENDOR:-}" ] && unset __GLX_VENDOR_LIBRARY_NAME
    [ -n "${AURORA_EGPU_GBM_BACKEND:-}" ] && [ "${GBM_BACKEND:-}" = "${AURORA_EGPU_GBM_BACKEND:-}" ] && unset GBM_BACKEND
    [ -n "${AURORA_EGPU_DRM_DEVICES:-}" ] && [ "${AQ_DRM_DEVICES:-}" = "${AURORA_EGPU_DRM_DEVICES:-}" ] && unset AQ_DRM_DEVICES
    [ -n "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ] && [ "${KWIN_DRM_DEVICES:-}" = "${AURORA_EGPU_KWIN_DRM_DEVICES:-}" ] && unset KWIN_DRM_DEVICES
    [ -n "${AURORA_EGPU_EGL_FILENAMES:-}" ] && [ "${__EGL_VENDOR_LIBRARY_FILENAMES:-}" = "${AURORA_EGPU_EGL_FILENAMES:-}" ] && unset __EGL_VENDOR_LIBRARY_FILENAMES
    [ -n "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ] && [ "${NVIDIA_WINE_DLL_DIR:-}" = "${AURORA_EGPU_NVIDIA_WINE_DLL_DIR:-}" ] && unset NVIDIA_WINE_DLL_DIR
    [ -n "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ] && [ "${PROTON_ENABLE_NVAPI:-}" = "${AURORA_EGPU_PROTON_ENABLE_NVAPI:-}" ] && unset PROTON_ENABLE_NVAPI
    [ -n "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ] && [ "${DXVK_ENABLE_NVAPI:-}" = "${AURORA_EGPU_DXVK_ENABLE_NVAPI:-}" ] && unset DXVK_ENABLE_NVAPI
    unset AURORA_EGPU_VK_DRIVER_FILES AURORA_EGPU_SHADOW_REAL_ICD AURORA_EGPU_GLX_VENDOR AURORA_EGPU_GBM_BACKEND AURORA_EGPU_DRM_DEVICES AURORA_EGPU_KWIN_DRM_DEVICES AURORA_EGPU_EGL_FILENAMES AURORA_EGPU_NVIDIA_WINE_DLL_DIR AURORA_EGPU_PROTON_ENABLE_NVAPI AURORA_EGPU_DXVK_ENABLE_NVAPI
  fi
  unset _aurora_egpu_out
fi
unset _aurora_egpu_gen
