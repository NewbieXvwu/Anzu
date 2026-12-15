// SPDX-License-Identifier: GPL-3.0-or-later

//! Renderer backend trait and feature descriptions for `anzu-gpu`.
//!
//! A concrete backend (such as `rutabaga_gfx` in a later issue, or
//! [`crate::FakeBackend`] in tests) reports device capabilities, serves
//! capability sets, and manages renderer contexts and resource lifetimes.

/// Maximum valid virtio-gpu capset identifier (`MAX_CAPSET_ID` in
/// `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const MAX_CAPSET_ID: u32 = 63;

/// Maximum number of per-context fence rings (`MAX_RINGS` in
/// `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const MAX_RINGS: u32 = 64;

/// Maximum length of an explicit context debug name, excluding the trailing
/// NUL byte (`DEBUG_NAME_MAX_LEN - 1` in `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const MAX_DEBUG_NAME_LEN: usize = 64;

/// Description of one capability set advertised by the backend.
///
/// Matches the per-capset metadata queried by Linux's `virtio_gpu` driver in
/// `drivers/gpu/drm/virtio/virtgpu_kms.c` and checked by
/// `virtio_gpu_get_caps_ioctl` in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsetInfo {
    /// Capset identifier (for example `VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN`).
    pub id: u32,
    /// Highest supported version of this capset.
    pub max_version: u32,
    /// Size in bytes of the host capset payload.
    pub max_size: u32,
}

/// Device feature flags reported through `DRM_IOCTL_GET_CAP` and
/// `DRM_IOCTL_VIRTGPU_GETPARAM`.
///
/// Mirrors the feature booleans tracked on `struct virtio_gpu_device`
/// (`drivers/gpu/drm/virtio/virtgpu_drv.h`) and `drm_driver.driver_features`
/// (`drivers/gpu/drm/virtio/virtgpu_drv.c`, `drivers/gpu/drm/virtio/virtgpu_display.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendFeatures {
    /// `VIRTIO_GPU_F_VIRGL` (`VIRTGPU_PARAM_3D_FEATURES`).
    pub has_virgl_3d: bool,
    /// `VIRTIO_GPU_F_RESOURCE_BLOB` (`VIRTGPU_PARAM_RESOURCE_BLOB`).
    pub has_resource_blob: bool,
    /// Host-visible shared memory region (`VIRTGPU_PARAM_HOST_VISIBLE`).
    pub has_host_visible: bool,
    /// `VIRTIO_GPU_F_RESOURCE_UUID` (`VIRTGPU_PARAM_CROSS_DEVICE`).
    pub has_cross_device: bool,
    /// `VIRTIO_GPU_F_CONTEXT_INIT` (`VIRTGPU_PARAM_CONTEXT_INIT` and
    /// `VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME`).
    pub has_context_init: bool,
    /// `DRIVER_MODESET` (controls KMS capabilities in `drm_getcap`).
    pub has_modeset: bool,
    /// `DRIVER_ATOMIC` (used by `DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP`).
    pub has_atomic: bool,
    /// `DRIVER_SYNCOBJ` (`DRM_CAP_SYNCOBJ`).
    pub has_syncobj: bool,
    /// `DRIVER_SYNCOBJ_TIMELINE` (`DRM_CAP_SYNCOBJ_TIMELINE`).
    pub has_syncobj_timeline: bool,
    /// `mode_config.preferred_depth` (`DRM_CAP_DUMB_PREFERRED_DEPTH`).
    pub preferred_depth: u32,
    /// `mode_config.prefer_shadow` (`DRM_CAP_DUMB_PREFER_SHADOW`).
    pub prefer_shadow: bool,
    /// `mode_config.cursor_width` (0 falls back to 64 in `drm_getcap`).
    pub cursor_width: u32,
    /// `mode_config.cursor_height` (0 falls back to 64 in `drm_getcap`).
    pub cursor_height: u32,
    /// `!mode_config.fb_modifiers_not_supported` (`DRM_CAP_ADDFB2_MODIFIERS`).
    /// `virtio_gpu` sets `fb_modifiers_not_supported = true` in
    /// `drivers/gpu/drm/virtio/virtgpu_display.c`.
    pub supports_fb_modifiers: bool,
    /// `mode_config.async_page_flip` (`DRM_CAP_ASYNC_PAGE_FLIP`).
    pub async_page_flip: bool,
}

impl Default for BackendFeatures {
    fn default() -> Self {
        Self {
            has_virgl_3d: true,
            has_resource_blob: true,
            has_host_visible: true,
            has_cross_device: false,
            has_context_init: true,
            has_modeset: true,
            has_atomic: true,
            has_syncobj: true,
            has_syncobj_timeline: true,
            preferred_depth: 0,
            prefer_shadow: false,
            cursor_width: 64,
            cursor_height: 64,
            supports_fb_modifiers: false,
            async_page_flip: false,
        }
    }
}

/// Validated parameters passed to [`Backend::create_context`] when
/// `DRM_IOCTL_VIRTGPU_CONTEXT_INIT` initializes a file's renderer context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextInitParams {
    /// Unique per-open context ID (1-based, matching `virtio_gpu_driver_open`
    /// in `drivers/gpu/drm/virtio/virtgpu_kms.c`).
    pub ctx_id: u32,
    /// Selected capset ID (`VIRTGPU_CONTEXT_PARAM_CAPSET_ID`), if provided.
    pub capset_id: Option<u32>,
    /// Number of fence rings (`VIRTGPU_CONTEXT_PARAM_NUM_RINGS`), 0 if omitted.
    pub num_rings: u32,
    /// Bitmask of pollable rings (`VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK`).
    pub poll_rings_mask: u64,
    /// Optional explicit debug name (`VIRTGPU_CONTEXT_PARAM_DEBUG_NAME`).
    pub debug_name: Option<String>,
}

/// Renderer backend driven by [`crate::DrmDevice`] and [`crate::DrmFile`].
pub trait Backend: Send {
    /// Device feature flags.
    fn features(&self) -> BackendFeatures;

    /// Supported capability sets.
    fn capsets(&self) -> &[CapsetInfo];

    /// Bitmask of supported capset IDs (`1 << id` for each capset with
    /// `id <= MAX_CAPSET_ID`), as computed in
    /// `drivers/gpu/drm/virtio/virtgpu_kms.c`.
    fn capset_id_mask(&self) -> u64 {
        let mut mask = 0u64;
        for cap in self.capsets() {
            if cap.id <= MAX_CAPSET_ID {
                mask |= 1u64 << cap.id;
            }
        }
        mask
    }

    /// Returns the raw capability-set bytes for `(capset_id, version)`.
    ///
    /// Called only after `DrmFile` has verified that `capset_id` exists and
    /// `version <= max_version`.
    fn get_capset(&self, capset_id: u32, version: u32) -> Result<Vec<u8>, i64>;

    /// Creates a renderer context for an open DRM file.
    fn create_context(&mut self, params: &ContextInitParams) -> Result<(), i64>;

    /// Destroys a previously created renderer context when its file closes.
    fn destroy_context(&mut self, ctx_id: u32);

    /// Destroys a backend resource once its last GEM handle (and later
    /// `DmaBuf`) is gone.
    fn destroy_resource(&mut self, resource_id: u32);
}
