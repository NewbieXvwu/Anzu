// SPDX-License-Identifier: GPL-3.0-or-later

//! Renderer backend trait and feature descriptions for `anzu-gpu`.
//!
//! A concrete backend (such as `rutabaga_gfx` in a later issue, or
//! [`crate::FakeBackend`] in tests) reports device capabilities, serves
//! capability sets, and manages renderer contexts, resources, blob mappings,
//! and host transfers.

use std::sync::Arc;

use crate::sync::{Fence, SyncFile};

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
/// `DRM_IOCTL_VIRTGPU_CONTEXT_INIT` or an implicit 3D operation initializes a
/// file's renderer context.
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

/// Parameters for creating a classic 2D/3D or dumb virtio-gpu resource
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_resource_create_ioctl`,
/// and `drivers/gpu/drm/virtio/virtgpu_gem.c`, `virtio_gpu_mode_dumb_create`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceCreateParams {
    pub ctx_id: Option<u32>,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
    pub size: u64,
    pub virgl: bool,
    pub dumb: bool,
}

/// Parameters for creating a blob resource
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_resource_create_blob_ioctl`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceCreateBlobParams {
    pub ctx_id: Option<u32>,
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub blob_id: u64,
    pub size: u64,
    /// Optional inline command buffer submitted before blob creation.
    pub cmd: Option<Vec<u8>>,
}

/// 3D box for host/guest transfers (`struct drm_virtgpu_3d_box`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferBox {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// Parameters for `TRANSFER_TO_HOST` and `TRANSFER_FROM_HOST`
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferParams {
    pub ctx_id: Option<u32>,
    pub resource_id: u32,
    pub box_: TransferBox,
    pub level: u32,
    pub offset: u32,
    pub stride: u32,
    pub layer_stride: u32,
}

/// Parameters for `DRM_IOCTL_VIRTGPU_EXECBUFFER` (`virtio_gpu_execbuffer_ioctl`
/// in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
#[derive(Clone, Debug)]
pub struct ExecBufferParams {
    /// Context ID owning the submission.
    pub ctx_id: u32,
    /// Validated `VIRTGPU_EXECBUF_*` flags.
    pub flags: u32,
    /// Fence ring index (`0` unless `VIRTGPU_EXECBUF_RING_IDX` is set).
    pub ring_idx: u32,
    /// Command buffer bytes copied from guest memory.
    pub command: Vec<u8>,
    /// Backend resource IDs resolved from the guest `bo_handles` array.
    pub bo_resource_ids: Vec<u32>,
    /// Optional input `sync_file` imported when `VIRTGPU_EXECBUF_FENCE_FD_IN` is set.
    pub in_fence: Option<SyncFile>,
    /// Whether the caller requested an output fence fd (`VIRTGPU_EXECBUF_FENCE_FD_OUT`).
    pub wants_out_fence: bool,
}

/// Host-visible mapping returned by [`Backend::map_blob`] for the runtime to
/// hand to `mmap` (since guest addresses are host addresses in Anzu).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobMapping {
    /// Host pointer address (`as *mut u8` when handed to the runtime).
    pub addr: usize,
    /// Mapping length in bytes.
    pub size: usize,
}

impl BlobMapping {
    /// Returns the raw host pointer for the runtime's `mmap` path.
    pub fn as_ptr(&self) -> *mut u8 {
        self.addr as *mut u8
    }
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

    /// Creates a classic 2D/3D or dumb resource with the given `resource_id`.
    fn create_resource(
        &mut self,
        resource_id: u32,
        params: &ResourceCreateParams,
    ) -> Result<(), i64>;

    /// Creates a blob resource with the given `resource_id`.
    fn create_blob(
        &mut self,
        resource_id: u32,
        params: &ResourceCreateBlobParams,
    ) -> Result<(), i64>;

    /// Maps a resource or blob into host memory, returning the pointer and
    /// size the runtime hands to `mmap`.
    fn map_blob(&mut self, resource_id: u32) -> Result<BlobMapping, i64>;

    /// Unmaps a previously mapped resource or blob (if mapped).
    fn unmap_blob(&mut self, resource_id: u32);

    /// Transfers data from guest backing storage to the host resource.
    fn transfer_to_host(&mut self, params: &TransferParams) -> Result<(), i64>;

    /// Transfers data from the host resource into guest backing storage.
    fn transfer_from_host(&mut self, params: &TransferParams) -> Result<(), i64>;

    /// Submits a 3D command buffer (`DRM_IOCTL_VIRTGPU_EXECBUFFER`) and returns
    /// the [`Fence`] that signals when the submission completes.
    fn execbuffer(&mut self, params: &ExecBufferParams) -> Result<Arc<Fence>, i64>;

    /// Destroys a backend resource once its last GEM handle and last
    /// [`crate::DmaBuf`] are gone.
    fn destroy_resource(&mut self, resource_id: u32);
}
