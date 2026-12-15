// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-file GEM handle table, shared GEM objects, and PRIME `DmaBuf` exports.
//!
//! Follows Linux's DRM GEM and PRIME handle management:
//! - `drivers/gpu/drm/drm_gem.c`: `drm_gem_handle_create_tail` (1-based IDR
//!   handles) and `drm_gem_handle_delete` (`EINVAL` on missing handle).
//! - `drivers/gpu/drm/drm_prime.c`: `drm_gem_prime_handle_to_dmabuf` and
//!   `drm_gem_prime_fd_to_handle` (importing the same dma-buf twice on the
//!   same `drm_file` returns the same GEM handle; a resource stays alive
//!   until its last handle and last dma-buf reference are dropped).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use anzu_abi::drm::{
    VIRTGPU_BLOB_FLAG_USE_MAPPABLE, VIRTGPU_BLOB_MEM_GUEST, VIRTGPU_BLOB_MEM_HOST3D,
    VIRTGPU_BLOB_MEM_HOST3D_GUEST,
};
use anzu_abi::errno::EINVAL;

/// Ownership hook invoked when the final reference to a [`GemObject`] (all
/// GEM handles across all files and all exported [`DmaBuf`]s) is dropped.
pub(crate) trait ResourceOwner: Send + Sync {
    fn release_resource(&self, resource_id: u32);
}

/// Byte and block layout of a single-plane virtio-gpu / Gallium pixel format.
///
/// Matches `enum virtio_gpu_formats` (`include/uapi/linux/virtio_gpu.h`) and
/// single-plane `enum virgl_formats` (`minigbm/external/virgl_hw.h`,
/// gfxstream `host/VirtioGpuFormatUtils.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatLayout {
    /// Texels per block horizontally (`1` for uncompressed, `4` for 4x4 compressed).
    pub block_width: u32,
    /// Texels per block vertically (`1` for uncompressed, `4` for 4x4 compressed).
    pub block_height: u32,
    /// Bytes per block (equals bytes per pixel when `block_width == 1 && block_height == 1`).
    pub block_bytes: u32,
}

impl FormatLayout {
    pub const fn new(block_width: u32, block_height: u32, block_bytes: u32) -> Self {
        Self {
            block_width,
            block_height,
            block_bytes,
        }
    }

    /// Tight linear byte width of a single block-row spanning `width` texels.
    pub fn row_bytes(self, width: u32) -> Option<u64> {
        u64::from(width)
            .div_ceil(u64::from(self.block_width))
            .checked_mul(u64::from(self.block_bytes))
    }

    /// Number of block rows covering `height` texels.
    pub fn block_rows(self, height: u32) -> u64 {
        u64::from(height).div_ceil(u64::from(self.block_height))
    }
}

/// Returns whether `format` is one of the eight official 32-bpp 2D formats in
/// `enum virtio_gpu_formats` (`include/uapi/linux/virtio_gpu.h`, virtio-gpu spec 5.7.6.7).
pub const fn is_virtio_2d_format(format: u32) -> bool {
    matches!(format, 1 | 2 | 3 | 4 | 67 | 68 | 121 | 134)
}

/// Returns the single-plane [`FormatLayout`] for a recognized `virtio_gpu_formats`
/// or Gallium `virgl_formats` identifier, or `None` for unknown or
/// multi-planar YUV formats (which minigbm emulates via `VIRGL_FORMAT_R8_UNORM`
/// or handles via blob resources).
pub const fn format_layout(format: u32) -> Option<FormatLayout> {
    let layout = match format {
        // 1-bpp uncompressed (L8, A8, S8, R8, B2G3R3).
        9 | 10 | 23 | 64 | 74 | 139 | 147 | 148 | 177 | 181 | 201 | 203 | 205 | 207 | 312 => {
            FormatLayout::new(1, 1, 1)
        }
        // 2-bpp uncompressed (B5G5R5A1, B4G4R4A4, B5G6R5, L8A8, L16, Z16, R16, R8G8, etc.).
        5 | 6 | 7 | 12 | 13 | 16 | 48 | 56 | 65 | 75 | 91 | 96 | 122 | 135 | 141 | 149 | 151
        | 152 | 155 | 156 | 178 | 182 | 185 | 189 | 204 | 208 | 209 | 211 | 213 | 215 | 311
        | 313 => FormatLayout::new(1, 1, 2),
        // 3-bpp uncompressed (R8G8B8).
        66 | 76 | 179 | 183 => FormatLayout::new(1, 1, 3),
        // 4-bpp uncompressed (B8G8R8A8, B8G8R8X8, A8R8G8B8, X8R8G8B8, R8G8B8A8, R8G8B8X8,
        // R10G10B10A2, B10G10R10A2, Z24S8, Z24X8, Z32F, R32, R16G16, R11G11B10, R9G9B9E5).
        1 | 2 | 3 | 4 | 8 | 17 | 18 | 19 | 20 | 21 | 28 | 49 | 57 | 67 | 68 | 77 | 92 | 95
        | 100 | 101 | 104 | 121 | 124 | 125 | 131 | 134 | 136 | 137 | 140 | 153 | 157 | 159
        | 160 | 180 | 184 | 186 | 190 | 193 | 197 | 212 | 216 | 217 | 219 | 221 | 223 | 225
        | 229 | 230 | 231 | 232 | 233 | 253 | 308 => FormatLayout::new(1, 1, 4),
        // 8-bpp uncompressed (R32G32, R16G16B16A16, R16G16B16X16, Z32_FLOAT_S8X24_UINT, L32A32).
        29 | 51 | 59 | 94 | 126 | 161 | 188 | 192 | 194 | 198 | 220 | 224 | 234 | 235 | 236
        | 237 | 238 => FormatLayout::new(1, 1, 8),
        // 12-bpp uncompressed (R32G32B32).
        30 | 195 | 199 => FormatLayout::new(1, 1, 12),
        // 16-bpp uncompressed (R32G32B32A32).
        31 | 196 | 200 => FormatLayout::new(1, 1, 16),
        // 4x4 block-compressed, 8 bytes/block (DXT1, RGTC1).
        105 | 106 | 109 | 110 | 113 | 114 => FormatLayout::new(4, 4, 8),
        // 4x4 block-compressed, 16 bytes/block (DXT3, DXT5, RGTC2, BPTC).
        107 | 108 | 111 | 112 | 115 | 116 | 255 | 256 | 257 | 258 => FormatLayout::new(4, 4, 16),
        _ => return None,
    };
    Some(layout)
}

/// Dimensions, pixel format layout, and mip metadata of a classic or dumb
/// resource used to validate `TRANSFER_TO_HOST` and `TRANSFER_FROM_HOST` boxes
/// against resource bounds (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, virtio-gpu spec).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceGeometry {
    pub target: u32,
    pub format: u32,
    pub layout: FormatLayout,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub stride: u32,
}

/// Kind of backing memory a [`GemObject`] represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    /// Classic `VIRTGPU_RESOURCE_CREATE` resource.
    Classic,
    /// Dumb scanout buffer created via `DRM_IOCTL_MODE_CREATE_DUMB`.
    Dumb,
    /// Blob resource created via `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB`.
    Blob { blob_mem: u32, blob_flags: u32 },
}

/// A GEM buffer object shared across per-file handles and [`DmaBuf`] exports.
///
/// The underlying backend resource stays alive until the final `Arc<GemObject>`
/// reference (across all open [`crate::DrmFile`] handle tables and all live
/// [`DmaBuf`] instances) is dropped.
pub struct GemObject {
    /// Backend resource identifier (`hw_res_handle` in `virtio_gpu`).
    pub resource_id: u32,
    /// Size of the object in bytes.
    pub size: u64,
    /// Page-aligned fake `mmap(2)` offset returned by `VIRTGPU_MAP` and
    /// `MODE_MAP_DUMB` (`drm_vma_node_offset_addr`).
    pub mmap_offset: u64,
    /// Resource kind and blob metadata.
    pub kind: ResourceKind,
    /// Geometry for classic/dumb resources (`None` for untyped blob resources).
    pub geometry: Option<ResourceGeometry>,
    owner: Option<Arc<dyn ResourceOwner>>,
}

impl fmt::Debug for GemObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GemObject")
            .field("resource_id", &self.resource_id)
            .field("size", &self.size)
            .field("mmap_offset", &self.mmap_offset)
            .field("kind", &self.kind)
            .finish()
    }
}

impl PartialEq for GemObject {
    fn eq(&self, other: &Self) -> bool {
        self.resource_id == other.resource_id
            && self.size == other.size
            && self.mmap_offset == other.mmap_offset
            && self.kind == other.kind
    }
}

impl Eq for GemObject {}

impl Drop for GemObject {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.release_resource(self.resource_id);
        }
    }
}

impl GemObject {
    /// Creates a standalone GEM object backed by `resource_id` (useful for
    /// direct unit tests without an owning [`crate::DrmDevice`]).
    pub fn new(resource_id: u32, size: u64) -> Self {
        Self {
            resource_id,
            size,
            mmap_offset: u64::from(resource_id) << 32,
            kind: ResourceKind::Classic,
            geometry: None,
            owner: None,
        }
    }

    pub(crate) fn with_owner(
        resource_id: u32,
        size: u64,
        mmap_offset: u64,
        kind: ResourceKind,
        geometry: Option<ResourceGeometry>,
        owner: Arc<dyn ResourceOwner>,
    ) -> Self {
        Self {
            resource_id,
            size,
            mmap_offset,
            kind,
            geometry,
            owner: Some(owner),
        }
    }

    pub(crate) fn has_owner(&self) -> bool {
        self.owner.is_some()
    }

    /// Returns whether this object is a guest-only blob (`VIRTGPU_BLOB_MEM_GUEST`).
    pub fn is_guest_only_blob(&self) -> bool {
        matches!(
            self.kind,
            ResourceKind::Blob {
                blob_mem: VIRTGPU_BLOB_MEM_GUEST,
                ..
            }
        )
    }

    /// Returns whether this object is a VRAM-only host3d blob
    /// (`VIRTGPU_BLOB_MEM_HOST3D`) with no guest backing storage
    /// (`virtio_gpu_is_vram` in `drivers/gpu/drm/virtio/virtgpu_drv.h`).
    pub fn is_vram_blob(&self) -> bool {
        matches!(
            self.kind,
            ResourceKind::Blob {
                blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
                ..
            }
        )
    }

    /// Returns whether this object has both guest backing storage and a host
    /// resource so `TRANSFER_TO_HOST` / `TRANSFER_FROM_HOST` are valid.
    ///
    /// Both `VIRTGPU_BLOB_MEM_GUEST` (no host resource) and
    /// `VIRTGPU_BLOB_MEM_HOST3D` (no guest storage) are rejected.
    pub fn supports_transfer(&self) -> bool {
        !self.is_guest_only_blob() && !self.is_vram_blob()
    }

    /// Returns whether this object has host3d blob storage
    /// (`VIRTGPU_BLOB_MEM_HOST3D` or `VIRTGPU_BLOB_MEM_HOST3D_GUEST`).
    pub fn is_host3d_blob(&self) -> bool {
        matches!(
            self.kind,
            ResourceKind::Blob {
                blob_mem: VIRTGPU_BLOB_MEM_HOST3D | VIRTGPU_BLOB_MEM_HOST3D_GUEST,
                ..
            }
        )
    }

    /// Returns `blob_mem` for blob resources, or `0` for classic/dumb objects
    /// (`virtio_gpu_resource_info_ioctl` in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
    pub fn blob_mem(&self) -> u32 {
        match self.kind {
            ResourceKind::Blob { blob_mem, .. } => blob_mem,
            ResourceKind::Classic | ResourceKind::Dumb => 0,
        }
    }

    /// Returns whether the host mapping path can map this object into guest
    /// address space.
    ///
    /// For `VIRTGPU_BLOB_MEM_HOST3D` (VRAM), Linux requires
    /// `VIRTGPU_BLOB_FLAG_USE_MAPPABLE` (`drivers/gpu/drm/virtio/virtgpu_vram.c`).
    pub fn is_mappable(&self) -> bool {
        match self.kind {
            ResourceKind::Classic | ResourceKind::Dumb => true,
            ResourceKind::Blob {
                blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
                blob_flags,
            } => (blob_flags & VIRTGPU_BLOB_FLAG_USE_MAPPABLE) != 0,
            ResourceKind::Blob { .. } => true,
        }
    }
}

/// Exported PRIME dma-buf handle representing a shared GPU resource.
///
/// Cloning a `DmaBuf` increments the reference count on the underlying
/// [`GemObject`]. Dropping the final `DmaBuf` (once all GEM handles are also
/// closed) destroys the resource in the backend.
#[derive(Clone, Debug)]
pub struct DmaBuf {
    obj: Arc<GemObject>,
    flags: u32,
}

impl DmaBuf {
    pub(crate) fn new(obj: Arc<GemObject>, flags: u32) -> Self {
        Self { obj, flags }
    }

    /// Backend resource identifier of the exported buffer.
    pub fn resource_id(&self) -> u32 {
        self.obj.resource_id
    }

    /// Size in bytes of the exported buffer.
    pub fn size(&self) -> u64 {
        self.obj.size
    }

    /// PRIME export flags (`DRM_CLOEXEC`, `DRM_RDWR`).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Shared reference to the underlying [`GemObject`].
    pub fn gem_object(&self) -> &Arc<GemObject> {
        &self.obj
    }
}

/// Per-file GEM handle table (`drm_file.object_idr` and `drm_file.prime` in
/// `drivers/gpu/drm/drm_gem.c` and `drivers/gpu/drm/drm_prime.c`).
#[derive(Debug, Default)]
pub struct GemTable {
    handles: BTreeMap<u32, Arc<GemObject>>,
    /// Maps a resource ID already known to this file (via creation, PRIME
    /// export, or PRIME import) back to its per-file GEM handle so that
    /// importing the same buffer twice yields the existing handle.
    by_resource: BTreeMap<u32, u32>,
}

impl GemTable {
    /// Creates an empty per-file GEM handle table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `obj` under the lowest unused handle `>= 1`, matching
    /// `idr_alloc(&file_priv->object_idr, ..., 1, 0, ...)` in
    /// `drivers/gpu/drm/drm_gem.c`.
    pub fn insert(&mut self, obj: Arc<GemObject>) -> u32 {
        let mut candidate = 1u32;
        for &used in self.handles.keys() {
            if used == candidate {
                candidate = candidate
                    .checked_add(1)
                    .expect("GEM handle space exhausted");
            } else if used > candidate {
                break;
            }
        }
        self.by_resource.entry(obj.resource_id).or_insert(candidate);
        self.handles.insert(candidate, obj);
        candidate
    }

    /// Imports `obj` following `drm_gem_prime_fd_to_handle` in
    /// `drivers/gpu/drm/drm_prime.c`: if this file already holds a handle for
    /// the same resource, returns that existing handle without creating a new
    /// one; otherwise allocates a new handle.
    pub fn import(&mut self, obj: Arc<GemObject>) -> u32 {
        if let Some(&existing) = self.by_resource.get(&obj.resource_id)
            && self.handles.contains_key(&existing)
        {
            return existing;
        }
        self.insert(obj)
    }

    /// Looks up a GEM object by handle.
    pub fn get(&self, handle: u32) -> Option<&Arc<GemObject>> {
        if handle == 0 {
            return None;
        }
        self.handles.get(&handle)
    }

    /// Looks up a GEM object owned by this file by its fake `mmap` offset.
    pub fn find_by_mmap_offset(&self, offset: u64) -> Option<&Arc<GemObject>> {
        self.handles.values().find(|obj| obj.mmap_offset == offset)
    }

    /// Removes `handle` from this file's table and returns its object reference.
    ///
    /// Returns `Err(EINVAL)` if `handle` is `0` or does not name a live handle
    /// in this file, matching `drm_gem_handle_delete` in
    /// `drivers/gpu/drm/drm_gem.c`.
    pub fn close(&mut self, handle: u32) -> Result<Arc<GemObject>, i64> {
        if handle == 0 {
            return Err(EINVAL);
        }
        let obj = self.handles.remove(&handle).ok_or(EINVAL)?;
        if self.by_resource.get(&obj.resource_id) == Some(&handle) {
            self.by_resource.remove(&obj.resource_id);
            // If another handle in this file still references the same
            // resource, re-index it.
            if let Some((&other_handle, _)) = self
                .handles
                .iter()
                .find(|(_, o)| o.resource_id == obj.resource_id)
            {
                self.by_resource.insert(obj.resource_id, other_handle);
            }
        }
        Ok(obj)
    }

    /// Number of currently open handles in this file.
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    /// Whether this file has no open GEM handles.
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Removes and yields all remaining objects when a DRM file is closed.
    pub fn drain_all(&mut self) -> Vec<Arc<GemObject>> {
        self.by_resource.clear();
        std::mem::take(&mut self.handles).into_values().collect()
    }
}
