// SPDX-License-Identifier: GPL-3.0-or-later

//! DRM device and per-open file descriptor model (`DrmDevice` and `DrmFile`).
//!
//! Ioctl dispatch and error semantics follow Linux's DRM core and `virtio_gpu`
//! driver:
//! - `drivers/gpu/drm/drm_ioctl.c`: `drm_ioctl`, `drm_version`, `drm_copy_field`,
//!   `drm_getcap`
//! - `drivers/gpu/drm/drm_gem.c`: `drm_gem_close_ioctl`, `drm_gem_handle_delete`,
//!   `drm_gem_dumb_map_offset`
//! - `drivers/gpu/drm/drm_dumb_buffers.c`: `drm_mode_create_dumb_ioctl`,
//!   `drm_mode_mmap_dumb_ioctl`, `drm_mode_destroy_dumb_ioctl`
//! - `drivers/gpu/drm/drm_prime.c`: `drm_prime_handle_to_fd_ioctl`,
//!   `drm_gem_prime_handle_to_dmabuf`, `drm_gem_prime_fd_to_handle`
//! - `drivers/gpu/drm/virtio/virtgpu_drv.h`: driver identity and limits
//! - `drivers/gpu/drm/virtio/virtgpu_kms.c`: per-file `ctx_id` lifecycle
//! - `drivers/gpu/drm/virtio/virtgpu_gem.c`: `virtio_gpu_mode_dumb_create`
//! - `drivers/gpu/drm/virtio/virtgpu_vram.c`: `virtio_gpu_vram_create`,
//!   `virtio_gpu_vram_map`, `virtio_gpu_vram_mmap`
//! - `drivers/gpu/drm/virtio/virtgpu_ioctl.c`: `virtio_gpu_getparam_ioctl`,
//!   `virtio_gpu_get_caps_ioctl`, `virtio_gpu_context_init_ioctl`,
//!   `virtio_gpu_resource_create_ioctl`, `virtio_gpu_resource_create_blob_ioctl`,
//!   `virtio_gpu_resource_info_ioctl`, `virtio_gpu_map_ioctl`,
//!   `virtio_gpu_transfer_to_host_ioctl`, `virtio_gpu_transfer_from_host_ioctl`

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anzu_abi::drm::{
    DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_CLOEXEC, DRM_COMMAND_BASE, DRM_IOCTL_BASE, DRM_IOCTL_GEM_CLOSE,
    DRM_IOCTL_GET_CAP, DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB,
    DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD,
    DRM_IOCTL_VERSION, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_GET_CAPS,
    DRM_IOCTL_VIRTGPU_GETPARAM, DRM_IOCTL_VIRTGPU_MAP, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
    DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, DRM_PRIME_CAP_EXPORT,
    DRM_PRIME_CAP_IMPORT, DRM_RDWR, DRM_VIRTGPU_CONTEXT_INIT, DRM_VIRTGPU_GET_CAPS,
    DRM_VIRTGPU_GETPARAM, DRM_VIRTGPU_MAP, DRM_VIRTGPU_RESOURCE_CREATE,
    DRM_VIRTGPU_RESOURCE_CREATE_BLOB, DRM_VIRTGPU_RESOURCE_INFO, DRM_VIRTGPU_TRANSFER_FROM_HOST,
    DRM_VIRTGPU_TRANSFER_TO_HOST, VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
    VIRTGPU_BLOB_FLAG_USE_MAPPABLE, VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_GUEST,
    VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_MEM_HOST3D_GUEST, VIRTGPU_CONTEXT_PARAM_CAPSET_ID,
    VIRTGPU_CONTEXT_PARAM_DEBUG_NAME, VIRTGPU_CONTEXT_PARAM_NUM_RINGS,
    VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK, VIRTGPU_PARAM_3D_FEATURES,
    VIRTGPU_PARAM_CAPSET_QUERY_FIX, VIRTGPU_PARAM_CONTEXT_INIT, VIRTGPU_PARAM_CROSS_DEVICE,
    VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME, VIRTGPU_PARAM_HOST_VISIBLE, VIRTGPU_PARAM_RESOURCE_BLOB,
    VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs,
};
use anzu_abi::errno::{EEXIST, EINVAL, ENOENT, ENOSYS, ENOTTY, EOPNOTSUPP};

use crate::backend::{
    Backend, BlobMapping, ContextInitParams, MAX_BLOB_CMD_SIZE, MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN,
    MAX_RESOURCE_LAST_LEVEL, MAX_RESOURCE_SAMPLES, MAX_RESOURCE_SIZE, MAX_RESOURCE_TARGET,
    MAX_RINGS, ResourceCreateBlobParams, ResourceCreateParams, TransferBox, TransferParams,
    VIRTGPU_RESOURCE_FLAG_Y_0_TOP,
};
use crate::gem::{
    DmaBuf, FormatLayout, GemObject, GemTable, ResourceGeometry, ResourceKind, ResourceOwner,
    format_layout, is_virtio_2d_format,
};
use crate::mem::UserMemory;

/// Driver name returned by `DRM_IOCTL_VERSION` (`DRIVER_NAME` in
/// `drivers/gpu/drm/virtio/virtgpu_drv.h`). Android's minigbm inspects this
/// string to select its `virtio_gpu` backend.
pub const DRIVER_NAME: &str = "virtio_gpu";

/// Driver description returned by `DRM_IOCTL_VERSION` (`DRIVER_DESC` in
/// `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const DRIVER_DESC: &str = "virtio GPU";

/// Deprecated driver date string returned by `DRM_IOCTL_VERSION`
/// (`drivers/gpu/drm/drm_ioctl.c`, `drm_version`).
pub const DRIVER_DATE: &str = "0";

/// Driver major version (`DRIVER_MAJOR` in `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const DRIVER_MAJOR: i32 = 0;

/// Driver minor version (`DRIVER_MINOR` in `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const DRIVER_MINOR: i32 = 1;

/// Driver patchlevel (`DRIVER_PATCHLEVEL` in `drivers/gpu/drm/virtio/virtgpu_drv.h`).
pub const DRIVER_PATCHLEVEL: i32 = 0;

/// Linux guest page size used for rounding resource and dumb buffer sizes.
const PAGE_SIZE: u64 = 4096;

/// `VIRTGPU_BLOB_FLAG_USE_MASK` in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`.
const VIRTGPU_BLOB_FLAG_USE_MASK: u32 = VIRTGPU_BLOB_FLAG_USE_MAPPABLE
    | VIRTGPU_BLOB_FLAG_USE_SHAREABLE
    | VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE;

/// `DRM_FORMAT_HOST_XRGB8888` translated to `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM`
/// (`drivers/gpu/drm/virtio/virtgpu_gem.c`, `virtio_gpu_mode_dumb_create`).
const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

/// Maximum number of parameters accepted by `VIRTGPU_CONTEXT_INIT`
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_context_init_ioctl`).
const MAX_CONTEXT_INIT_PARAMS: u32 = 4;

/// Size of `struct drm_virtgpu_context_set_param` on arm64 Linux (2 × `u64`).
const CONTEXT_SET_PARAM_SIZE: usize = 16;

/// Stack scratch buffer size for ioctl argument staging, matching
/// `stack_kdata[128]` in `drivers/gpu/drm/drm_ioctl.c`.
const MAX_IOCTL_ARG_SIZE: usize = 128;

// Generic Linux ioctl bit layout (`include/uapi/asm-generic/ioctl.h`).
const IOC_NR_MASK: u32 = 0xff;
const IOC_TYPE_SHIFT: u32 = 8;
const IOC_SIZE_SHIFT: u32 = 16;
const IOC_SIZE_MASK: u32 = 0x3fff;
// `_IOC_WRITE` means userspace writes input to the kernel (`IOC_IN`).
const IOC_IN: u32 = 1 << 30;
// `_IOC_READ` means the kernel writes output to userspace (`IOC_OUT`).
const IOC_OUT: u32 = 2 << 30;

const fn ioc_nr(cmd: u32) -> u32 {
    cmd & IOC_NR_MASK
}

const fn ioc_type(cmd: u32) -> u8 {
    ((cmd >> IOC_TYPE_SHIFT) & 0xff) as u8
}

const fn ioc_size(cmd: u32) -> usize {
    ((cmd >> IOC_SIZE_SHIFT) & IOC_SIZE_MASK) as usize
}

fn page_align(size: u64) -> Option<u64> {
    size.checked_add(PAGE_SIZE - 1)
        .map(|n| n & !(PAGE_SIZE - 1))
}

struct DeviceInner<B: Backend> {
    backend: B,
    /// Active 1-based context IDs, matching `ctx_id_ida` in
    /// `drivers/gpu/drm/virtio/virtgpu_kms.c`.
    live_ctx_ids: BTreeSet<u32>,
    /// Next 1-based hardware resource ID (`virtio_gpu_resource_id_get`).
    next_resource_id: u32,
    /// Next page-aligned fake `mmap` offset (`drm_vma_offset_manager`).
    next_mmap_offset: u64,
}

impl<B: Backend> DeviceInner<B> {
    fn alloc_ctx_id(&mut self) -> u32 {
        let mut candidate = 1u32;
        for &used in &self.live_ctx_ids {
            if used == candidate {
                candidate = candidate
                    .checked_add(1)
                    .expect("virtio-gpu context ID space exhausted");
            } else if used > candidate {
                break;
            }
        }
        self.live_ctx_ids.insert(candidate);
        candidate
    }

    fn free_ctx_id(&mut self, ctx_id: u32) {
        self.live_ctx_ids.remove(&ctx_id);
    }

    fn alloc_resource_id(&mut self) -> u32 {
        let id = self.next_resource_id;
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .expect("virtio-gpu resource ID space exhausted");
        id
    }

    fn alloc_mmap_offset(&mut self, size: u64) -> u64 {
        let offset = self.next_mmap_offset;
        let span = page_align(size.max(PAGE_SIZE)).unwrap_or(PAGE_SIZE);
        self.next_mmap_offset = self
            .next_mmap_offset
            .checked_add(span)
            .expect("DRM fake mmap offset space exhausted");
        offset
    }
}

impl<B: Backend + 'static> ResourceOwner for Mutex<DeviceInner<B>> {
    fn release_resource(&self, resource_id: u32) {
        let mut inner = self.lock().unwrap();
        inner.backend.unmap_blob(resource_id);
        inner.backend.destroy_resource(resource_id);
    }
}

/// Shared virtio-gpu DRM device owning one [`Backend`] instance.
///
/// Multiple [`DrmFile`] descriptors opened from the same `DrmDevice` share the
/// backend while keeping independent per-file GEM handle tables and renderer
/// contexts, matching how all guest processes share one renderer in Anzu.
pub struct DrmDevice<B: Backend + 'static> {
    inner: Arc<Mutex<DeviceInner<B>>>,
}

impl<B: Backend + 'static> Clone for DrmDevice<B> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<B: Backend + 'static> DrmDevice<B> {
    /// Creates a new DRM device backed by `backend`.
    pub fn new(backend: B) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DeviceInner {
                backend,
                live_ctx_ids: BTreeSet::new(),
                next_resource_id: 1,
                next_mmap_offset: 0x1_0000_0000,
            })),
        }
    }

    /// Opens a new per-client [`DrmFile`] on this device.
    ///
    /// Allocates a unique 1-based `ctx_id` when 3D is supported (following
    /// `virtio_gpu_driver_open` in `drivers/gpu/drm/virtio/virtgpu_kms.c`).
    pub fn open(&self) -> DrmFile<B> {
        let ctx_id = {
            let mut inner = self.inner.lock().unwrap();
            if inner.backend.features().has_virgl_3d {
                Some(inner.alloc_ctx_id())
            } else {
                None
            }
        };
        DrmFile {
            device: Arc::clone(&self.inner),
            ctx_id,
            context: None,
            gem: GemTable::new(),
        }
    }

    /// Runs `f` with shared access to the underlying backend.
    pub fn with_backend<R>(&self, f: impl FnOnce(&B) -> R) -> R {
        let inner = self.inner.lock().unwrap();
        f(&inner.backend)
    }

    /// Runs `f` with mutable access to the underlying backend.
    pub fn with_backend_mut<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        let mut inner = self.inner.lock().unwrap();
        f(&mut inner.backend)
    }
}

/// One open DRM device file (`/dev/dri/renderD128` or `/dev/dri/card0`).
///
/// Holds per-file state: the assigned virtio-gpu context ID, context
/// initialization parameters, and the per-file [`GemTable`].
pub struct DrmFile<B: Backend + 'static> {
    device: Arc<Mutex<DeviceInner<B>>>,
    ctx_id: Option<u32>,
    context: Option<ContextInitParams>,
    gem: GemTable,
}

impl<B: Backend + 'static> DrmFile<B> {
    /// Creates a single-file [`DrmDevice`] around `backend` and returns its
    /// opened [`DrmFile`].
    pub fn new(backend: B) -> Self {
        DrmDevice::new(backend).open()
    }

    /// Returns the 1-based context ID assigned to this file, if 3D is enabled.
    pub fn ctx_id(&self) -> Option<u32> {
        self.ctx_id
    }

    /// Returns the initialized context parameters if `VIRTGPU_CONTEXT_INIT`
    /// (or an implicit 3D operation) has created a context on this file.
    pub fn context(&self) -> Option<&ContextInitParams> {
        self.context.as_ref()
    }

    /// Runs `f` with shared access to the underlying backend.
    pub fn with_backend<R>(&self, f: impl FnOnce(&B) -> R) -> R {
        let inner = self.device.lock().unwrap();
        f(&inner.backend)
    }

    /// Runs `f` with mutable access to the underlying backend.
    pub fn with_backend_mut<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        let mut inner = self.device.lock().unwrap();
        f(&mut inner.backend)
    }

    /// Inserts a [`GemObject`] into this file's per-file GEM handle table and
    /// returns its 1-based handle.
    pub fn insert_gem_object(&mut self, obj: Arc<GemObject>) -> u32 {
        self.gem.insert(obj)
    }

    /// Looks up a GEM object in this file's handle table.
    pub fn gem_object(&self, handle: u32) -> Option<Arc<GemObject>> {
        self.gem.get(handle).cloned()
    }

    /// Number of currently open GEM handles in this file.
    pub fn gem_handle_count(&self) -> usize {
        self.gem.len()
    }

    /// Resolves a fake `mmap` offset (returned by `VIRTGPU_MAP` or
    /// `MODE_MAP_DUMB`) on this file and asks the backend for the host pointer
    /// the runtime will hand to `mmap(2)`.
    ///
    /// Follows `drm_gem_mmap` (`drivers/gpu/drm/drm_gem.c`) and
    /// `virtio_gpu_vram_mmap` (`drivers/gpu/drm/virtio/virtgpu_vram.c`):
    /// - Unknown offsets (or offsets belonging to another file) return `ENOENT`.
    /// - Non-mappable `HOST3D` blobs return `EINVAL`.
    pub fn map_offset(&mut self, offset: u64) -> Result<BlobMapping, i64> {
        let obj = self.gem.find_by_mmap_offset(offset).ok_or(ENOENT)?.clone();
        if !obj.is_mappable() {
            return Err(EINVAL);
        }
        let mut inner = self.device.lock().unwrap();
        inner.backend.map_blob(obj.resource_id)
    }

    /// Exports a GEM handle as a [`DmaBuf`] value (`PRIME_HANDLE_TO_FD`),
    /// following `drm_prime_handle_to_fd_ioctl` and
    /// `drm_gem_prime_handle_to_dmabuf` in `drivers/gpu/drm/drm_prime.c`.
    ///
    /// Validates `flags` (`DRM_CLOEXEC | DRM_RDWR` only; other bits return
    /// `EINVAL`) and returns `ENOENT` if `handle` is not open in this file.
    pub fn prime_handle_to_dmabuf(&mut self, handle: u32, flags: u32) -> Result<DmaBuf, i64> {
        if (flags & !(DRM_CLOEXEC | DRM_RDWR)) != 0 {
            return Err(EINVAL);
        }
        let obj = self.gem.get(handle).ok_or(ENOENT)?.clone();
        Ok(DmaBuf::new(obj, flags))
    }

    /// Imports a [`DmaBuf`] into this file's GEM handle table
    /// (`PRIME_FD_TO_HANDLE`), following `drm_gem_prime_fd_to_handle` in
    /// `drivers/gpu/drm/drm_prime.c`.
    ///
    /// Importing the same underlying resource twice on the same `DrmFile`
    /// (including re-importing a buffer originally created on this file)
    /// returns the existing GEM handle.
    pub fn prime_dmabuf_to_handle(&mut self, dmabuf: &DmaBuf) -> u32 {
        self.gem.import(Arc::clone(dmabuf.gem_object()))
    }

    /// Dispatches a DRM or virtio-gpu `ioctl(2)` request.
    ///
    /// `arg` holds the ioctl argument bytes passed by userspace (sized to at
    /// least `_IOC_SIZE(request)` for requests that read or write data). Any
    /// indirect guest pointers or PRIME fds embedded inside the ioctl
    /// structure are accessed through `mem`.
    ///
    /// Returns `Ok(())` on success or `Err(errno)` using positive Linux errno
    /// constants from `anzu_abi::errno`.
    ///
    /// Dispatch and argument copy-in/copy-out follow `drm_ioctl` in
    /// `drivers/gpu/drm/drm_ioctl.c`:
    /// - Requests whose ioctl type is not `DRM_IOCTL_BASE` (`'d'`) return
    ///   `ENOTTY`.
    /// - Unknown or unimplemented `'d'` requests return `EINVAL`.
    /// - Shorter user structures are zero-extended on input and truncated on
    ///   output; longer output buffers are zero-padded past the driver struct.
    pub fn ioctl(
        &mut self,
        request: u32,
        arg: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        if ioc_type(request) != DRM_IOCTL_BASE {
            return Err(ENOTTY);
        }

        let nr = ioc_nr(request);
        let canonical = match nr {
            n if n == ioc_nr(DRM_IOCTL_VERSION) => DRM_IOCTL_VERSION,
            n if n == ioc_nr(DRM_IOCTL_GEM_CLOSE) => DRM_IOCTL_GEM_CLOSE,
            n if n == ioc_nr(DRM_IOCTL_GET_CAP) => DRM_IOCTL_GET_CAP,
            n if n == ioc_nr(DRM_IOCTL_PRIME_HANDLE_TO_FD) => DRM_IOCTL_PRIME_HANDLE_TO_FD,
            n if n == ioc_nr(DRM_IOCTL_PRIME_FD_TO_HANDLE) => DRM_IOCTL_PRIME_FD_TO_HANDLE,
            n if n == ioc_nr(DRM_IOCTL_MODE_CREATE_DUMB) => DRM_IOCTL_MODE_CREATE_DUMB,
            n if n == ioc_nr(DRM_IOCTL_MODE_MAP_DUMB) => DRM_IOCTL_MODE_MAP_DUMB,
            n if n == ioc_nr(DRM_IOCTL_MODE_DESTROY_DUMB) => DRM_IOCTL_MODE_DESTROY_DUMB,
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_MAP => DRM_IOCTL_VIRTGPU_MAP,
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GETPARAM => DRM_IOCTL_VIRTGPU_GETPARAM,
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_CREATE => {
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_INFO => {
                DRM_IOCTL_VIRTGPU_RESOURCE_INFO
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_TRANSFER_FROM_HOST => {
                DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_TRANSFER_TO_HOST => {
                DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GET_CAPS => DRM_IOCTL_VIRTGPU_GET_CAPS,
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_CREATE_BLOB => {
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_CONTEXT_INIT => DRM_IOCTL_VIRTGPU_CONTEXT_INIT,
            _ => return Err(EINVAL),
        };

        let drv_size = ioc_size(canonical);
        debug_assert!(drv_size <= MAX_IOCTL_ARG_SIZE);

        let user_size = ioc_size(request);
        let in_size = if (request & canonical & IOC_IN) != 0 {
            user_size
        } else {
            0
        };
        let out_size = if (request & canonical & IOC_OUT) != 0 {
            user_size
        } else {
            0
        };

        if arg.len() < in_size.max(out_size) {
            return Err(EINVAL);
        }

        let mut kbuf = [0u8; MAX_IOCTL_ARG_SIZE];
        let copy_in = in_size.min(drv_size);
        kbuf[..copy_in].copy_from_slice(&arg[..copy_in]);

        let result = match canonical {
            DRM_IOCTL_VERSION => self.ioctl_version(&mut kbuf[..drv_size], mem),
            DRM_IOCTL_GET_CAP => self.ioctl_get_cap(&mut kbuf[..drv_size]),
            DRM_IOCTL_GEM_CLOSE => self.ioctl_gem_close(&kbuf[..drv_size]),
            DRM_IOCTL_PRIME_HANDLE_TO_FD => {
                self.ioctl_prime_handle_to_fd(&mut kbuf[..drv_size], mem)
            }
            DRM_IOCTL_PRIME_FD_TO_HANDLE => {
                self.ioctl_prime_fd_to_handle(&mut kbuf[..drv_size], mem)
            }
            DRM_IOCTL_MODE_CREATE_DUMB => self.ioctl_mode_create_dumb(&mut kbuf[..drv_size]),
            DRM_IOCTL_MODE_MAP_DUMB => self.ioctl_mode_map_dumb(&mut kbuf[..drv_size]),
            DRM_IOCTL_MODE_DESTROY_DUMB => self.ioctl_mode_destroy_dumb(&kbuf[..drv_size]),
            DRM_IOCTL_VIRTGPU_MAP => self.ioctl_virtgpu_map(&mut kbuf[..drv_size]),
            DRM_IOCTL_VIRTGPU_GETPARAM => self.ioctl_virtgpu_getparam(&kbuf[..drv_size], mem),
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE => {
                self.ioctl_virtgpu_resource_create(&mut kbuf[..drv_size])
            }
            DRM_IOCTL_VIRTGPU_RESOURCE_INFO => {
                self.ioctl_virtgpu_resource_info(&mut kbuf[..drv_size])
            }
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST => {
                self.ioctl_virtgpu_transfer_from_host(&kbuf[..drv_size])
            }
            DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST => {
                self.ioctl_virtgpu_transfer_to_host(&kbuf[..drv_size])
            }
            DRM_IOCTL_VIRTGPU_GET_CAPS => self.ioctl_virtgpu_get_caps(&kbuf[..drv_size], mem),
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB => {
                self.ioctl_virtgpu_resource_create_blob(&mut kbuf[..drv_size], mem)
            }
            DRM_IOCTL_VIRTGPU_CONTEXT_INIT => {
                self.ioctl_virtgpu_context_init(&kbuf[..drv_size], mem)
            }
            _ => unreachable!(),
        };

        if out_size > 0 {
            let copy_out = out_size.min(drv_size);
            arg[..copy_out].copy_from_slice(&kbuf[..copy_out]);
            if out_size > drv_size {
                arg[drv_size..out_size].fill(0);
            }
        }

        result
    }

    /// Ensures a renderer context exists when 3D is enabled, matching
    /// `virtio_gpu_create_context` in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`.
    fn ensure_context(&mut self) -> Result<(), i64> {
        if self.context.is_some() {
            return Ok(());
        }
        let Some(ctx_id) = self.ctx_id else {
            return Ok(());
        };
        let params = ContextInitParams {
            ctx_id,
            capset_id: None,
            num_rings: 0,
            poll_rings_mask: 0,
            debug_name: None,
        };
        self.device
            .lock()
            .unwrap()
            .backend
            .create_context(&params)?;
        self.context = Some(params);
        Ok(())
    }

    /// `DRM_IOCTL_VERSION` (`drivers/gpu/drm/drm_ioctl.c`, `drm_version` and
    /// `drm_copy_field`; `drivers/gpu/drm/virtio/virtgpu_drv.h`).
    fn ioctl_version(
        &self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        write_i32(kbuf, 0, DRIVER_MAJOR);
        write_i32(kbuf, 4, DRIVER_MINOR);
        write_i32(kbuf, 8, DRIVER_PATCHLEVEL);

        copy_drm_field(kbuf, 16, 24, DRIVER_NAME, mem)?;
        copy_drm_field(kbuf, 32, 40, DRIVER_DATE, mem)?;
        copy_drm_field(kbuf, 48, 56, DRIVER_DESC, mem)?;
        Ok(())
    }

    /// `DRM_IOCTL_GET_CAP` (`drivers/gpu/drm/drm_ioctl.c`, `drm_getcap`).
    fn ioctl_get_cap(&self, kbuf: &mut [u8]) -> Result<(), i64> {
        let capability = read_u64(kbuf, 0);
        write_u64(kbuf, 8, 0);

        let features = self.device.lock().unwrap().backend.features();

        let render_value = match capability {
            c if c == u64::from(DRM_CAP_TIMESTAMP_MONOTONIC) => Some(1),
            c if c == u64::from(DRM_CAP_PRIME) => {
                Some(u64::from(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT))
            }
            c if c == u64::from(DRM_CAP_SYNCOBJ) => Some(u64::from(features.has_syncobj)),
            c if c == u64::from(DRM_CAP_SYNCOBJ_TIMELINE) => {
                Some(u64::from(features.has_syncobj_timeline))
            }
            _ => None,
        };
        if let Some(val) = render_value {
            write_u64(kbuf, 8, val);
            return Ok(());
        }

        if !features.has_modeset {
            return Err(EOPNOTSUPP);
        }

        let kms_value = match capability {
            c if c == u64::from(DRM_CAP_DUMB_BUFFER) => 1,
            c if c == u64::from(DRM_CAP_VBLANK_HIGH_CRTC) => 1,
            c if c == u64::from(DRM_CAP_DUMB_PREFERRED_DEPTH) => {
                u64::from(features.preferred_depth)
            }
            c if c == u64::from(DRM_CAP_DUMB_PREFER_SHADOW) => u64::from(features.prefer_shadow),
            c if c == u64::from(DRM_CAP_ASYNC_PAGE_FLIP) => u64::from(features.async_page_flip),
            c if c == u64::from(DRM_CAP_PAGE_FLIP_TARGET) => 0,
            c if c == u64::from(DRM_CAP_CURSOR_WIDTH) => {
                if features.cursor_width != 0 {
                    u64::from(features.cursor_width)
                } else {
                    64
                }
            }
            c if c == u64::from(DRM_CAP_CURSOR_HEIGHT) => {
                if features.cursor_height != 0 {
                    u64::from(features.cursor_height)
                } else {
                    64
                }
            }
            c if c == u64::from(DRM_CAP_ADDFB2_MODIFIERS) => {
                u64::from(features.supports_fb_modifiers)
            }
            c if c == u64::from(DRM_CAP_CRTC_IN_VBLANK_EVENT) => 1,
            c if c == u64::from(DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP) => {
                u64::from(features.has_atomic && features.async_page_flip)
            }
            _ => return Err(EINVAL),
        };

        write_u64(kbuf, 8, kms_value);
        Ok(())
    }

    /// `DRM_IOCTL_GEM_CLOSE` (`drivers/gpu/drm/drm_gem.c`, `drm_gem_close_ioctl`
    /// and `drm_gem_handle_delete`).
    fn ioctl_gem_close(&mut self, kbuf: &[u8]) -> Result<(), i64> {
        let handle = read_u32(kbuf, 0);
        let obj = self.gem.close(handle)?;
        self.release_gem_object(obj);
        Ok(())
    }

    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD` (`drivers/gpu/drm/drm_prime.c`,
    /// `drm_prime_handle_to_fd_ioctl` and `drm_gem_prime_handle_to_fd`).
    fn ioctl_prime_handle_to_fd(
        &mut self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        // Layout of `struct drm_prime_handle` (12 bytes):
        //   0..4:  handle (u32)
        //   4..8:  flags (u32)
        //   8..12: fd (i32)
        let handle = read_u32(kbuf, 0);
        let flags = read_u32(kbuf, 4);
        let dmabuf = self.prime_handle_to_dmabuf(handle, flags)?;
        let fd = mem.install_dmabuf(dmabuf, flags)?;
        write_i32(kbuf, 8, fd);
        Ok(())
    }

    /// `DRM_IOCTL_PRIME_FD_TO_HANDLE` (`drivers/gpu/drm/drm_prime.c`,
    /// `drm_prime_fd_to_handle_ioctl` and `drm_gem_prime_fd_to_handle`).
    fn ioctl_prime_fd_to_handle(
        &mut self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        let fd = read_i32(kbuf, 8);
        let dmabuf = mem.get_dmabuf(fd)?;
        let handle = self.prime_dmabuf_to_handle(&dmabuf);
        write_u32(kbuf, 0, handle);
        Ok(())
    }

    /// `DRM_IOCTL_MODE_CREATE_DUMB` (`drivers/gpu/drm/drm_dumb_buffers.c`,
    /// `drm_mode_create_dumb_ioctl`; `drivers/gpu/drm/virtio/virtgpu_gem.c`,
    /// `virtio_gpu_mode_dumb_create`).
    fn ioctl_mode_create_dumb(&mut self, kbuf: &mut [u8]) -> Result<(), i64> {
        // Layout of `struct drm_mode_create_dumb` (32 bytes):
        //   0..4:   height (u32)
        //   4..8:   width (u32)
        //   8..12:  bpp (u32)
        //   12..16: flags (u32)
        //   16..20: handle (u32, out)
        //   20..24: pitch (u32, out)
        //   24..32: size (u64, out)
        let height = read_u32(kbuf, 0);
        let width = read_u32(kbuf, 4);
        let bpp = read_u32(kbuf, 8);

        // Zero output fields up front as `drm_mode_create_dumb` does.
        write_u32(kbuf, 16, 0);
        write_u32(kbuf, 20, 0);
        write_u64(kbuf, 24, 0);

        if width == 0 || height == 0 || bpp == 0 {
            return Err(EINVAL);
        }
        // `virtio_gpu_mode_dumb_create` requires 32 bpp (`virtgpu_gem.c`).
        if bpp != 32 {
            return Err(EINVAL);
        }
        let pitch = width.checked_mul(4).ok_or(EINVAL)?;
        let raw_size = pitch.checked_mul(height).ok_or(EINVAL)?;
        let size = page_align(u64::from(raw_size)).ok_or(EINVAL)?;
        if size == 0 || size > u64::from(u32::MAX) {
            return Err(EINVAL);
        }

        let params = ResourceCreateParams {
            ctx_id: None,
            target: 2,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            bind: 0,
            width,
            height,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
            size,
            stride: pitch,
            virgl: false,
            dumb: true,
        };

        let (resource_id, mmap_offset) = {
            let mut inner = self.device.lock().unwrap();
            let resource_id = inner.alloc_resource_id();
            inner.backend.create_resource(resource_id, &params)?;
            let mmap_offset = inner.alloc_mmap_offset(size);
            (resource_id, mmap_offset)
        };

        let owner: Arc<dyn ResourceOwner> = Arc::clone(&self.device) as Arc<dyn ResourceOwner>;
        let obj = Arc::new(GemObject::with_owner(
            resource_id,
            size,
            mmap_offset,
            ResourceKind::Dumb,
            Some(ResourceGeometry {
                target: 2,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                layout: FormatLayout::new(1, 1, 4),
                width,
                height,
                depth: 1,
                array_size: 1,
                last_level: 0,
                stride: pitch,
            }),
            owner,
        ));
        let handle = self.gem.insert(obj);

        write_u32(kbuf, 16, handle);
        write_u32(kbuf, 20, pitch);
        write_u64(kbuf, 24, size);
        Ok(())
    }

    /// `DRM_IOCTL_MODE_MAP_DUMB` (`drivers/gpu/drm/drm_dumb_buffers.c`,
    /// `drm_mode_mmap_dumb_ioctl`; `drivers/gpu/drm/drm_gem.c`,
    /// `drm_gem_dumb_map_offset`).
    fn ioctl_mode_map_dumb(&self, kbuf: &mut [u8]) -> Result<(), i64> {
        // Layout of `struct drm_mode_map_dumb` (16 bytes):
        //   0..4:  handle (u32)
        //   4..8:  pad (u32)
        //   8..16: offset (u64, out)
        let handle = read_u32(kbuf, 0);
        write_u64(kbuf, 8, 0);
        let obj = self.gem.get(handle).ok_or(ENOENT)?;
        write_u64(kbuf, 8, obj.mmap_offset);
        Ok(())
    }

    /// `DRM_IOCTL_MODE_DESTROY_DUMB` (`drivers/gpu/drm/drm_dumb_buffers.c`,
    /// `drm_mode_destroy_dumb_ioctl` -> `drm_gem_handle_delete`).
    fn ioctl_mode_destroy_dumb(&mut self, kbuf: &[u8]) -> Result<(), i64> {
        // Layout of `struct drm_mode_destroy_dumb` (4 bytes):
        //   0..4: handle (u32)
        let handle = read_u32(kbuf, 0);
        let obj = self.gem.close(handle)?;
        self.release_gem_object(obj);
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_MAP` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
    /// `virtio_gpu_map_ioctl` -> `drm_gem_dumb_map_offset`).
    fn ioctl_virtgpu_map(&self, kbuf: &mut [u8]) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_map` (16 bytes):
        //   0..8:   offset (u64, out)
        //   8..12:  handle (u32, in)
        //   12..16: pad (u32)
        let handle = read_u32(kbuf, 8);
        let obj = self.gem.get(handle).ok_or(ENOENT)?;
        write_u64(kbuf, 0, obj.mmap_offset);
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE`
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_resource_create_ioctl`).
    fn ioctl_virtgpu_resource_create(&mut self, kbuf: &mut [u8]) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_resource_create` (56 bytes):
        //   0..4:   target       4..8:   format      8..12:  bind
        //   12..16: width        16..20: height      20..24: depth
        //   24..28: array_size   28..32: last_level  32..36: nr_samples
        //   36..40: flags        40..44: bo_handle   44..48: res_handle
        //   48..52: size         52..56: stride
        let target = read_u32(kbuf, 0);
        let format = read_u32(kbuf, 4);
        let bind = read_u32(kbuf, 8);
        let width = read_u32(kbuf, 12);
        let height = read_u32(kbuf, 16);
        let depth = read_u32(kbuf, 20);
        let array_size = read_u32(kbuf, 24);
        let last_level = read_u32(kbuf, 28);
        let nr_samples = read_u32(kbuf, 32);
        let flags = read_u32(kbuf, 36);
        let req_size = read_u32(kbuf, 48);
        let stride = read_u32(kbuf, 52);

        let has_virgl_3d = self.device.lock().unwrap().backend.features().has_virgl_3d;

        // Validate all arguments before creating an implicit context or calling
        // the backend (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
        // `virtio_gpu_resource_create_ioctl`; virtio-gpu spec 5.7.6.7).
        //
        // Format / bind division of responsibility:
        // - `file.rs` enforces structural validity: non-zero dimensions, valid
        //   flags/target/mip/sample bounds, a known single-plane pixel/block
        //   format layout (2D-only mode restricts `format` to the 8 32-bpp
        //   formats in `enum virtio_gpu_formats`; 3D mode accepts the single-
        //   plane `virgl_formats` in `crate::gem::format_layout`), and
        //   `stride >= layout.row_bytes(width)` when `stride != 0`.
        // - In 2D mode `bind` is ignored (cleared to `0`, matching Linux
        //   `virtio_gpu_resource_create_ioctl`). In 3D mode `bind` is forwarded
        //   to `Backend::create_resource`: renderer-specific `(format, bind,
        //   target)` compatibility (e.g. render-target, depth-stencil, or
        //   scanout capability on virgl/gfxstream/rutabaga) belongs to the
        //   backend.
        if width == 0 || height == 0 || format == 0 {
            return Err(EINVAL);
        }
        if (flags & !VIRTGPU_RESOURCE_FLAG_Y_0_TOP) != 0 {
            return Err(EINVAL);
        }
        let layout = if !has_virgl_3d {
            if depth > 1 || nr_samples > 1 || last_level > 1 || target != 2 || array_size > 1 {
                return Err(EINVAL);
            }
            if !is_virtio_2d_format(format) {
                return Err(EINVAL);
            }
            FormatLayout::new(1, 1, 4)
        } else {
            if target > MAX_RESOURCE_TARGET
                || depth == 0
                || array_size == 0
                || last_level > MAX_RESOURCE_LAST_LEVEL
                || nr_samples > MAX_RESOURCE_SAMPLES
            {
                return Err(EINVAL);
            }
            // MSAA sample counts above 1 must be a power of two.
            if nr_samples > 1 && !nr_samples.is_power_of_two() {
                return Err(EINVAL);
            }
            format_layout(format).ok_or(EINVAL)?
        };

        // Check `stride >= row_bytes(width)` and `stride * block_rows(height) * slices`
        // for overflow whenever `stride` is provided.
        let stride_bytes = if stride != 0 {
            let min_row = layout.row_bytes(width).ok_or(EINVAL)?;
            if u64::from(stride) < min_row {
                return Err(EINVAL);
            }
            let plane = u64::from(stride)
                .checked_mul(layout.block_rows(height))
                .ok_or(EINVAL)?;
            let slices = u64::from(depth.max(1))
                .checked_mul(u64::from(array_size.max(1)))
                .ok_or(EINVAL)?;
            let total = plane.checked_mul(slices).ok_or(EINVAL)?;
            if total > MAX_RESOURCE_SIZE {
                return Err(EINVAL);
            }
            Some(total)
        } else {
            None
        };

        let size = if req_size == 0 {
            let base = stride_bytes.unwrap_or(PAGE_SIZE).max(PAGE_SIZE);
            page_align(base).ok_or(EINVAL)?
        } else {
            let aligned = page_align(u64::from(req_size)).ok_or(EINVAL)?;
            if aligned > MAX_RESOURCE_SIZE {
                return Err(EINVAL);
            }
            if let Some(min_bytes) = stride_bytes
                && aligned < min_bytes
            {
                return Err(EINVAL);
            }
            aligned
        };

        if has_virgl_3d {
            self.ensure_context()?;
        }

        let params = ResourceCreateParams {
            ctx_id: if has_virgl_3d { self.ctx_id } else { None },
            target,
            format,
            bind: if has_virgl_3d { bind } else { 0 },
            width,
            height,
            depth,
            array_size,
            last_level,
            nr_samples,
            flags,
            size,
            stride,
            virgl: has_virgl_3d,
            dumb: false,
        };

        let (resource_id, mmap_offset) = {
            let mut inner = self.device.lock().unwrap();
            let resource_id = inner.alloc_resource_id();
            inner.backend.create_resource(resource_id, &params)?;
            let mmap_offset = inner.alloc_mmap_offset(size);
            (resource_id, mmap_offset)
        };

        let owner: Arc<dyn ResourceOwner> = Arc::clone(&self.device) as Arc<dyn ResourceOwner>;
        let obj = Arc::new(GemObject::with_owner(
            resource_id,
            size,
            mmap_offset,
            ResourceKind::Classic,
            Some(ResourceGeometry {
                target,
                format,
                layout,
                width,
                height,
                depth: depth.max(1),
                array_size: array_size.max(1),
                last_level: if has_virgl_3d { last_level } else { 0 },
                stride,
            }),
            owner,
        ));
        let handle = self.gem.insert(obj);

        write_u32(kbuf, 40, handle);
        write_u32(kbuf, 44, resource_id);
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB`
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `verify_blob` and
    /// `virtio_gpu_resource_create_blob_ioctl`;
    /// `drivers/gpu/drm/virtio/virtgpu_vram.c`, `virtio_gpu_vram_create`).
    fn ioctl_virtgpu_resource_create_blob(
        &mut self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_resource_create_blob` (48 bytes):
        //   0..4:   blob_mem (u32)
        //   4..8:   blob_flags (u32)
        //   8..12:  bo_handle (u32, out)
        //   12..16: res_handle (u32, out)
        //   16..24: size (u64)
        //   24..28: pad (u32)
        //   28..32: cmd_size (u32)
        //   32..40: cmd (u64 pointer)
        //   40..48: blob_id (u64)
        let blob_mem = read_u32(kbuf, 0);
        let blob_flags = read_u32(kbuf, 4);
        let req_size = read_u64(kbuf, 16);
        let pad = read_u32(kbuf, 24);
        let cmd_size = read_u32(kbuf, 28);
        let cmd_ptr = read_u64(kbuf, 32);
        let blob_id = read_u64(kbuf, 40);

        let features = self.device.lock().unwrap().backend.features();

        // Linux `verify_blob` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, v6.12):
        // feature gate, `blob_flags` mask, `USE_CROSS_DEVICE` capability gate,
        // `blob_mem` dispatch, 3D gate for host3d blobs, and rejecting non-zero
        // `blob_id`/`cmd_size` on `VIRTGPU_BLOB_MEM_GUEST`.
        //
        // Anzu local policy (hardening beyond `verify_blob`): non-zero `pad`
        // (`EINVAL`), `cmd_size` 4-byte alignment and `MAX_BLOB_CMD_SIZE` cap,
        // zero `req_size`, and `MAX_RESOURCE_SIZE` cap.
        if !features.has_resource_blob {
            return Err(EINVAL);
        }
        if pad != 0 {
            return Err(EINVAL);
        }
        if (blob_flags & !VIRTGPU_BLOB_FLAG_USE_MASK) != 0 {
            return Err(EINVAL);
        }
        // Linux `verify_blob` checks `has_cross_device` for `USE_CROSS_DEVICE`
        // without requiring `USE_SHAREABLE`.
        if (blob_flags & VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE) != 0 && !features.has_cross_device {
            return Err(EINVAL);
        }

        let (guest_blob, host3d_blob) = match blob_mem {
            VIRTGPU_BLOB_MEM_GUEST => (true, false),
            VIRTGPU_BLOB_MEM_HOST3D => (false, true),
            VIRTGPU_BLOB_MEM_HOST3D_GUEST => (true, true),
            _ => return Err(EINVAL),
        };

        if host3d_blob {
            if !features.has_virgl_3d {
                return Err(EINVAL);
            }
            // Per Linux `verify_blob` and the virtio-gpu spec (`description.tex`),
            // `blob_id` is an opaque context-local u64 for host3d blobs (0 is not
            // rejected by the kernel). Only guest-only blobs forbid non-zero IDs.
            // `cmd_size` alignment and cap are Anzu local hardening.
            if !cmd_size.is_multiple_of(4) || cmd_size > MAX_BLOB_CMD_SIZE {
                return Err(EINVAL);
            }
        } else if blob_id != 0 || cmd_size != 0 {
            return Err(EINVAL);
        }

        // `virtio_gpu_vram_create` maps mappable `HOST3D` blobs into the
        // host-visible region (`drivers/gpu/drm/virtio/virtgpu_vram.c`).
        if !guest_blob
            && host3d_blob
            && (blob_flags & VIRTGPU_BLOB_FLAG_USE_MAPPABLE) != 0
            && !features.has_host_visible
        {
            return Err(EINVAL);
        }

        // Local policy: reject zero-sized and excessively large blobs before
        // allocating a backend resource ID or mmap slot.
        if req_size == 0 {
            return Err(EINVAL);
        }
        let size = page_align(req_size).ok_or(EINVAL)?;
        if size > MAX_RESOURCE_SIZE {
            return Err(EINVAL);
        }

        let cmd = if cmd_size > 0 {
            let mut buf = vec![0u8; cmd_size as usize];
            mem.read(cmd_ptr, &mut buf)?;
            Some(buf)
        } else {
            None
        };

        if features.has_virgl_3d {
            self.ensure_context()?;
        }

        let params = ResourceCreateBlobParams {
            ctx_id: if host3d_blob { self.ctx_id } else { None },
            blob_mem,
            blob_flags,
            blob_id,
            size,
            cmd,
        };

        let (resource_id, mmap_offset) = {
            let mut inner = self.device.lock().unwrap();
            let resource_id = inner.alloc_resource_id();
            inner.backend.create_blob(resource_id, &params)?;
            let mmap_offset = inner.alloc_mmap_offset(size);
            (resource_id, mmap_offset)
        };

        let owner: Arc<dyn ResourceOwner> = Arc::clone(&self.device) as Arc<dyn ResourceOwner>;
        let obj = Arc::new(GemObject::with_owner(
            resource_id,
            size,
            mmap_offset,
            ResourceKind::Blob {
                blob_mem,
                blob_flags,
            },
            None,
            owner,
        ));
        let handle = self.gem.insert(obj);

        write_u32(kbuf, 8, handle);
        write_u32(kbuf, 12, resource_id);
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_RESOURCE_INFO`
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_resource_info_ioctl`).
    fn ioctl_virtgpu_resource_info(&self, kbuf: &mut [u8]) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_resource_info` (16 bytes):
        //   0..4:   bo_handle (u32, in)
        //   4..8:   res_handle (u32, out)
        //   8..12:  size (u32, out)
        //   12..16: blob_mem (u32, out)
        let handle = read_u32(kbuf, 0);
        let obj = self.gem.get(handle).ok_or(ENOENT)?;
        write_u32(kbuf, 4, obj.resource_id);
        write_u32(kbuf, 8, obj.size as u32);
        let blob_mem = obj.blob_mem();
        if blob_mem != 0 {
            write_u32(kbuf, 12, blob_mem);
        }
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST`
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_transfer_to_host_ioctl`;
    /// `drivers/gpu/drm/virtio/virtgpu_vq.c`).
    fn ioctl_virtgpu_transfer_to_host(&mut self, kbuf: &[u8]) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_3d_transfer_to_host` (44 bytes):
        //   0..4:   bo_handle
        //   4..28:  box { x, y, z, w, h, d }
        //   28..32: level
        //   32..36: offset
        //   36..40: stride
        //   40..44: layer_stride
        let handle = read_u32(kbuf, 0);
        let box_ = read_transfer_box(kbuf, 4);
        let level = read_u32(kbuf, 28);
        let offset = read_u32(kbuf, 32);
        let stride = read_u32(kbuf, 36);
        let layer_stride = read_u32(kbuf, 40);

        let has_virgl_3d = self.device.lock().unwrap().backend.features().has_virgl_3d;
        let obj = self.gem.get(handle).ok_or(ENOENT)?.clone();
        validate_transfer(
            &obj,
            has_virgl_3d,
            box_,
            level,
            offset,
            stride,
            layer_stride,
        )?;

        if has_virgl_3d {
            self.ensure_context()?;
        }

        let params = TransferParams {
            ctx_id: if has_virgl_3d { self.ctx_id } else { None },
            resource_id: obj.resource_id,
            box_,
            level,
            offset,
            stride,
            layer_stride,
        };
        self.device
            .lock()
            .unwrap()
            .backend
            .transfer_to_host(&params)
    }

    /// `DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST`
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_transfer_from_host_ioctl`;
    /// `drivers/gpu/drm/virtio/virtgpu_vq.c`).
    fn ioctl_virtgpu_transfer_from_host(&mut self, kbuf: &[u8]) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_3d_transfer_from_host` (44 bytes):
        // identical to `drm_virtgpu_3d_transfer_to_host`.
        let has_virgl_3d = self.device.lock().unwrap().backend.features().has_virgl_3d;
        if !has_virgl_3d {
            return Err(ENOSYS);
        }

        let handle = read_u32(kbuf, 0);
        let box_ = read_transfer_box(kbuf, 4);
        let level = read_u32(kbuf, 28);
        let offset = read_u32(kbuf, 32);
        let stride = read_u32(kbuf, 36);
        let layer_stride = read_u32(kbuf, 40);

        let obj = self.gem.get(handle).ok_or(ENOENT)?.clone();
        validate_transfer(&obj, true, box_, level, offset, stride, layer_stride)?;

        self.ensure_context()?;

        let params = TransferParams {
            ctx_id: self.ctx_id,
            resource_id: obj.resource_id,
            box_,
            level,
            offset,
            stride,
            layer_stride,
        };
        self.device
            .lock()
            .unwrap()
            .backend
            .transfer_from_host(&params)
    }

    /// `DRM_IOCTL_VIRTGPU_GETPARAM` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
    /// `virtio_gpu_getparam_ioctl`).
    fn ioctl_virtgpu_getparam(
        &self,
        kbuf: &[u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        let param = read_u64(kbuf, 0);
        let value_ptr = read_u64(kbuf, 8);

        let (features, capset_id_mask) = {
            let inner = self.device.lock().unwrap();
            (inner.backend.features(), inner.backend.capset_id_mask())
        };

        let value: i32 = match param {
            p if p == u64::from(VIRTGPU_PARAM_3D_FEATURES) => i32::from(features.has_virgl_3d),
            p if p == u64::from(VIRTGPU_PARAM_CAPSET_QUERY_FIX) => 1,
            p if p == u64::from(VIRTGPU_PARAM_RESOURCE_BLOB) => {
                i32::from(features.has_resource_blob)
            }
            p if p == u64::from(VIRTGPU_PARAM_HOST_VISIBLE) => i32::from(features.has_host_visible),
            p if p == u64::from(VIRTGPU_PARAM_CROSS_DEVICE) => i32::from(features.has_cross_device),
            p if p == u64::from(VIRTGPU_PARAM_CONTEXT_INIT) => i32::from(features.has_context_init),
            p if p == u64::from(VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs) => capset_id_mask as i32,
            p if p == u64::from(VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME) => {
                i32::from(features.has_context_init)
            }
            _ => return Err(EINVAL),
        };

        // Linux copies `sizeof(int)` (4 bytes) to `u64_to_user_ptr(param->value)`
        // (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_getparam_ioctl`).
        mem.write(value_ptr, &value.to_le_bytes())
    }

    /// `DRM_IOCTL_VIRTGPU_GET_CAPS` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
    /// `virtio_gpu_get_caps_ioctl`).
    fn ioctl_virtgpu_get_caps(
        &self,
        kbuf: &[u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        let cap_set_id = read_u32(kbuf, 0);
        let cap_set_ver = read_u32(kbuf, 4);
        let addr = read_u64(kbuf, 8);
        let req_size = read_u32(kbuf, 16);

        let payload = {
            let inner = self.device.lock().unwrap();
            let capsets = inner.backend.capsets();
            if capsets.is_empty() {
                return Err(ENOSYS);
            }
            if req_size == 0 {
                return Err(EINVAL);
            }
            let cap = capsets
                .iter()
                .find(|c| c.id == cap_set_id && c.max_version >= cap_set_ver)
                .ok_or(EINVAL)?;
            let copy_len = (req_size as usize).min(cap.max_size as usize);
            let mut data = inner.backend.get_capset(cap_set_id, cap_set_ver)?;
            // Linux zero-initializes the `max_size` cache buffer and copies
            // `min(args->size, host_caps_size)` bytes to userspace.
            data.resize(copy_len, 0);
            data
        };

        mem.write(addr, &payload)
    }

    /// `DRM_IOCTL_VIRTGPU_CONTEXT_INIT` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
    /// `virtio_gpu_context_init_ioctl`).
    fn ioctl_virtgpu_context_init(
        &mut self,
        kbuf: &[u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        let num_params = read_u32(kbuf, 0);
        let params_ptr = read_u64(kbuf, 8);

        let (features, capset_id_mask) = {
            let inner = self.device.lock().unwrap();
            (inner.backend.features(), inner.backend.capset_id_mask())
        };

        if !features.has_context_init || !features.has_virgl_3d {
            return Err(EINVAL);
        }
        if num_params > MAX_CONTEXT_INIT_PARAMS {
            return Err(EINVAL);
        }

        // Match `memdup_user(u64_to_user_ptr(args->ctx_set_params), len)`:
        // when `num_params == 0`, Linux does not dereference `ctx_set_params`.
        let mut raw_params = vec![0u8; (num_params as usize) * CONTEXT_SET_PARAM_SIZE];
        if !raw_params.is_empty() {
            mem.read(params_ptr, &mut raw_params)?;
        }

        if self.context.is_some() {
            return Err(EEXIST);
        }

        let mut capset_id: Option<u32> = None;
        let mut num_rings: Option<u32> = None;
        let mut poll_rings_mask: u64 = 0;
        let mut debug_name: Option<String> = None;

        for chunk in raw_params.as_chunks::<CONTEXT_SET_PARAM_SIZE>().0 {
            let param = read_u64(chunk, 0);
            let value = read_u64(chunk, 8);

            match param {
                p if p == u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID) => {
                    if value > u64::from(MAX_CAPSET_ID) {
                        return Err(EINVAL);
                    }
                    if (capset_id_mask & (1u64 << value)) == 0 {
                        return Err(EINVAL);
                    }
                    if capset_id.is_some() {
                        return Err(EINVAL);
                    }
                    capset_id = Some(value as u32);
                }
                p if p == u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS) => {
                    if num_rings.is_some() || value > u64::from(MAX_RINGS) {
                        return Err(EINVAL);
                    }
                    num_rings = Some(value as u32);
                }
                p if p == u64::from(VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK) => {
                    if poll_rings_mask != 0 {
                        return Err(EINVAL);
                    }
                    poll_rings_mask = value;
                }
                p if p == u64::from(VIRTGPU_CONTEXT_PARAM_DEBUG_NAME) => {
                    if debug_name.is_some() {
                        return Err(EINVAL);
                    }
                    let name = mem.read_c_string(value, MAX_DEBUG_NAME_LEN)?;
                    debug_name = Some(name);
                }
                _ => return Err(EINVAL),
            }
        }

        let rings = num_rings.unwrap_or(0);
        if poll_rings_mask != 0 {
            let valid_ring_mask = if rings >= 64 {
                u64::MAX
            } else {
                (1u64 << rings) - 1
            };
            if (!valid_ring_mask & poll_rings_mask) != 0 {
                return Err(EINVAL);
            }
        }

        let ctx_id = self.ctx_id.ok_or(EINVAL)?;
        let params = ContextInitParams {
            ctx_id,
            capset_id,
            num_rings: rings,
            poll_rings_mask,
            debug_name,
        };

        self.device
            .lock()
            .unwrap()
            .backend
            .create_context(&params)?;
        self.context = Some(params);
        Ok(())
    }

    fn release_gem_object(&self, obj: Arc<GemObject>) {
        // Owned objects invoke `ResourceOwner::release_resource` from
        // `GemObject::drop` when the last handle and last `DmaBuf` are gone.
        // Standalone test objects (`GemObject::new`) have no owner hook, so
        // notify the backend here when their final reference is dropped.
        if !obj.has_owner()
            && let Ok(owned) = Arc::try_unwrap(obj)
        {
            self.device
                .lock()
                .unwrap()
                .backend
                .destroy_resource(owned.resource_id);
        }
    }
}

impl<B: Backend + 'static> Drop for DrmFile<B> {
    fn drop(&mut self) {
        for obj in self.gem.drain_all() {
            self.release_gem_object(obj);
        }
        if let Some(ctx_id) = self.ctx_id {
            let mut inner = self.device.lock().unwrap();
            if self.context.is_some() {
                inner.backend.destroy_context(ctx_id);
            }
            inner.free_ctx_id(ctx_id);
        }
    }
}

/// Copies a string field in `struct drm_version` to userspace, matching
/// `drm_copy_field` in `drivers/gpu/drm/drm_ioctl.c`.
///
/// Always updates `*_len` to `value.len()`. Copies `min(value.len(), user_len)`
/// bytes only when both the copy length and the guest pointer are non-zero.
fn copy_drm_field(
    kbuf: &mut [u8],
    len_offset: usize,
    ptr_offset: usize,
    value: &str,
    mem: &mut (impl UserMemory + ?Sized),
) -> Result<(), i64> {
    let user_len = read_u64(kbuf, len_offset);
    let user_ptr = read_u64(kbuf, ptr_offset);
    let bytes = value.as_bytes();
    let copy_len = (bytes.len() as u64).min(user_len) as usize;

    write_u64(kbuf, len_offset, bytes.len() as u64);

    if copy_len > 0 && user_ptr != 0 {
        mem.write(user_ptr, &bytes[..copy_len])?;
    }
    Ok(())
}

/// Validates `TRANSFER_TO_HOST` / `TRANSFER_FROM_HOST` arguments against the
/// resource kind, mip-level geometry, and guest backing-store size, using
/// checked arithmetic so no `u32`/`u64` product or sum can overflow
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtgpu_vq.c`, virtio-gpu spec).
fn validate_transfer(
    obj: &GemObject,
    has_virgl_3d: bool,
    box_: TransferBox,
    level: u32,
    offset: u32,
    stride: u32,
    layer_stride: u32,
) -> Result<(), i64> {
    // Reject blobs without both guest and host storage:
    // - `VIRTGPU_BLOB_MEM_GUEST` has no host resource
    // - `VIRTGPU_BLOB_MEM_HOST3D` (VRAM) has no guest backing pages
    if !obj.supports_transfer() {
        return Err(EINVAL);
    }

    // Only `HOST3D_GUEST` blobs accept explicit transfer strides
    // (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
    if !obj.is_host3d_blob() && (stride != 0 || layer_stride != 0) {
        return Err(EINVAL);
    }

    // Non-empty 3D box required and coordinates must not overflow `u32`.
    if box_.w == 0 || box_.h == 0 || box_.d == 0 {
        return Err(EINVAL);
    }
    let x_end = box_.x.checked_add(box_.w).ok_or(EINVAL)?;
    let y_end = box_.y.checked_add(box_.h).ok_or(EINVAL)?;
    let z_end = box_.z.checked_add(box_.d).ok_or(EINVAL)?;

    // In 2D mode (`!has_virgl_3d`), only mip level 0 and single slice z=0, d=1 exist.
    if !has_virgl_3d && (level != 0 || box_.z != 0 || box_.d != 1) {
        return Err(EINVAL);
    }

    // Compute the exact byte span addressed by `(offset, box_, stride,
    // layer_stride)` in `u64` checked arithmetic.
    //
    // - Classic and dumb resources carry an explicit pixel/block `FormatLayout`:
    //   `box_.w` and `box_.h` are texels, converted to byte rows (`row_bytes`)
    //   and block rows (`block_rows`). Row pitch is `geom.stride` on mip 0 when
    //   provided (padded scanlines), otherwise the mip level's tight row width
    //   `layout.row_bytes(mip_w)`. Multi-slice transfers step by one full mip
    //   plane (`row_stride * layout.block_rows(mip_h)`), matching gfxstream's
    //   `VirtioGpuResource` transfer layout (`VirtioGpuResource.cpp`).
    // - `HOST3D_GUEST` blobs have no pixel format metadata (`geometry == None`)
    //   and address raw byte extents (`box_.w` bytes × `box_.h` rows × `box_.d`
    //   layers) with optional explicit `stride` and `layer_stride`.
    let total_span = if let Some(geom) = obj.geometry {
        if level > geom.last_level {
            return Err(EINVAL);
        }
        let mip_w = (geom.width >> level).max(1);
        let mip_h = (geom.height >> level).max(1);
        // `PIPE_TEXTURE_3D` (3) shrinks depth per mip level; 2D/array/cube
        // resources keep their layer count across mip levels.
        let mip_d = if geom.target == 3 {
            (geom.depth >> level).max(1)
        } else {
            geom.depth.checked_mul(geom.array_size).ok_or(EINVAL)?
        };
        if x_end > mip_w || y_end > mip_h || z_end > mip_d {
            return Err(EINVAL);
        }

        let box_row_bytes = geom.layout.row_bytes(box_.w).ok_or(EINVAL)?;
        let box_block_rows = geom.layout.block_rows(box_.h);
        let mip_row_bytes = geom.layout.row_bytes(mip_w).ok_or(EINVAL)?;
        let row_stride = if level == 0 && geom.stride != 0 {
            u64::from(geom.stride).max(box_row_bytes)
        } else {
            mip_row_bytes
        };

        let slice_span = (box_block_rows - 1)
            .checked_mul(row_stride)
            .and_then(|n| n.checked_add(box_row_bytes))
            .ok_or(EINVAL)?;

        let d = u64::from(box_.d);
        if d == 1 {
            slice_span
        } else {
            let mip_block_rows = geom.layout.block_rows(mip_h);
            let layer_step = row_stride.checked_mul(mip_block_rows).ok_or(EINVAL)?;
            (d - 1)
                .checked_mul(layer_step)
                .and_then(|n| n.checked_add(slice_span))
                .ok_or(EINVAL)?
        }
    } else {
        if level > MAX_RESOURCE_LAST_LEVEL {
            return Err(EINVAL);
        }
        let w = u64::from(box_.w);
        let h = u64::from(box_.h);
        let d = u64::from(box_.d);

        let row_stride = if stride != 0 {
            let s = u64::from(stride);
            if s < w {
                return Err(EINVAL);
            }
            s
        } else {
            w
        };

        let slice_span = (h - 1)
            .checked_mul(row_stride)
            .and_then(|n| n.checked_add(w))
            .ok_or(EINVAL)?;

        if d == 1 {
            slice_span
        } else {
            let layer_step = if layer_stride != 0 {
                let ls = u64::from(layer_stride);
                if ls < slice_span {
                    return Err(EINVAL);
                }
                ls
            } else {
                h.checked_mul(row_stride).ok_or(EINVAL)?
            };
            (d - 1)
                .checked_mul(layer_step)
                .and_then(|n| n.checked_add(slice_span))
                .ok_or(EINVAL)?
        }
    };

    let end_offset = u64::from(offset).checked_add(total_span).ok_or(EINVAL)?;
    if end_offset > obj.size {
        return Err(EINVAL);
    }
    Ok(())
}

fn read_transfer_box(buf: &[u8], offset: usize) -> TransferBox {
    TransferBox {
        x: read_u32(buf, offset),
        y: read_u32(buf, offset + 4),
        z: read_u32(buf, offset + 8),
        w: read_u32(buf, offset + 12),
        h: read_u32(buf, offset + 16),
        d: read_u32(buf, offset + 20),
    }
}

fn read_i32(buf: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn write_i32(buf: &mut [u8], offset: usize, val: i32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}
