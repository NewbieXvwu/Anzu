// SPDX-License-Identifier: GPL-3.0-or-later

//! DRM device and per-open file descriptor model (`DrmDevice` and `DrmFile`).
//!
//! Ioctl dispatch and error semantics follow Linux's DRM core and `virtio_gpu`
//! driver:
//! - `drivers/gpu/drm/drm_ioctl.c`: `drm_ioctl`, `drm_ioctl_permit`, `drm_version`,
//!   `drm_copy_field`, `drm_getcap`, `drm_setversion`, `drm_getunique`,
//!   `drm_getclient`, `drm_setclientcap`
//! - `drivers/gpu/drm/drm_auth.c`: `drm_master_open`, `drm_master_release`,
//!   `drm_getmagic`, `drm_authmagic`, `drm_setmaster_ioctl`, `drm_dropmaster_ioctl`
//! - `drivers/gpu/drm/drm_file.c`: render vs primary node open and auth state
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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anzu_abi::drm::{
    DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_CLIENT_CAP_ASPECT_RATIO, DRM_CLIENT_CAP_ATOMIC,
    DRM_CLIENT_CAP_STEREO_3D, DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_WRITEBACK_CONNECTORS,
    DRM_CLOEXEC, DRM_COMMAND_BASE, DRM_IOCTL_AUTH_MAGIC, DRM_IOCTL_BASE, DRM_IOCTL_DROP_MASTER,
    DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_GET_CAP, DRM_IOCTL_GET_CLIENT, DRM_IOCTL_GET_MAGIC,
    DRM_IOCTL_GET_UNIQUE, DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB,
    DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD,
    DRM_IOCTL_SET_CLIENT_CAP, DRM_IOCTL_SET_MASTER, DRM_IOCTL_SET_VERSION, DRM_IOCTL_VERSION,
    DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_IOCTL_VIRTGPU_GETPARAM,
    DRM_IOCTL_VIRTGPU_MAP, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE,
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
use anzu_abi::errno::{EACCES, EBUSY, EEXIST, EINVAL, ENOENT, ENOSYS, ENOTTY, EOPNOTSUPP};

use crate::backend::{
    Backend, BlobMapping, ContextInitParams, MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN, MAX_RINGS,
    ResourceCreateBlobParams, ResourceCreateParams, TransferBox, TransferParams,
};
use crate::gem::{DmaBuf, GemObject, GemTable, ResourceKind, ResourceOwner};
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

/// DRM interface major version (`DRM_IF_MAJOR` in `drivers/gpu/drm/drm_ioctl.c`).
pub const DRM_IF_MAJOR: i32 = 1;

/// DRM interface minor version (`DRM_IF_MINOR` in `drivers/gpu/drm/drm_ioctl.c`).
pub const DRM_IF_MINOR: i32 = 4;

/// Default unique bus identifier assigned to a DRM master on `DRM_IOCTL_SET_VERSION`
/// (1.1+) and reported by `DRM_IOCTL_GET_UNIQUE` (`drivers/gpu/drm/drm_ioctl.c`,
/// `drm_set_busid` / `drm_getunique`).
pub const DEVICE_UNIQUE: &str = "virtio:0";

/// Linux `DEFAULT_OVERFLOWUID` (`include/linux/highuid.h`) returned in
/// `drm_client.uid` by `DRM_IOCTL_GET_CLIENT` (`drivers/gpu/drm/drm_ioctl.c`,
/// `drm_getclient`).
pub const OVERFLOW_UID: u64 = 65534;

/// Default synthetic guest PID used by [`DrmFile::ioctl`] when no explicit
/// [`DrmCaller`] is supplied.
pub const DEFAULT_CALLER_PID: u32 = 1;

/// Guest caller identity passed to [`DrmFile::ioctl_with_caller`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmCaller {
    /// Guest process identifier reported in `drm_client.pid`.
    pub pid: u32,
}

impl DrmCaller {
    /// Creates a caller descriptor with guest `pid`.
    pub const fn new(pid: u32) -> Self {
        Self { pid }
    }
}

impl Default for DrmCaller {
    fn default() -> Self {
        Self {
            pid: DEFAULT_CALLER_PID,
        }
    }
}

// DRM ioctl permission bits (`include/drm/drm_ioctl.h`, `drivers/gpu/drm/drm_ioctl.c`).
const DRM_PERM_NONE: u32 = 0;
const DRM_PERM_AUTH: u32 = 1 << 0;
const DRM_PERM_MASTER: u32 = 1 << 1;
const DRM_PERM_RENDER_ALLOW: u32 = 1 << 2;

/// Whether a [`DrmFile`] was opened through a render node (`/dev/dri/renderD*`)
/// or a primary card node (`/dev/dri/card*`), controlling DRM permission rules
/// in `drm_ioctl_permit` (`drivers/gpu/drm/drm_ioctl.c`) and master assignment
/// in `drm_master_open` (`drivers/gpu/drm/drm_auth.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrmNodeKind {
    /// Render node (`/dev/dri/renderD128`): allows `DRM_RENDER_ALLOW` ioctls,
    /// never holds master, and rejects primary-only/master ioctls with `EACCES`.
    Render,
    /// Primary card node (`/dev/dri/card0`): first open becomes DRM master;
    /// subsequent opens start unauthenticated until `AUTH_MAGIC` or `SET_MASTER`.
    Primary,
}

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

/// Per-master DRM state (`struct drm_master` in `include/drm/drm_auth.h`).
///
/// Each DRM master owns its own `magic_map` (`drivers/gpu/drm/drm_auth.c`) and
/// `unique` bus-ID string (`drivers/gpu/drm/drm_ioctl.c`, initially empty until
/// negotiated via `DRM_IOCTL_SET_VERSION`).
struct DrmMaster {
    /// Master bus-ID string, empty until `DRM_IOCTL_SET_VERSION` (1.1+).
    unique: String,
    /// Next 1-based `drm_magic_t` token (`master->magic_map` in `drm_auth.c`).
    next_magic: u32,
    /// Pending `magic -> file_id` mappings scoped to this master.
    magic_map: BTreeMap<u32, u64>,
    /// Primary file IDs authenticated against this master.
    authenticated_files: BTreeSet<u64>,
}

impl DrmMaster {
    fn new() -> Self {
        Self {
            unique: String::new(),
            next_magic: 1,
            magic_map: BTreeMap::new(),
            authenticated_files: BTreeSet::new(),
        }
    }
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
    /// Next unique 1-based per-open file identifier.
    next_file_id: u64,
    /// Currently active DRM master object, if any (`drm_device.master`).
    active_master: Option<Arc<Mutex<DrmMaster>>>,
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
                next_file_id: 1,
                active_master: None,
            })),
        }
    }

    /// Opens a new per-client render-node [`DrmFile`] (`/dev/dri/renderD128`).
    ///
    /// Allocates a unique 1-based `ctx_id` when 3D is supported (following
    /// `virtio_gpu_driver_open` in `drivers/gpu/drm/virtio/virtgpu_kms.c`).
    pub fn open(&self) -> DrmFile<B> {
        self.open_node(DrmNodeKind::Render)
    }

    /// Opens a new per-client render-node [`DrmFile`] (`/dev/dri/renderD128`).
    pub fn open_render(&self) -> DrmFile<B> {
        self.open_node(DrmNodeKind::Render)
    }

    /// Opens a new per-client primary-node [`DrmFile`] (`/dev/dri/card0`) with
    /// master-capable privileges (`CAP_SYS_ADMIN`).
    ///
    /// If no master is currently active on the device, this open automatically
    /// becomes DRM master, matching `drm_master_open` in
    /// `drivers/gpu/drm/drm_auth.c`.
    pub fn open_primary(&self) -> DrmFile<B> {
        self.open_node_with_privilege(DrmNodeKind::Primary, true)
    }

    /// Opens a new primary-node [`DrmFile`] without `CAP_SYS_ADMIN` privilege
    /// (for testing `drm_master_check_perm` returning `EACCES` on
    /// `SET_MASTER`/`DROP_MASTER`).
    pub fn open_primary_unprivileged(&self) -> DrmFile<B> {
        self.open_node_with_privilege(DrmNodeKind::Primary, false)
    }

    /// Opens a new per-client [`DrmFile`] on the specified DRM node kind.
    pub fn open_node(&self, node: DrmNodeKind) -> DrmFile<B> {
        self.open_node_with_privilege(node, true)
    }

    fn open_node_with_privilege(&self, node: DrmNodeKind, is_privileged: bool) -> DrmFile<B> {
        let (file_id, ctx_id, master, owns_master) = {
            let mut inner = self.inner.lock().unwrap();
            let file_id = inner.next_file_id;
            inner.next_file_id = inner
                .next_file_id
                .checked_add(1)
                .expect("DRM file ID space exhausted");
            let ctx_id = if inner.backend.features().has_virgl_3d {
                Some(inner.alloc_ctx_id())
            } else {
                None
            };
            // `drm_master_open` (`drivers/gpu/drm/drm_auth.c`): primary opens
            // bind to the active master if one exists, or create and activate a
            // fresh master when `dev->master == NULL`.
            let (master, owns_master) = if node == DrmNodeKind::Primary {
                if let Some(active) = &inner.active_master {
                    (Some(Arc::clone(active)), false)
                } else {
                    let mut m = DrmMaster::new();
                    m.authenticated_files.insert(file_id);
                    let m = Arc::new(Mutex::new(m));
                    inner.active_master = Some(Arc::clone(&m));
                    (Some(m), true)
                }
            } else {
                (None, false)
            };
            (file_id, ctx_id, master, owns_master)
        };
        DrmFile {
            device: Arc::clone(&self.inner),
            file_id,
            node,
            is_privileged,
            master,
            owns_master,
            was_master: owns_master,
            magic: 0,
            stereo_allowed: false,
            universal_planes: false,
            atomic: false,
            aspect_ratio_allowed: false,
            writeback_connectors: false,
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
    file_id: u64,
    node: DrmNodeKind,
    is_privileged: bool,
    /// Per-file bound master object (`drm_file.master`).
    master: Option<Arc<Mutex<DrmMaster>>>,
    /// True if this file created/owns `self.master` (`drm_file.is_master`).
    owns_master: bool,
    was_master: bool,
    magic: u32,
    stereo_allowed: bool,
    universal_planes: bool,
    atomic: bool,
    aspect_ratio_allowed: bool,
    writeback_connectors: bool,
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

    /// Returns whether this file was opened on the render or primary node.
    pub fn node_kind(&self) -> DrmNodeKind {
        self.node
    }

    /// Returns whether this file currently holds DRM master
    /// (`drm_is_current_master` in `drivers/gpu/drm/drm_auth.c`).
    pub fn is_master(&self) -> bool {
        if !self.owns_master {
            return false;
        }
        let Some(mine) = &self.master else {
            return false;
        };
        let inner = self.device.lock().unwrap();
        inner
            .active_master
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(mine, active))
    }

    /// Returns whether this file is authenticated on its master
    /// (`file_priv->authenticated` in `drivers/gpu/drm/drm_file.c`). Render
    /// nodes are always authenticated; primary nodes are authenticated once
    /// they hold master or their magic is passed to `DRM_IOCTL_AUTH_MAGIC` on
    /// their bound master.
    pub fn is_authenticated(&self) -> bool {
        if self.node == DrmNodeKind::Render {
            return true;
        }
        if self.is_master() {
            return true;
        }
        self.master.as_ref().is_some_and(|m| {
            m.lock()
                .unwrap()
                .authenticated_files
                .contains(&self.file_id)
        })
    }

    /// Returns whether `DRM_CLIENT_CAP_STEREO_3D` is enabled on this file.
    pub fn stereo_allowed(&self) -> bool {
        self.stereo_allowed
    }

    /// Returns whether `DRM_CLIENT_CAP_UNIVERSAL_PLANES` is enabled on this file.
    pub fn universal_planes(&self) -> bool {
        self.universal_planes
    }

    /// Returns whether `DRM_CLIENT_CAP_ATOMIC` is enabled on this file.
    pub fn atomic(&self) -> bool {
        self.atomic
    }

    /// Returns whether `DRM_CLIENT_CAP_ASPECT_RATIO` is enabled on this file.
    pub fn aspect_ratio_allowed(&self) -> bool {
        self.aspect_ratio_allowed
    }

    /// Returns whether `DRM_CLIENT_CAP_WRITEBACK_CONNECTORS` is enabled on this file.
    pub fn writeback_connectors(&self) -> bool {
        self.writeback_connectors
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
        self.ioctl_with_caller(request, arg, mem, DrmCaller::default())
    }

    /// Dispatches a DRM or virtio-gpu `ioctl(2)` request on behalf of `caller`.
    pub fn ioctl_with_caller(
        &mut self,
        request: u32,
        arg: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
        caller: DrmCaller,
    ) -> Result<(), i64> {
        if ioc_type(request) != DRM_IOCTL_BASE {
            return Err(ENOTTY);
        }

        let nr = ioc_nr(request);
        // Permission flags mirror `drm_ioctls[]` in `drivers/gpu/drm/drm_ioctl.c`
        // and `virtio_gpu_ioctls[]` in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`.
        let (canonical, perms) = match nr {
            n if n == ioc_nr(DRM_IOCTL_VERSION) => (DRM_IOCTL_VERSION, DRM_PERM_RENDER_ALLOW),
            n if n == ioc_nr(DRM_IOCTL_GET_UNIQUE) => (DRM_IOCTL_GET_UNIQUE, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_GET_MAGIC) => (DRM_IOCTL_GET_MAGIC, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_GET_CLIENT) => (DRM_IOCTL_GET_CLIENT, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_SET_VERSION) => (DRM_IOCTL_SET_VERSION, DRM_PERM_MASTER),
            n if n == ioc_nr(DRM_IOCTL_GEM_CLOSE) => (DRM_IOCTL_GEM_CLOSE, DRM_PERM_RENDER_ALLOW),
            n if n == ioc_nr(DRM_IOCTL_GET_CAP) => (DRM_IOCTL_GET_CAP, DRM_PERM_RENDER_ALLOW),
            n if n == ioc_nr(DRM_IOCTL_SET_CLIENT_CAP) => (DRM_IOCTL_SET_CLIENT_CAP, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_AUTH_MAGIC) => (DRM_IOCTL_AUTH_MAGIC, DRM_PERM_MASTER),
            n if n == ioc_nr(DRM_IOCTL_SET_MASTER) => (DRM_IOCTL_SET_MASTER, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_DROP_MASTER) => (DRM_IOCTL_DROP_MASTER, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_PRIME_HANDLE_TO_FD) => {
                (DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_PERM_RENDER_ALLOW)
            }
            n if n == ioc_nr(DRM_IOCTL_PRIME_FD_TO_HANDLE) => {
                (DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_PERM_RENDER_ALLOW)
            }
            n if n == ioc_nr(DRM_IOCTL_MODE_CREATE_DUMB) => {
                (DRM_IOCTL_MODE_CREATE_DUMB, DRM_PERM_NONE)
            }
            n if n == ioc_nr(DRM_IOCTL_MODE_MAP_DUMB) => (DRM_IOCTL_MODE_MAP_DUMB, DRM_PERM_NONE),
            n if n == ioc_nr(DRM_IOCTL_MODE_DESTROY_DUMB) => {
                (DRM_IOCTL_MODE_DESTROY_DUMB, DRM_PERM_NONE)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_MAP => {
                (DRM_IOCTL_VIRTGPU_MAP, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GETPARAM => {
                (DRM_IOCTL_VIRTGPU_GETPARAM, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_CREATE => {
                (DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_INFO => {
                (DRM_IOCTL_VIRTGPU_RESOURCE_INFO, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_TRANSFER_FROM_HOST => {
                (DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_TRANSFER_TO_HOST => {
                (DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GET_CAPS => {
                (DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_PERM_RENDER_ALLOW)
            }
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_CREATE_BLOB => (
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
                DRM_PERM_RENDER_ALLOW,
            ),
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_CONTEXT_INIT => {
                (DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_PERM_RENDER_ALLOW)
            }
            _ => return Err(EINVAL),
        };

        self.check_ioctl_permit(perms)?;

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
            DRM_IOCTL_GET_UNIQUE => self.ioctl_get_unique(&mut kbuf[..drv_size], mem),
            DRM_IOCTL_GET_MAGIC => self.ioctl_get_magic(&mut kbuf[..drv_size]),
            DRM_IOCTL_GET_CLIENT => self.ioctl_get_client(&mut kbuf[..drv_size], caller),
            DRM_IOCTL_SET_VERSION => self.ioctl_set_version(&mut kbuf[..drv_size]),
            DRM_IOCTL_SET_CLIENT_CAP => self.ioctl_set_client_cap(&kbuf[..drv_size]),
            DRM_IOCTL_AUTH_MAGIC => self.ioctl_auth_magic(&kbuf[..drv_size]),
            DRM_IOCTL_SET_MASTER => self.ioctl_set_master(),
            DRM_IOCTL_DROP_MASTER => self.ioctl_drop_master(),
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

    /// Enforces DRM core ioctl permission flags, matching `drm_ioctl_permit`
    /// in `drivers/gpu/drm/drm_ioctl.c`.
    fn check_ioctl_permit(&self, perms: u32) -> Result<(), i64> {
        if (perms & DRM_PERM_AUTH) != 0
            && self.node != DrmNodeKind::Render
            && !self.is_authenticated()
        {
            return Err(EACCES);
        }
        if (perms & DRM_PERM_MASTER) != 0 && !self.is_master() {
            return Err(EACCES);
        }
        if (perms & DRM_PERM_RENDER_ALLOW) == 0 && self.node == DrmNodeKind::Render {
            return Err(EACCES);
        }
        Ok(())
    }

    /// `DRM_IOCTL_GET_UNIQUE` (`drivers/gpu/drm/drm_ioctl.c`, `drm_getunique`).
    ///
    /// Returns the master's bus-ID string (empty until negotiated via
    /// `DRM_IOCTL_SET_VERSION` 1.1+). Unlike `DRM_IOCTL_VERSION`, `drm_getunique`
    /// copies ONLY when the caller's buffer can hold the entire string
    /// (`u->unique_len >= master->unique_len`), leaving short buffers untouched
    /// and not dereferencing `u->unique` when capacity is insufficient.
    fn ioctl_get_unique(
        &self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        let unique = self
            .master
            .as_ref()
            .map(|m| m.lock().unwrap().unique.clone())
            .unwrap_or_default();
        let user_len = read_u64(kbuf, 0);
        let user_ptr = read_u64(kbuf, 8);
        let bytes = unique.as_bytes();
        write_u64(kbuf, 0, bytes.len() as u64);
        if user_len >= bytes.len() as u64 && !bytes.is_empty() {
            mem.write(user_ptr, bytes)?;
        }
        Ok(())
    }

    /// `DRM_IOCTL_GET_MAGIC` (`drivers/gpu/drm/drm_auth.c`, `drm_getmagic`).
    ///
    /// Scopes the allocated magic token to `self.master` (`file_priv->master`).
    fn ioctl_get_magic(&mut self, kbuf: &mut [u8]) -> Result<(), i64> {
        let master = self.master.as_ref().ok_or(EINVAL)?;
        if self.magic == 0 {
            let mut m = master.lock().unwrap();
            let magic = m.next_magic;
            m.next_magic = m
                .next_magic
                .checked_add(1)
                .expect("DRM magic space exhausted");
            m.magic_map.insert(magic, self.file_id);
            self.magic = magic;
        }
        write_u32(kbuf, 0, self.magic);
        Ok(())
    }

    /// `DRM_IOCTL_AUTH_MAGIC` (`drivers/gpu/drm/drm_auth.c`, `drm_authmagic`).
    ///
    /// Looks up `magic` strictly in the calling master's `magic_map`.
    fn ioctl_auth_magic(&self, kbuf: &[u8]) -> Result<(), i64> {
        let magic = read_u32(kbuf, 0);
        if magic == 0 {
            return Err(EINVAL);
        }
        let master = self.master.as_ref().ok_or(EINVAL)?;
        let mut m = master.lock().unwrap();
        let target_file_id = m.magic_map.remove(&magic).ok_or(EINVAL)?;
        m.authenticated_files.insert(target_file_id);
        Ok(())
    }

    /// `DRM_IOCTL_GET_CLIENT` (`drivers/gpu/drm/drm_ioctl.c`, `drm_getclient`).
    ///
    /// Linux v6.12 returns a single entry for `idx == 0` populated with the
    /// caller's authentication state, caller PID, and `overflowuid` (65534),
    /// and returns `-EINVAL` for any other index.
    fn ioctl_get_client(&self, kbuf: &mut [u8], caller: DrmCaller) -> Result<(), i64> {
        let idx = read_i32(kbuf, 0);
        if idx != 0 {
            return Err(EINVAL);
        }
        write_i32(kbuf, 4, i32::from(self.is_authenticated()));
        write_u64(kbuf, 8, u64::from(caller.pid));
        write_u64(kbuf, 16, OVERFLOW_UID);
        write_u64(kbuf, 24, 0);
        write_u64(kbuf, 32, 0);
        Ok(())
    }

    /// `DRM_IOCTL_SET_VERSION` (`drivers/gpu/drm/drm_ioctl.c`, `drm_setversion`
    /// and `drm_set_busid`).
    ///
    /// Validates requested DRM interface and driver versions (with `-1` as
    /// wildcard), sets the active master's unique bus-ID when interface version
    /// 1.1+ is negotiated (before driver-version validation), and always writes
    /// back the current versions before returning.
    fn ioctl_set_version(&self, kbuf: &mut [u8]) -> Result<(), i64> {
        let di_major = read_i32(kbuf, 0);
        let di_minor = read_i32(kbuf, 4);
        let dd_major = read_i32(kbuf, 8);
        let dd_minor = read_i32(kbuf, 12);

        let mut res = Ok(());
        if di_major != -1 {
            if di_major != DRM_IF_MAJOR || !(0..=DRM_IF_MINOR).contains(&di_minor) {
                res = Err(EINVAL);
            } else if di_minor >= 1
                && let Some(master) = &self.master
            {
                let mut m = master.lock().unwrap();
                if m.unique.is_empty() {
                    m.unique = DEVICE_UNIQUE.to_owned();
                }
            }
        }
        if res.is_ok()
            && dd_major != -1
            && (dd_major != DRIVER_MAJOR || !(0..=DRIVER_MINOR).contains(&dd_minor))
        {
            res = Err(EINVAL);
        }

        write_i32(kbuf, 0, DRM_IF_MAJOR);
        write_i32(kbuf, 4, DRM_IF_MINOR);
        write_i32(kbuf, 8, DRIVER_MAJOR);
        write_i32(kbuf, 12, DRIVER_MINOR);
        res
    }

    /// `DRM_IOCTL_SET_CLIENT_CAP` (`drivers/gpu/drm/drm_ioctl.c`,
    /// `drm_setclientcap`).
    ///
    /// Rejects all client caps with `EOPNOTSUPP` when the backend does not
    /// advertise `DRIVER_MODESET` (`has_modeset == false`).
    fn ioctl_set_client_cap(&mut self, kbuf: &[u8]) -> Result<(), i64> {
        let capability = read_u64(kbuf, 0);
        let value = read_u64(kbuf, 8);

        let features = self.device.lock().unwrap().backend.features();
        if !features.has_modeset {
            return Err(EOPNOTSUPP);
        }

        match capability {
            c if c == u64::from(DRM_CLIENT_CAP_STEREO_3D) => {
                if value > 1 {
                    return Err(EINVAL);
                }
                self.stereo_allowed = value == 1;
                Ok(())
            }
            c if c == u64::from(DRM_CLIENT_CAP_UNIVERSAL_PLANES) => {
                if value > 1 {
                    return Err(EINVAL);
                }
                self.universal_planes = value == 1;
                Ok(())
            }
            c if c == u64::from(DRM_CLIENT_CAP_ATOMIC) => {
                if !features.has_atomic {
                    return Err(EOPNOTSUPP);
                }
                // Linux v6.12 (`drivers/gpu/drm/drm_ioctl.c`, `drm_setclientcap`)
                // accepts 0, 1, and 2 and updates universal_planes, atomic, and
                // aspect_ratio_allowed (`DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT` is
                // a separate capability).
                if value > 2 {
                    return Err(EINVAL);
                }
                let enabled = value > 0;
                self.universal_planes = enabled;
                self.atomic = enabled;
                self.aspect_ratio_allowed = enabled;
                Ok(())
            }
            c if c == u64::from(DRM_CLIENT_CAP_ASPECT_RATIO) => {
                if value > 1 {
                    return Err(EINVAL);
                }
                self.aspect_ratio_allowed = value == 1;
                Ok(())
            }
            c if c == u64::from(DRM_CLIENT_CAP_WRITEBACK_CONNECTORS) => {
                if !self.atomic || value > 1 {
                    return Err(EINVAL);
                }
                self.writeback_connectors = value == 1;
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    /// `DRM_IOCTL_SET_MASTER` (`drivers/gpu/drm/drm_auth.c`,
    /// `drm_setmaster_ioctl` and `drm_master_check_perm`).
    ///
    /// A file that previously created and dropped its own master re-acquires
    /// that same master object (preserving its `magic_map` and `unique`).
    /// A file that never owned a master creates a fresh `DrmMaster` object.
    fn ioctl_set_master(&mut self) -> Result<(), i64> {
        if self.is_master() {
            return Ok(());
        }
        if !self.is_privileged && !self.was_master {
            return Err(EACCES);
        }
        let mut inner = self.device.lock().unwrap();
        if inner.active_master.is_some() {
            return Err(EBUSY);
        }
        if self.owns_master
            && let Some(mine) = &self.master
        {
            inner.active_master = Some(Arc::clone(mine));
            return Ok(());
        }
        // Detach any old non-owned master's magic before creating a fresh master.
        if self.magic != 0
            && let Some(old_master) = &self.master
        {
            old_master.lock().unwrap().magic_map.remove(&self.magic);
            self.magic = 0;
        }
        let mut m = DrmMaster::new();
        m.authenticated_files.insert(self.file_id);
        let m = Arc::new(Mutex::new(m));
        inner.active_master = Some(Arc::clone(&m));
        self.master = Some(m);
        self.owns_master = true;
        self.was_master = true;
        Ok(())
    }

    /// `DRM_IOCTL_DROP_MASTER` (`drivers/gpu/drm/drm_auth.c`,
    /// `drm_dropmaster_ioctl` and `drm_master_check_perm`).
    fn ioctl_drop_master(&mut self) -> Result<(), i64> {
        if !self.is_privileged && !self.was_master {
            return Err(EACCES);
        }
        if !self.is_master() {
            return Err(EINVAL);
        }
        let mut inner = self.device.lock().unwrap();
        inner.active_master = None;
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

        let has_virgl_3d = self.device.lock().unwrap().backend.features().has_virgl_3d;

        if has_virgl_3d {
            self.ensure_context()?;
        } else if depth > 1 || nr_samples > 1 || last_level > 1 || target != 2 || array_size > 1 {
            return Err(EINVAL);
        }

        let size = if req_size == 0 {
            PAGE_SIZE
        } else {
            page_align(u64::from(req_size)).ok_or(EINVAL)?
        };

        let params = ResourceCreateParams {
            ctx_id: if has_virgl_3d { self.ctx_id } else { None },
            target,
            format,
            bind,
            width,
            height,
            depth,
            array_size,
            last_level,
            nr_samples,
            flags,
            size,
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
        let cmd_size = read_u32(kbuf, 28);
        let cmd_ptr = read_u64(kbuf, 32);
        let blob_id = read_u64(kbuf, 40);

        let features = self.device.lock().unwrap().backend.features();

        if !features.has_resource_blob {
            return Err(EINVAL);
        }
        if (blob_flags & !VIRTGPU_BLOB_FLAG_USE_MASK) != 0 {
            return Err(EINVAL);
        }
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
            if !cmd_size.is_multiple_of(4) {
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

        if req_size == 0 {
            return Err(EINVAL);
        }
        let size = page_align(req_size).ok_or(EINVAL)?;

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
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_transfer_to_host_ioctl`).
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

        let obj = self.gem.get(handle).ok_or(ENOENT)?.clone();
        if obj.is_guest_only_blob() {
            return Err(EINVAL);
        }

        let has_virgl_3d = self.device.lock().unwrap().backend.features().has_virgl_3d;
        if has_virgl_3d {
            self.ensure_context()?;
            if !obj.is_host3d_blob() && (stride != 0 || layer_stride != 0) {
                return Err(EINVAL);
            }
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
    /// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_transfer_from_host_ioctl`).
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

        self.ensure_context()?;
        let obj = self.gem.get(handle).ok_or(ENOENT)?.clone();
        if obj.is_guest_only_blob() {
            return Err(EINVAL);
        }
        if !obj.is_host3d_blob() && (stride != 0 || layer_stride != 0) {
            return Err(EINVAL);
        }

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
        let mut inner = self.device.lock().unwrap();
        if self.owns_master
            && let (Some(mine), Some(active)) = (&self.master, &inner.active_master)
            && Arc::ptr_eq(mine, active)
        {
            inner.active_master = None;
        }
        if let Some(master) = &self.master {
            let mut m = master.lock().unwrap();
            m.authenticated_files.remove(&self.file_id);
            if self.magic != 0 {
                m.magic_map.remove(&self.magic);
            }
        }
        if let Some(ctx_id) = self.ctx_id {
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
