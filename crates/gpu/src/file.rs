// SPDX-License-Identifier: GPL-3.0-or-later

//! DRM device and per-open file descriptor model (`DrmDevice` and `DrmFile`).
//!
//! Ioctl dispatch and error semantics follow Linux's DRM core and `virtio_gpu`
//! driver:
//! - `drivers/gpu/drm/drm_ioctl.c`: `drm_ioctl`, `drm_version`, `drm_copy_field`,
//!   `drm_getcap`
//! - `drivers/gpu/drm/drm_gem.c`: `drm_gem_close_ioctl`, `drm_gem_handle_delete`
//! - `drivers/gpu/drm/virtio/virtgpu_drv.h`: driver identity and limits
//! - `drivers/gpu/drm/virtio/virtgpu_kms.c`: per-file `ctx_id` lifecycle
//! - `drivers/gpu/drm/virtio/virtgpu_ioctl.c`: `virtio_gpu_getparam_ioctl`,
//!   `virtio_gpu_get_caps_ioctl`, `virtio_gpu_context_init_ioctl`

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anzu_abi::drm::{
    DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_COMMAND_BASE, DRM_IOCTL_BASE, DRM_IOCTL_GEM_CLOSE,
    DRM_IOCTL_GET_CAP, DRM_IOCTL_VERSION, DRM_IOCTL_VIRTGPU_CONTEXT_INIT,
    DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_IOCTL_VIRTGPU_GETPARAM, DRM_PRIME_CAP_EXPORT,
    DRM_PRIME_CAP_IMPORT, DRM_VIRTGPU_CONTEXT_INIT, DRM_VIRTGPU_GET_CAPS, DRM_VIRTGPU_GETPARAM,
    VIRTGPU_CONTEXT_PARAM_CAPSET_ID, VIRTGPU_CONTEXT_PARAM_DEBUG_NAME,
    VIRTGPU_CONTEXT_PARAM_NUM_RINGS, VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK,
    VIRTGPU_PARAM_3D_FEATURES, VIRTGPU_PARAM_CAPSET_QUERY_FIX, VIRTGPU_PARAM_CONTEXT_INIT,
    VIRTGPU_PARAM_CROSS_DEVICE, VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME, VIRTGPU_PARAM_HOST_VISIBLE,
    VIRTGPU_PARAM_RESOURCE_BLOB, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs,
};
use anzu_abi::errno::{EEXIST, EINVAL, ENOSYS, ENOTTY, EOPNOTSUPP};

use crate::backend::{Backend, ContextInitParams, MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN, MAX_RINGS};
use crate::gem::{GemObject, GemTable};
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

struct DeviceInner<B: Backend> {
    backend: B,
    /// Active 1-based context IDs, matching `ctx_id_ida` in
    /// `drivers/gpu/drm/virtio/virtgpu_kms.c`.
    live_ctx_ids: BTreeSet<u32>,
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
}

/// Shared virtio-gpu DRM device owning one [`Backend`] instance.
///
/// Multiple [`DrmFile`] descriptors opened from the same `DrmDevice` share the
/// backend while keeping independent per-file GEM handle tables and renderer
/// contexts, matching how all guest processes share one renderer in Anzu.
pub struct DrmDevice<B: Backend> {
    inner: Arc<Mutex<DeviceInner<B>>>,
}

impl<B: Backend> Clone for DrmDevice<B> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<B: Backend> DrmDevice<B> {
    /// Creates a new DRM device backed by `backend`.
    pub fn new(backend: B) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DeviceInner {
                backend,
                live_ctx_ids: BTreeSet::new(),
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
pub struct DrmFile<B: Backend> {
    device: Arc<Mutex<DeviceInner<B>>>,
    ctx_id: Option<u32>,
    context: Option<ContextInitParams>,
    gem: GemTable,
}

impl<B: Backend> DrmFile<B> {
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
    /// has succeeded on this file.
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

    /// Dispatches a DRM or virtio-gpu `ioctl(2)` request.
    ///
    /// `arg` holds the ioctl argument bytes passed by userspace (sized to at
    /// least `_IOC_SIZE(request)` for requests that read or write data). Any
    /// indirect guest pointers embedded inside the ioctl structure are
    /// accessed through `mem`.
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
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GETPARAM => DRM_IOCTL_VIRTGPU_GETPARAM,
            n if n == DRM_COMMAND_BASE + DRM_VIRTGPU_GET_CAPS => DRM_IOCTL_VIRTGPU_GET_CAPS,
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
            DRM_IOCTL_VIRTGPU_GETPARAM => self.ioctl_virtgpu_getparam(&kbuf[..drv_size], mem),
            DRM_IOCTL_VIRTGPU_GET_CAPS => self.ioctl_virtgpu_get_caps(&kbuf[..drv_size], mem),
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

    /// `DRM_IOCTL_VERSION` (`drivers/gpu/drm/drm_ioctl.c`, `drm_version` and
    /// `drm_copy_field`; `drivers/gpu/drm/virtio/virtgpu_drv.h`).
    fn ioctl_version(
        &self,
        kbuf: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        // Layout of arm64 `struct drm_version` (64 bytes):
        //   0..4:   version_major (i32)
        //   4..8:   version_minor (i32)
        //   8..12:  version_patchlevel (i32)
        //   12..16: padding
        //   16..24: name_len (u64)
        //   24..32: name (u64 pointer)
        //   32..40: date_len (u64)
        //   40..48: date (u64 pointer)
        //   48..56: desc_len (u64)
        //   56..64: desc (u64 pointer)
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
        // Layout of `struct drm_get_cap` (16 bytes):
        //   0..8:  capability (u64)
        //   8..16: value (u64)
        let capability = read_u64(kbuf, 0);
        write_u64(kbuf, 8, 0);

        let features = self.device.lock().unwrap().backend.features();

        // Render-node-safe capabilities handled before the DRIVER_MODESET check.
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
        // Layout of `struct drm_gem_close` (8 bytes):
        //   0..4: handle (u32)
        //   4..8: pad (u32, ignored by Linux)
        let handle = read_u32(kbuf, 0);
        let obj = self.gem.close(handle)?;
        self.release_gem_object(obj);
        Ok(())
    }

    /// `DRM_IOCTL_VIRTGPU_GETPARAM` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`,
    /// `virtio_gpu_getparam_ioctl`).
    fn ioctl_virtgpu_getparam(
        &self,
        kbuf: &[u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        // Layout of `struct drm_virtgpu_getparam` (16 bytes):
        //   0..8:  param (u64)
        //   8..16: value (u64 user-space pointer to `int` / `i32`)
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
        // Layout of `struct drm_virtgpu_get_caps` (24 bytes):
        //   0..4:   cap_set_id (u32)
        //   4..8:   cap_set_ver (u32)
        //   8..16:  addr (u64 user-space pointer)
        //   16..20: size (u32)
        //   20..24: pad (u32)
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
        // Layout of `struct drm_virtgpu_context_init` (16 bytes):
        //   0..4:  num_params (u32)
        //   4..8:  pad (u32)
        //   8..16: ctx_set_params (u64 user-space pointer)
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
            // Layout of `struct drm_virtgpu_context_set_param` (16 bytes):
            //   0..8:  param (u64)
            //   8..16: value (u64)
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
        if let Ok(owned) = Arc::try_unwrap(obj) {
            self.device
                .lock()
                .unwrap()
                .backend
                .destroy_resource(owned.resource_id);
        }
    }
}

impl<B: Backend> Drop for DrmFile<B> {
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

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn write_i32(buf: &mut [u8], offset: usize, val: i32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}
