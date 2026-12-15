// SPDX-License-Identifier: GPL-3.0-or-later

//! Fake [`Backend`] implementation for unit tests on Linux.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use anzu_abi::drm::{VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN};
use anzu_abi::errno::{EINVAL, ENOENT};

use crate::backend::{
    Backend, BackendFeatures, BlobMapping, CapsetInfo, ContextInitParams, ExecBufferParams,
    ResourceCreateBlobParams, ResourceCreateParams, TransferParams,
};
use crate::sync::{Fence, SyncFile};

/// Global monotonic fence-timeline allocator so submissions from independent
/// `FakeBackend` / `DrmDevice` instances never share a `dma_fence.context`.
static NEXT_FENCE_CONTEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct FenceWork {
    out_fence: Arc<Fence>,
    in_fence: Option<SyncFile>,
    gpu_done: Arc<AtomicBool>,
    gpu_error: Arc<AtomicI32>,
}

fn signal_out_fence(fence: &Fence, error: i32) -> bool {
    if error != 0 {
        fence.signal_with_error(error)
    } else {
        fence.signal()
    }
}

impl FenceWork {
    fn complete(&self, error: i32) -> bool {
        self.gpu_error.store(error, Ordering::Release);
        let was_pending = !self.gpu_done.swap(true, Ordering::SeqCst);
        let deps_done = self.in_fence.as_ref().is_none_or(|in_f| in_f.is_signaled());
        if deps_done {
            signal_out_fence(&self.out_fence, error);
        }
        was_pending
    }
}

#[derive(Debug)]
struct FakeResource {
    size: usize,
    backing: Box<[u8]>,
    mapped: bool,
}

/// Configurable fake virtio-gpu backend that records context, resource, blob,
/// mapping, and transfer calls for test assertions.
#[derive(Debug)]
pub struct FakeBackend {
    features: BackendFeatures,
    capsets: Vec<CapsetInfo>,
    capset_data: BTreeMap<(u32, u32), Vec<u8>>,
    created_contexts: Vec<ContextInitParams>,
    destroyed_contexts: Vec<u32>,
    created_resources: Vec<(u32, ResourceCreateParams)>,
    created_blobs: Vec<(u32, ResourceCreateBlobParams)>,
    resources: BTreeMap<u32, FakeResource>,
    mapped_resources: Vec<u32>,
    unmapped_resources: Vec<u32>,
    transfers_to_host: Vec<TransferParams>,
    transfers_from_host: Vec<TransferParams>,
    submitted_execbuffers: Vec<ExecBufferParams>,
    fences: Vec<Arc<Fence>>,
    fence_works: Vec<FenceWork>,
    destroyed_resources: Vec<u32>,
    fail_create_context: Option<i64>,
    fail_get_capset: Option<i64>,
    fail_create_resource: Option<i64>,
    fail_create_blob: Option<i64>,
    fail_map_blob: Option<i64>,
    fail_execbuffer: Option<i64>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeBackend {
    /// Creates a fake backend with Android virtio-gpu/gfxstream defaults:
    /// 3D, blob resources, host-visible memory, context init, KMS, and two
    /// capsets (`GFXSTREAM_VULKAN` and `CROSS_DOMAIN`).
    pub fn new() -> Self {
        let mut backend = Self {
            features: BackendFeatures::default(),
            capsets: Vec::new(),
            capset_data: BTreeMap::new(),
            created_contexts: Vec::new(),
            destroyed_contexts: Vec::new(),
            created_resources: Vec::new(),
            created_blobs: Vec::new(),
            resources: BTreeMap::new(),
            mapped_resources: Vec::new(),
            unmapped_resources: Vec::new(),
            transfers_to_host: Vec::new(),
            transfers_from_host: Vec::new(),
            submitted_execbuffers: Vec::new(),
            fences: Vec::new(),
            fence_works: Vec::new(),
            destroyed_resources: Vec::new(),
            fail_create_context: None,
            fail_get_capset: None,
            fail_create_resource: None,
            fail_create_blob: None,
            fail_map_blob: None,
            fail_execbuffer: None,
        };
        backend.add_capset(
            CapsetInfo {
                id: VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN,
                max_version: 1,
                max_size: 16,
            },
            0,
            b"gfxstream-vk-v0!".to_vec(),
        );
        backend.set_capset_data(
            VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN,
            1,
            b"gfxstream-vk-v1!".to_vec(),
        );
        backend.add_capset(
            CapsetInfo {
                id: VIRTGPU_DRM_CAPSET_CROSS_DOMAIN,
                max_version: 0,
                max_size: 8,
            },
            0,
            b"crossdom".to_vec(),
        );
        backend
    }

    /// Replaces the device feature flags.
    pub fn with_features(mut self, features: BackendFeatures) -> Self {
        self.features = features;
        self
    }

    /// Mutable access to the device feature flags.
    pub fn features_mut(&mut self) -> &mut BackendFeatures {
        &mut self.features
    }

    /// Clears all advertised capsets (for testing `ENOSYS` on `GET_CAPS` and
    /// `capset_id_mask == 0`).
    pub fn without_capsets(mut self) -> Self {
        self.capsets.clear();
        self.capset_data.clear();
        self
    }

    /// Registers a capset and its payload for `version`.
    pub fn add_capset(&mut self, info: CapsetInfo, version: u32, data: Vec<u8>) {
        self.capsets.retain(|c| c.id != info.id);
        self.capsets.push(info);
        self.capset_data.insert((info.id, version), data);
    }

    /// Sets the payload returned for an existing `(capset_id, version)`.
    pub fn set_capset_data(&mut self, capset_id: u32, version: u32, data: Vec<u8>) {
        self.capset_data.insert((capset_id, version), data);
    }

    /// Forces `create_context` to fail with `errno`.
    pub fn set_fail_create_context(&mut self, errno: Option<i64>) {
        self.fail_create_context = errno;
    }

    /// Forces `get_capset` to fail with `errno`.
    pub fn set_fail_get_capset(&mut self, errno: Option<i64>) {
        self.fail_get_capset = errno;
    }

    /// Forces `create_resource` to fail with `errno`.
    pub fn set_fail_create_resource(&mut self, errno: Option<i64>) {
        self.fail_create_resource = errno;
    }

    /// Forces `create_blob` to fail with `errno`.
    pub fn set_fail_create_blob(&mut self, errno: Option<i64>) {
        self.fail_create_blob = errno;
    }

    /// Forces `map_blob` to fail with `errno`.
    pub fn set_fail_map_blob(&mut self, errno: Option<i64>) {
        self.fail_map_blob = errno;
    }

    /// Forces `execbuffer` to fail with `errno`.
    pub fn set_fail_execbuffer(&mut self, errno: Option<i64>) {
        self.fail_execbuffer = errno;
    }

    /// Contexts created via `VIRTGPU_CONTEXT_INIT` or implicit 3D ops, in order.
    pub fn created_contexts(&self) -> &[ContextInitParams] {
        &self.created_contexts
    }

    /// Context IDs destroyed on file close, in call order.
    pub fn destroyed_contexts(&self) -> &[u32] {
        &self.destroyed_contexts
    }

    /// Classic/dumb resources created, in call order.
    pub fn created_resources(&self) -> &[(u32, ResourceCreateParams)] {
        &self.created_resources
    }

    /// Blob resources created, in call order.
    pub fn created_blobs(&self) -> &[(u32, ResourceCreateBlobParams)] {
        &self.created_blobs
    }

    /// Resource IDs passed to `map_blob`, in call order.
    pub fn mapped_resources(&self) -> &[u32] {
        &self.mapped_resources
    }

    /// Resource IDs passed to `unmap_blob`, in call order.
    pub fn unmapped_resources(&self) -> &[u32] {
        &self.unmapped_resources
    }

    /// `TRANSFER_TO_HOST` calls recorded, in call order.
    pub fn transfers_to_host(&self) -> &[TransferParams] {
        &self.transfers_to_host
    }

    /// `TRANSFER_FROM_HOST` calls recorded, in call order.
    pub fn transfers_from_host(&self) -> &[TransferParams] {
        &self.transfers_from_host
    }

    /// Resource IDs destroyed when their last handle and last `DmaBuf` closed.
    pub fn destroyed_resources(&self) -> &[u32] {
        &self.destroyed_resources
    }

    /// `VIRTGPU_EXECBUFFER` submissions recorded, in call order.
    pub fn submitted_execbuffers(&self) -> &[ExecBufferParams] {
        &self.submitted_execbuffers
    }

    /// Fences created for `VIRTGPU_EXECBUFFER` submissions, in call order.
    pub fn fences(&self) -> &[Arc<Fence>] {
        &self.fences
    }

    /// Returns the most recently created submission fence, if any.
    pub fn last_fence(&self) -> Option<Arc<Fence>> {
        self.fences.last().cloned()
    }

    /// Marks the `index`-th recorded submission's GPU work complete without
    /// error. Its output fence (and attached BOs) actually signal once any
    /// `in_fence` dependency has also signalled.
    pub fn signal_fence(&self, index: usize) -> bool {
        self.fence_works
            .get(index)
            .is_some_and(|work| work.complete(0))
    }

    /// Marks the `index`-th recorded submission's GPU work complete with an
    /// error status. Its output fence signals once any `in_fence` dependency
    /// has also signalled.
    pub fn signal_fence_with_error(&self, index: usize, errno: i32) -> bool {
        let neg = if errno > 0 { -errno } else { errno };
        self.fence_works
            .get(index)
            .is_some_and(|work| work.complete(neg))
    }

    /// Marks every recorded submission's GPU work complete without error.
    pub fn signal_all_fences(&self) {
        for work in &self.fence_works {
            work.complete(0);
        }
    }

    /// Whether `resource_id` is currently live in the backend.
    pub fn has_resource(&self, resource_id: u32) -> bool {
        self.resources.contains_key(&resource_id)
    }
}

impl Backend for FakeBackend {
    fn features(&self) -> BackendFeatures {
        self.features
    }

    fn capsets(&self) -> &[CapsetInfo] {
        &self.capsets
    }

    fn get_capset(&self, capset_id: u32, version: u32) -> Result<Vec<u8>, i64> {
        if let Some(err) = self.fail_get_capset {
            return Err(err);
        }
        if let Some(data) = self.capset_data.get(&(capset_id, version)) {
            return Ok(data.clone());
        }
        let info = self
            .capsets
            .iter()
            .find(|c| c.id == capset_id && version <= c.max_version)
            .ok_or(EINVAL)?;
        Ok(vec![0u8; info.max_size as usize])
    }

    fn create_context(&mut self, params: &ContextInitParams) -> Result<(), i64> {
        if let Some(err) = self.fail_create_context {
            return Err(err);
        }
        self.created_contexts.push(params.clone());
        Ok(())
    }

    fn destroy_context(&mut self, ctx_id: u32) {
        self.destroyed_contexts.push(ctx_id);
    }

    fn create_resource(
        &mut self,
        resource_id: u32,
        params: &ResourceCreateParams,
    ) -> Result<(), i64> {
        if let Some(err) = self.fail_create_resource {
            return Err(err);
        }
        let size = usize::try_from(params.size).map_err(|_| EINVAL)?;
        let backing = vec![0u8; size].into_boxed_slice();
        self.resources.insert(
            resource_id,
            FakeResource {
                size,
                backing,
                mapped: false,
            },
        );
        self.created_resources.push((resource_id, params.clone()));
        Ok(())
    }

    fn create_blob(
        &mut self,
        resource_id: u32,
        params: &ResourceCreateBlobParams,
    ) -> Result<(), i64> {
        if let Some(err) = self.fail_create_blob {
            return Err(err);
        }
        let size = usize::try_from(params.size).map_err(|_| EINVAL)?;
        let backing = vec![0u8; size].into_boxed_slice();
        self.resources.insert(
            resource_id,
            FakeResource {
                size,
                backing,
                mapped: false,
            },
        );
        self.created_blobs.push((resource_id, params.clone()));
        Ok(())
    }

    fn map_blob(&mut self, resource_id: u32) -> Result<BlobMapping, i64> {
        if let Some(err) = self.fail_map_blob {
            return Err(err);
        }
        let res = self.resources.get_mut(&resource_id).ok_or(ENOENT)?;
        res.mapped = true;
        self.mapped_resources.push(resource_id);
        Ok(BlobMapping {
            addr: res.backing.as_ptr() as usize,
            size: res.size,
        })
    }

    fn unmap_blob(&mut self, resource_id: u32) {
        if let Some(res) = self.resources.get_mut(&resource_id)
            && res.mapped
        {
            res.mapped = false;
            self.unmapped_resources.push(resource_id);
        }
    }

    fn transfer_to_host(&mut self, params: &TransferParams) -> Result<(), i64> {
        if !self.resources.contains_key(&params.resource_id) {
            return Err(ENOENT);
        }
        self.transfers_to_host.push(*params);
        Ok(())
    }

    fn transfer_from_host(&mut self, params: &TransferParams) -> Result<(), i64> {
        if !self.resources.contains_key(&params.resource_id) {
            return Err(ENOENT);
        }
        self.transfers_from_host.push(*params);
        Ok(())
    }

    fn execbuffer(&mut self, params: &ExecBufferParams) -> Result<Arc<Fence>, i64> {
        if let Some(err) = self.fail_execbuffer {
            return Err(err);
        }
        let ctx = NEXT_FENCE_CONTEXT.fetch_add(1, Ordering::Relaxed);
        let obj_name = format!("ctx{}-ring{}", params.ctx_id, params.ring_idx);
        let fence = Fence::new("virtio_gpu", obj_name, ctx, 1);
        let gpu_done = Arc::new(AtomicBool::new(false));
        let gpu_error = Arc::new(AtomicI32::new(0));
        if let Some(in_fence) = &params.in_fence {
            let out_c = Arc::clone(&fence);
            let done_c = Arc::clone(&gpu_done);
            let err_c = Arc::clone(&gpu_error);
            in_fence.on_signal(move || {
                if done_c.load(Ordering::SeqCst) {
                    signal_out_fence(&out_c, err_c.load(Ordering::Acquire));
                }
            });
        }
        self.submitted_execbuffers.push(params.clone());
        self.fences.push(Arc::clone(&fence));
        self.fence_works.push(FenceWork {
            out_fence: Arc::clone(&fence),
            in_fence: params.in_fence.clone(),
            gpu_done,
            gpu_error,
        });
        Ok(fence)
    }

    fn destroy_resource(&mut self, resource_id: u32) {
        if let Some(res) = self.resources.remove(&resource_id)
            && res.mapped
        {
            self.unmapped_resources.push(resource_id);
        }
        self.destroyed_resources.push(resource_id);
    }
}
