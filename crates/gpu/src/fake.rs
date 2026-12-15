// SPDX-License-Identifier: GPL-3.0-or-later

//! Fake [`Backend`] implementation for unit tests on Linux.

use std::collections::BTreeMap;

use anzu_abi::errno::{EINVAL, ENOENT};

use crate::backend::{
    Backend, BackendFeatures, BlobMapping, CapsetInfo, ContextInitParams, ResourceCreateBlobParams,
    ResourceCreateParams, TransferParams,
};
use crate::capset::{CapsetId, CapsetList, CapsetPayload};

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
    capsets: CapsetList,
    created_contexts: Vec<ContextInitParams>,
    destroyed_contexts: Vec<u32>,
    created_resources: Vec<(u32, ResourceCreateParams)>,
    created_blobs: Vec<(u32, ResourceCreateBlobParams)>,
    resources: BTreeMap<u32, FakeResource>,
    mapped_resources: Vec<u32>,
    unmapped_resources: Vec<u32>,
    transfers_to_host: Vec<TransferParams>,
    transfers_from_host: Vec<TransferParams>,
    destroyed_resources: Vec<u32>,
    fail_create_context: Option<i64>,
    fail_get_capset: Option<i64>,
    fail_create_resource: Option<i64>,
    fail_create_blob: Option<i64>,
    fail_map_blob: Option<i64>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeBackend {
    /// Creates a fake backend with Android virtio-gpu/gfxstream defaults:
    /// 3D, blob resources, host-visible memory, context init, KMS, and the
    /// Cuttlefish `gfxstream_guest_angle` typed capset list
    /// (`GFXSTREAM_VULKAN`, `GFXSTREAM_COMPOSER`, and `CROSS_DOMAIN`).
    pub fn new() -> Self {
        Self {
            features: BackendFeatures::default(),
            capsets: CapsetList::gfxstream_guest_angle_default(),
            created_contexts: Vec::new(),
            destroyed_contexts: Vec::new(),
            created_resources: Vec::new(),
            created_blobs: Vec::new(),
            resources: BTreeMap::new(),
            mapped_resources: Vec::new(),
            unmapped_resources: Vec::new(),
            transfers_to_host: Vec::new(),
            transfers_from_host: Vec::new(),
            destroyed_resources: Vec::new(),
            fail_create_context: None,
            fail_get_capset: None,
            fail_create_resource: None,
            fail_create_blob: None,
            fail_map_blob: None,
        }
    }

    /// Replaces the advertised [`CapsetList`].
    pub fn with_capsets(mut self, capsets: CapsetList) -> Self {
        self.capsets = capsets;
        self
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
        self
    }

    /// Registers a typed capset in this backend'''s [`CapsetList`].
    pub fn add_typed_capset(&mut self, id: CapsetId, max_version: u32, payload: CapsetPayload) {
        self.capsets.insert_typed(id, max_version, payload);
    }

    /// Registers a capset and its raw byte payload for `version`.
    pub fn add_capset(&mut self, info: CapsetInfo, version: u32, data: Vec<u8>) {
        self.capsets.insert_raw(info, version, data);
    }

    /// Sets the raw byte payload returned for an existing `(capset_id, version)`.
    pub fn set_capset_data(&mut self, capset_id: u32, version: u32, data: Vec<u8>) {
        self.capsets
            .set_version_payload(capset_id, version, CapsetPayload::Raw(data));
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
        self.capsets.infos()
    }

    fn capset_id_mask(&self) -> u64 {
        self.capsets.supported_id_mask()
    }

    fn get_capset(&self, capset_id: u32, version: u32) -> Result<Vec<u8>, i64> {
        if let Some(err) = self.fail_get_capset {
            return Err(err);
        }
        self.capsets.get_bytes(capset_id, version)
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

    fn destroy_resource(&mut self, resource_id: u32) {
        if let Some(res) = self.resources.remove(&resource_id)
            && res.mapped
        {
            self.unmapped_resources.push(resource_id);
        }
        self.destroyed_resources.push(resource_id);
    }
}
