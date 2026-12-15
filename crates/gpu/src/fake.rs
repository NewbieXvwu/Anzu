// SPDX-License-Identifier: GPL-3.0-or-later

//! Fake [`Backend`] implementation for unit tests on Linux.

use std::collections::BTreeMap;

use anzu_abi::drm::{VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN};
use anzu_abi::errno::EINVAL;

use crate::backend::{Backend, BackendFeatures, CapsetInfo, ContextInitParams};

/// Configurable fake virtio-gpu backend that records context and resource
/// lifecycle calls for test assertions.
#[derive(Debug)]
pub struct FakeBackend {
    features: BackendFeatures,
    capsets: Vec<CapsetInfo>,
    capset_data: BTreeMap<(u32, u32), Vec<u8>>,
    created_contexts: Vec<ContextInitParams>,
    destroyed_contexts: Vec<u32>,
    destroyed_resources: Vec<u32>,
    fail_create_context: Option<i64>,
    fail_get_capset: Option<i64>,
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
            destroyed_resources: Vec::new(),
            fail_create_context: None,
            fail_get_capset: None,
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

    /// Contexts created via `VIRTGPU_CONTEXT_INIT`, in call order.
    pub fn created_contexts(&self) -> &[ContextInitParams] {
        &self.created_contexts
    }

    /// Context IDs destroyed on file close, in call order.
    pub fn destroyed_contexts(&self) -> &[u32] {
        &self.destroyed_contexts
    }

    /// Resource IDs destroyed when their last GEM handle closed, in call order.
    pub fn destroyed_resources(&self) -> &[u32] {
        &self.destroyed_resources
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

    fn destroy_resource(&mut self, resource_id: u32) {
        self.destroyed_resources.push(resource_id);
    }
}
