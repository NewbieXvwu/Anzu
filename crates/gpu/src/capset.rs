// SPDX-License-Identifier: GPL-3.0-or-later

//! Typed virtio-gpu capability sets (`VIRTGPU_GET_CAPS` and
//! `VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs`).
//!
//! Layouts and defaults follow:
//! - Linux v6.12 `include/uapi/linux/virtgpu_drm.h` and
//!   `drivers/gpu/drm/virtio/virtgpu_ioctl.c` (`virtio_gpu_get_caps_ioctl`)
//! - `google/gfxstream` revision `d047a57228332d995d36600792fa9ccc26cf8ae6`:
//!   `host/virtgpu_gfxstream_protocol.h`, `host/VirtioGpuFrontend.cpp`,
//!   `host/VirtioGpuFormatUtils.h` (Apache-2.0, reimplemented in Rust)
//! - `magma-gpu/rutabaga_gfx` revision `5b1daf876a5d5e9191f32ee4bd23215601f9d370`:
//!   `src/rutabaga_utils.rs`, `src/cross_domain/cross_domain_protocol.rs`,
//!   `src/cross_domain/component.rs`,
//!   `ffi/src/tests/virtgpu_cross_domain_protocol.h` (BSD-3-Clause,
//!   reimplemented in Rust)

use std::collections::BTreeMap;

use anzu_abi::drm::{
    VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, VIRTGPU_DRM_CAPSET_DRM, VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN,
    VIRTGPU_DRM_CAPSET_VENUS, VIRTGPU_DRM_CAPSET_VIRGL, VIRTGPU_DRM_CAPSET_VIRGL2,
};
use anzu_abi::errno::EINVAL;

use crate::backend::{CapsetInfo, MAX_CAPSET_ID};

/// `VIRTGPU_CAPSET_GFXSTREAM_MAGMA` (`google/gfxstream`
/// `host/virtgpu_gfxstream_protocol.h`, `rutabaga_gfx` `RUTABAGA_CAPSET_MAGMA`).
pub const VIRTGPU_CAPSET_GFXSTREAM_MAGMA: u32 = 7;

/// `VIRTGPU_CAPSET_GFXSTREAM_GLES` (`google/gfxstream`
/// `host/virtgpu_gfxstream_protocol.h`, `rutabaga_gfx` `RUTABAGA_CAPSET_GFXSTREAM_GLES`).
pub const VIRTGPU_CAPSET_GFXSTREAM_GLES: u32 = 8;

/// `VIRTGPU_CAPSET_GFXSTREAM_COMPOSER` (`google/gfxstream`
/// `host/virtgpu_gfxstream_protocol.h`, `rutabaga_gfx`
/// `RUTABAGA_CAPSET_GFXSTREAM_COMPOSER`).
pub const VIRTGPU_CAPSET_GFXSTREAM_COMPOSER: u32 = 9;

/// Default ASG ring size advertised by gfxstream (`VirtioGpuFrontend.cpp:611`).
pub const GFXSTREAM_DEFAULT_RING_SIZE: u32 = 12_288;

/// Default ASG buffer size advertised by gfxstream (`VirtioGpuFrontend.cpp:612`).
pub const GFXSTREAM_DEFAULT_BUFFER_SIZE: u32 = 1_048_576;

/// Default Linux guest page alignment advertised in `blobAlignment` (`4 KiB`).
pub const GFXSTREAM_DEFAULT_BLOB_ALIGNMENT: u32 = 4096;

/// Cross-domain channel types (`magma-gpu/rutabaga_gfx`
/// `src/cross_domain/cross_domain_protocol.rs`).
pub const CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND: u32 = 0x0001;
pub const CROSS_DOMAIN_CHANNEL_TYPE_CAMERA: u32 = 0x0002;
pub const CROSS_DOMAIN_CHANNEL_TYPE_PIPEWIRE: u32 = 0x0010;
pub const CROSS_DOMAIN_CHANNEL_TYPE_X11: u32 = 0x0011;
pub const CROSS_DOMAIN_CHANNEL_TYPE_DBUS_SESSION: u32 = 0x0012;
pub const CROSS_DOMAIN_CHANNEL_TYPE_DBUS_SYSTEM: u32 = 0x0013;

/// Virtio-gpu capability set identifiers.
///
/// Values 1–6 come from `crates/abi/src/drm.rs` (`VIRTGPU_DRM_CAPSET_*`);
/// values 7–9 are defined by gfxstream and `rutabaga_gfx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum CapsetId {
    Virgl = VIRTGPU_DRM_CAPSET_VIRGL,
    Virgl2 = VIRTGPU_DRM_CAPSET_VIRGL2,
    GfxstreamVulkan = VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN,
    Venus = VIRTGPU_DRM_CAPSET_VENUS,
    CrossDomain = VIRTGPU_DRM_CAPSET_CROSS_DOMAIN,
    Drm = VIRTGPU_DRM_CAPSET_DRM,
    GfxstreamMagma = VIRTGPU_CAPSET_GFXSTREAM_MAGMA,
    GfxstreamGles = VIRTGPU_CAPSET_GFXSTREAM_GLES,
    GfxstreamComposer = VIRTGPU_CAPSET_GFXSTREAM_COMPOSER,
}

impl CapsetId {
    /// Converts a raw UAPI capset identifier into a known [`CapsetId`].
    pub const fn from_u32(id: u32) -> Option<Self> {
        match id {
            VIRTGPU_DRM_CAPSET_VIRGL => Some(Self::Virgl),
            VIRTGPU_DRM_CAPSET_VIRGL2 => Some(Self::Virgl2),
            VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN => Some(Self::GfxstreamVulkan),
            VIRTGPU_DRM_CAPSET_VENUS => Some(Self::Venus),
            VIRTGPU_DRM_CAPSET_CROSS_DOMAIN => Some(Self::CrossDomain),
            VIRTGPU_DRM_CAPSET_DRM => Some(Self::Drm),
            VIRTGPU_CAPSET_GFXSTREAM_MAGMA => Some(Self::GfxstreamMagma),
            VIRTGPU_CAPSET_GFXSTREAM_GLES => Some(Self::GfxstreamGles),
            VIRTGPU_CAPSET_GFXSTREAM_COMPOSER => Some(Self::GfxstreamComposer),
            _ => None,
        }
    }

    /// Raw numeric identifier used in `VIRTGPU_GET_CAPS` and `CONTEXT_INIT`.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Bitmask entry for `VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs` (`1u64 << id`).
    pub const fn bit_mask(self) -> u64 {
        1u64 << (self as u32)
    }
}

/// Computes the `VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs` bitmask from a slice of
/// advertised [`CapsetInfo`] records, matching `virtio_gpu_getparam_ioctl`
/// (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
pub fn supported_capset_id_mask(capsets: &[CapsetInfo]) -> u64 {
    let mut mask = 0u64;
    for cap in capsets {
        if cap.id <= MAX_CAPSET_ID {
            mask |= 1u64 << cap.id;
        }
    }
    mask
}

/// Wire layout of `struct gfxstream::vulkanCapset` (`google/gfxstream`
/// `@ d047a57228332d995d36600792fa9ccc26cf8ae6`,
/// `host/virtgpu_gfxstream_protocol.h`, 104 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct GfxstreamVulkanCapset {
    pub protocol_version: u32,
    pub ring_size: u32,
    pub buffer_size: u32,
    pub color_buffer_memory_index: u32,
    pub deferred_mapping: u32,
    pub blob_alignment: u32,
    pub no_render_control_enc: u32,
    pub always_blob: u32,
    pub external_sync: u32,
    pub virgl_supported_formats: [u32; 16],
    pub vulkan_batched_descriptor_set_update: u32,
}

impl GfxstreamVulkanCapset {
    /// Serialized size in bytes (`26 * 4 = 104`).
    pub const SIZE: usize = 104;

    /// Sets or clears the support bit for a Gallium `virgl_formats` identifier
    /// in `virgl_supported_formats` (`host/VirtioGpuFormatUtils.h`,
    /// `set_virgl_format_supported`).
    pub fn set_virgl_format_supported(&mut self, virgl_format: u32, supported: bool) {
        let index = (virgl_format / 32) as usize;
        if index >= self.virgl_supported_formats.len() {
            return;
        }
        let bit = 1u32 << (virgl_format & 31);
        if supported {
            self.virgl_supported_formats[index] |= bit;
        } else {
            self.virgl_supported_formats[index] &= !bit;
        }
    }

    /// Returns whether `virgl_format` is marked supported in
    /// `virgl_supported_formats`.
    pub const fn is_virgl_format_supported(&self, virgl_format: u32) -> bool {
        let index = (virgl_format / 32) as usize;
        if index >= self.virgl_supported_formats.len() {
            return false;
        }
        let bit = 1u32 << (virgl_format & 31);
        (self.virgl_supported_formats[index] & bit) != 0
    }

    /// Encodes the capset to its 104-byte little-endian wire representation.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put_u32(&mut out, 0, self.protocol_version);
        put_u32(&mut out, 4, self.ring_size);
        put_u32(&mut out, 8, self.buffer_size);
        put_u32(&mut out, 12, self.color_buffer_memory_index);
        put_u32(&mut out, 16, self.deferred_mapping);
        put_u32(&mut out, 20, self.blob_alignment);
        put_u32(&mut out, 24, self.no_render_control_enc);
        put_u32(&mut out, 28, self.always_blob);
        put_u32(&mut out, 32, self.external_sync);
        for (i, &word) in self.virgl_supported_formats.iter().enumerate() {
            put_u32(&mut out, 36 + i * 4, word);
        }
        put_u32(&mut out, 100, self.vulkan_batched_descriptor_set_update);
        out
    }

    /// Decodes a 104-byte little-endian buffer into [`GfxstreamVulkanCapset`].
    ///
    /// Returns `None` if `bytes.len() < Self::SIZE`.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let mut virgl_supported_formats = [0u32; 16];
        for (i, slot) in virgl_supported_formats.iter_mut().enumerate() {
            *slot = get_u32(bytes, 36 + i * 4);
        }
        Some(Self {
            protocol_version: get_u32(bytes, 0),
            ring_size: get_u32(bytes, 4),
            buffer_size: get_u32(bytes, 8),
            color_buffer_memory_index: get_u32(bytes, 12),
            deferred_mapping: get_u32(bytes, 16),
            blob_alignment: get_u32(bytes, 20),
            no_render_control_enc: get_u32(bytes, 24),
            always_blob: get_u32(bytes, 28),
            external_sync: get_u32(bytes, 32),
            virgl_supported_formats,
            vulkan_batched_descriptor_set_update: get_u32(bytes, 100),
        })
    }
}

impl Default for GfxstreamVulkanCapset {
    /// Cuttlefish `gfxstream_guest_angle` host defaults (`VirtioGpuFrontend.cpp:604-681`).
    fn default() -> Self {
        let mut cap = Self {
            protocol_version: 1,
            ring_size: GFXSTREAM_DEFAULT_RING_SIZE,
            buffer_size: GFXSTREAM_DEFAULT_BUFFER_SIZE,
            color_buffer_memory_index: 0,
            deferred_mapping: 1,
            blob_alignment: GFXSTREAM_DEFAULT_BLOB_ALIGNMENT,
            no_render_control_enc: 1,
            always_blob: 1,
            external_sync: 1,
            virgl_supported_formats: [0u32; 16],
            vulkan_batched_descriptor_set_update: 1,
        };
        // Standard Android / Cuttlefish single-plane color and depth-stencil
        // `virgl_formats` advertised in `VirtioGpuFrontend.cpp:645-665`.
        const DEFAULT_FORMATS: &[u32] = &[
            1,   // VIRGL_FORMAT_B8G8R8A8_UNORM
            2,   // VIRGL_FORMAT_B8G8R8X8_UNORM
            7,   // VIRGL_FORMAT_B5G6R5_UNORM
            16,  // VIRGL_FORMAT_Z16_UNORM
            18,  // VIRGL_FORMAT_Z24_UNORM_S8_UINT
            19,  // VIRGL_FORMAT_Z24X8_UNORM
            28,  // VIRGL_FORMAT_Z32_FLOAT
            29,  // VIRGL_FORMAT_Z32_FLOAT_S8X24_UINT
            64,  // VIRGL_FORMAT_R8_UNORM
            65,  // VIRGL_FORMAT_R8G8_UNORM
            67,  // VIRGL_FORMAT_R8G8B8A8_UNORM
            68,  // VIRGL_FORMAT_R8G8B8X8_UNORM
            94,  // VIRGL_FORMAT_R16G16B16A16_FLOAT
            121, // VIRGL_FORMAT_R10G10B10A2_UNORM
        ];
        for &fmt in DEFAULT_FORMATS {
            cap.set_virgl_format_supported(fmt, true);
        }
        cap
    }
}

/// Wire layout of `struct gfxstream::composerCapset`, `glesCapset`, and
/// `magmaCapset` (`google/gfxstream` `@ d047a57228332d995d36600792fa9ccc26cf8ae6`,
/// `host/virtgpu_gfxstream_protocol.h`, 16 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct GfxstreamRingCapset {
    pub protocol_version: u32,
    pub ring_size: u32,
    pub buffer_size: u32,
    pub blob_alignment: u32,
}

impl GfxstreamRingCapset {
    /// Serialized size in bytes (`4 * 4 = 16`).
    pub const SIZE: usize = 16;

    /// Encodes the capset to its 16-byte little-endian wire representation.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put_u32(&mut out, 0, self.protocol_version);
        put_u32(&mut out, 4, self.ring_size);
        put_u32(&mut out, 8, self.buffer_size);
        put_u32(&mut out, 12, self.blob_alignment);
        out
    }

    /// Decodes a 16-byte little-endian buffer into [`GfxstreamRingCapset`].
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            protocol_version: get_u32(bytes, 0),
            ring_size: get_u32(bytes, 4),
            buffer_size: get_u32(bytes, 8),
            blob_alignment: get_u32(bytes, 12),
        })
    }
}

impl Default for GfxstreamRingCapset {
    /// Defaults matching `VirtioGpuFrontend.cpp:683-712`.
    fn default() -> Self {
        Self {
            protocol_version: 1,
            ring_size: GFXSTREAM_DEFAULT_RING_SIZE,
            buffer_size: GFXSTREAM_DEFAULT_BUFFER_SIZE,
            blob_alignment: GFXSTREAM_DEFAULT_BLOB_ALIGNMENT,
        }
    }
}

/// Wire layout of `struct CrossDomainCapabilities` (`magma-gpu/rutabaga_gfx`
/// `@ 5b1daf876a5d5e9191f32ee4bd23215601f9d370`,
/// `ffi/src/tests/virtgpu_cross_domain_protocol.h` and
/// `src/cross_domain/cross_domain_protocol.rs`, 20 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CrossDomainCapset {
    pub version: u32,
    pub supported_channels: u32,
    pub supports_dmabuf: u32,
    pub supports_external_gpu_memory: u32,
    pub use_shareable_ring_blob: u32,
}

impl CrossDomainCapset {
    /// Serialized size in bytes (`5 * 4 = 20`).
    pub const SIZE: usize = 20;

    /// Marks `channel_type` (e.g. [`CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND`]) as
    /// supported in `supported_channels` (`1 << channel_type`, matching
    /// `rutabaga_gfx/src/cross_domain/component.rs:86`).
    pub fn set_channel_supported(&mut self, channel_type: u32) {
        if channel_type < 32 {
            self.supported_channels |= 1u32 << channel_type;
        }
    }

    /// Encodes the capset to its 20-byte little-endian wire representation.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put_u32(&mut out, 0, self.version);
        put_u32(&mut out, 4, self.supported_channels);
        put_u32(&mut out, 8, self.supports_dmabuf);
        put_u32(&mut out, 12, self.supports_external_gpu_memory);
        put_u32(&mut out, 16, self.use_shareable_ring_blob);
        out
    }

    /// Decodes a 20-byte little-endian buffer into [`CrossDomainCapset`].
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            version: get_u32(bytes, 0),
            supported_channels: get_u32(bytes, 4),
            supports_dmabuf: get_u32(bytes, 8),
            supports_external_gpu_memory: get_u32(bytes, 12),
            use_shareable_ring_blob: get_u32(bytes, 16),
        })
    }
}

impl Default for CrossDomainCapset {
    /// Defaults matching `rutabaga_gfx/src/cross_domain/component.rs:82-103`:
    /// protocol version 1, dma-buf supported, no host compositor channels.
    fn default() -> Self {
        Self {
            version: 1,
            supported_channels: 0,
            supports_dmabuf: 1,
            supports_external_gpu_memory: 0,
            use_shareable_ring_blob: 0,
        }
    }
}

/// Typed or raw capset payload stored inside a [`CapsetList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapsetPayload {
    GfxstreamVulkan(GfxstreamVulkanCapset),
    GfxstreamComposer(GfxstreamRingCapset),
    GfxstreamGles(GfxstreamRingCapset),
    GfxstreamMagma(GfxstreamRingCapset),
    CrossDomain(CrossDomainCapset),
    Raw(Vec<u8>),
}

impl CapsetPayload {
    /// Wire size in bytes of this payload.
    pub fn byte_len(&self) -> u32 {
        match self {
            Self::GfxstreamVulkan(_) => GfxstreamVulkanCapset::SIZE as u32,
            Self::GfxstreamComposer(_) | Self::GfxstreamGles(_) | Self::GfxstreamMagma(_) => {
                GfxstreamRingCapset::SIZE as u32
            }
            Self::CrossDomain(_) => CrossDomainCapset::SIZE as u32,
            Self::Raw(bytes) => bytes.len() as u32,
        }
    }

    /// Encodes the payload to little-endian wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::GfxstreamVulkan(c) => c.encode().to_vec(),
            Self::GfxstreamComposer(c) | Self::GfxstreamGles(c) | Self::GfxstreamMagma(c) => {
                c.encode().to_vec()
            }
            Self::CrossDomain(c) => c.encode().to_vec(),
            Self::Raw(bytes) => bytes.clone(),
        }
    }
}

/// Single capset table shared by [`crate::FakeBackend`] and future backends
/// (such as the `rutabaga_gfx` backend in `#201`) so `GET_CAPS` and
/// `VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs` are derived from one source of truth.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapsetList {
    infos: Vec<CapsetInfo>,
    payloads: BTreeMap<(u32, u32), CapsetPayload>,
}

impl CapsetList {
    /// Creates an empty capset list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Default capset list for Cuttlefish's `gfxstream_guest_angle` mode:
    /// `GFXSTREAM_VULKAN`, `GFXSTREAM_COMPOSER`, and `CROSS_DOMAIN`.
    pub fn gfxstream_guest_angle_default() -> Self {
        let mut list = Self::new();
        list.insert_typed(
            CapsetId::GfxstreamVulkan,
            0,
            CapsetPayload::GfxstreamVulkan(GfxstreamVulkanCapset::default()),
        );
        list.insert_typed(
            CapsetId::GfxstreamComposer,
            0,
            CapsetPayload::GfxstreamComposer(GfxstreamRingCapset::default()),
        );
        list.insert_typed(
            CapsetId::CrossDomain,
            0,
            CapsetPayload::CrossDomain(CrossDomainCapset::default()),
        );
        list
    }

    /// Registers a typed capset at version 0 with `max_version` and exact wire
    /// `max_size`.
    pub fn insert_typed(&mut self, id: CapsetId, max_version: u32, payload: CapsetPayload) {
        let info = CapsetInfo {
            id: id.as_u32(),
            max_version,
            max_size: payload.byte_len(),
        };
        self.infos.retain(|c| c.id != info.id);
        self.infos.push(info);
        self.payloads.insert((info.id, 0), payload);
    }

    /// Registers an arbitrary [`CapsetInfo`] and raw byte payload for `version`.
    pub fn insert_raw(&mut self, info: CapsetInfo, version: u32, data: Vec<u8>) {
        self.infos.retain(|c| c.id != info.id);
        self.infos.push(info);
        self.payloads
            .insert((info.id, version), CapsetPayload::Raw(data));
    }

    /// Stores a version-specific payload override for `(capset_id, version)`.
    pub fn set_version_payload(&mut self, capset_id: u32, version: u32, payload: CapsetPayload) {
        self.payloads.insert((capset_id, version), payload);
    }

    /// Removes all advertised capsets.
    pub fn clear(&mut self) {
        self.infos.clear();
        self.payloads.clear();
    }

    /// Advertised capset descriptors.
    pub fn infos(&self) -> &[CapsetInfo] {
        &self.infos
    }

    /// Bitmask for `VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs`.
    pub fn supported_id_mask(&self) -> u64 {
        supported_capset_id_mask(&self.infos)
    }

    /// Encodes the payload for `(capset_id, version)`, falling back to version 0
    /// if `version <= info.max_version` and no version-specific override exists.
    pub fn get_bytes(&self, capset_id: u32, version: u32) -> Result<Vec<u8>, i64> {
        let info = self
            .infos
            .iter()
            .find(|c| c.id == capset_id && c.max_version >= version)
            .ok_or(EINVAL)?;
        if let Some(payload) = self.payloads.get(&(capset_id, version)) {
            return Ok(payload.encode());
        }
        if let Some(payload) = self.payloads.get(&(capset_id, 0)) {
            let mut bytes = payload.encode();
            bytes.resize(info.max_size as usize, 0);
            return Ok(bytes);
        }
        Err(EINVAL)
    }
}

fn put_u32(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn capset_id_values_match_uapi_and_gfxstream() {
        assert_eq!(CapsetId::Virgl.as_u32(), 1);
        assert_eq!(CapsetId::Virgl2.as_u32(), 2);
        assert_eq!(CapsetId::GfxstreamVulkan.as_u32(), 3);
        assert_eq!(CapsetId::Venus.as_u32(), 4);
        assert_eq!(CapsetId::CrossDomain.as_u32(), 5);
        assert_eq!(CapsetId::Drm.as_u32(), 6);
        assert_eq!(CapsetId::GfxstreamMagma.as_u32(), 7);
        assert_eq!(CapsetId::GfxstreamGles.as_u32(), 8);
        assert_eq!(CapsetId::GfxstreamComposer.as_u32(), 9);
        for id in 1..=9 {
            assert_eq!(CapsetId::from_u32(id).unwrap().as_u32(), id);
        }
        assert_eq!(CapsetId::from_u32(0), None);
        assert_eq!(CapsetId::from_u32(10), None);
    }

    #[test]
    fn c_struct_sizes_and_field_offsets_match_upstream_headers() {
        // `struct gfxstream::vulkanCapset` (`host/virtgpu_gfxstream_protocol.h`).
        assert_eq!(size_of::<GfxstreamVulkanCapset>(), 104);
        assert_eq!(GfxstreamVulkanCapset::SIZE, 104);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, protocol_version), 0);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, ring_size), 4);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, buffer_size), 8);
        assert_eq!(
            offset_of!(GfxstreamVulkanCapset, color_buffer_memory_index),
            12
        );
        assert_eq!(offset_of!(GfxstreamVulkanCapset, deferred_mapping), 16);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, blob_alignment), 20);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, no_render_control_enc), 24);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, always_blob), 28);
        assert_eq!(offset_of!(GfxstreamVulkanCapset, external_sync), 32);
        assert_eq!(
            offset_of!(GfxstreamVulkanCapset, virgl_supported_formats),
            36
        );
        assert_eq!(
            offset_of!(GfxstreamVulkanCapset, vulkan_batched_descriptor_set_update),
            100
        );

        // `struct gfxstream::{magmaCapset, glesCapset, composerCapset}`.
        assert_eq!(size_of::<GfxstreamRingCapset>(), 16);
        assert_eq!(GfxstreamRingCapset::SIZE, 16);
        assert_eq!(offset_of!(GfxstreamRingCapset, protocol_version), 0);
        assert_eq!(offset_of!(GfxstreamRingCapset, ring_size), 4);
        assert_eq!(offset_of!(GfxstreamRingCapset, buffer_size), 8);
        assert_eq!(offset_of!(GfxstreamRingCapset, blob_alignment), 12);

        // `struct CrossDomainCapabilities` (`virtgpu_cross_domain_protocol.h`).
        assert_eq!(size_of::<CrossDomainCapset>(), 20);
        assert_eq!(CrossDomainCapset::SIZE, 20);
        assert_eq!(offset_of!(CrossDomainCapset, version), 0);
        assert_eq!(offset_of!(CrossDomainCapset, supported_channels), 4);
        assert_eq!(offset_of!(CrossDomainCapset, supports_dmabuf), 8);
        assert_eq!(
            offset_of!(CrossDomainCapset, supports_external_gpu_memory),
            12
        );
        assert_eq!(offset_of!(CrossDomainCapset, use_shareable_ring_blob), 16);
    }

    #[test]
    fn encode_decode_round_trip_all_capsets() {
        let mut vk = GfxstreamVulkanCapset {
            color_buffer_memory_index: 2,
            ..GfxstreamVulkanCapset::default()
        };
        vk.set_virgl_format_supported(308, true);
        let bytes = vk.encode();
        assert_eq!(GfxstreamVulkanCapset::decode(&bytes), Some(vk));
        assert_eq!(GfxstreamVulkanCapset::decode(&bytes[..103]), None);
        assert!(vk.is_virgl_format_supported(308));
        assert!(!vk.is_virgl_format_supported(307));

        let ring = GfxstreamRingCapset {
            protocol_version: 2,
            ring_size: 24_576,
            buffer_size: 2_097_152,
            blob_alignment: 16_384,
        };
        let rbytes = ring.encode();
        assert_eq!(GfxstreamRingCapset::decode(&rbytes), Some(ring));
        assert_eq!(GfxstreamRingCapset::decode(&rbytes[..15]), None);

        let mut cd = CrossDomainCapset::default();
        cd.set_channel_supported(CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND);
        cd.supports_external_gpu_memory = 1;
        cd.use_shareable_ring_blob = 1;
        let cbytes = cd.encode();
        assert_eq!(CrossDomainCapset::decode(&cbytes), Some(cd));
        assert_eq!(CrossDomainCapset::decode(&cbytes[..19]), None);
        assert_eq!(
            cd.supported_channels,
            1 << CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND
        );
    }

    #[test]
    fn default_gfxstream_vulkan_capset_matches_golden_bytes() {
        let encoded = GfxstreamVulkanCapset::default().encode();
        // Little-endian wire bytes for Cuttlefish `gfxstream_guest_angle` defaults:
        //   0..4:    protocolVersion = 1
        //   4..8:    ringSize = 12288 (0x0000_3000)
        //   8..12:   bufferSize = 1048576 (0x0010_0000)
        //   12..16:  colorBufferMemoryIndex = 0
        //   16..20:  deferredMapping = 1
        //   20..24:  blobAlignment = 4096 (0x0000_1000)
        //   24..28:  noRenderControlEnc = 1
        //   28..32:  alwaysBlob = 1
        //   32..36:  externalSync = 1
        //   36..40:  virglSupportedFormats[0] = bits 1,2,7,16,18,19,28,29 = 0x300d_0086
        //   40..44:  virglSupportedFormats[1] = 0
        //   44..48:  virglSupportedFormats[2] = bits 64(0),65(1),67(3),68(4),94(30) = 0x4000_001b
        //   48..52:  virglSupportedFormats[3] = bit 121(25) = 0x0200_0000
        //   52..100: virglSupportedFormats[4..16] = 0
        //   100..104: vulkanBatchedDescriptorSetUpdate = 1
        #[rustfmt::skip]
        const GOLDEN: [u8; 104] = [
            0x01, 0x00, 0x00, 0x00, // protocolVersion = 1
            0x00, 0x30, 0x00, 0x00, // ringSize = 12288
            0x00, 0x00, 0x10, 0x00, // bufferSize = 1048576
            0x00, 0x00, 0x00, 0x00, // colorBufferMemoryIndex = 0
            0x01, 0x00, 0x00, 0x00, // deferredMapping = 1
            0x00, 0x10, 0x00, 0x00, // blobAlignment = 4096
            0x01, 0x00, 0x00, 0x00, // noRenderControlEnc = 1
            0x01, 0x00, 0x00, 0x00, // alwaysBlob = 1
            0x01, 0x00, 0x00, 0x00, // externalSync = 1
            0x86, 0x00, 0x0d, 0x30, // virglSupportedFormats[0] = 0x300d_0086
            0x00, 0x00, 0x00, 0x00, // virglSupportedFormats[1] = 0
            0x1b, 0x00, 0x00, 0x40, // virglSupportedFormats[2] = 0x4000_001b
            0x00, 0x00, 0x00, 0x02, // virglSupportedFormats[3] = 0x0200_0000
            0x00, 0x00, 0x00, 0x00, // [4]
            0x00, 0x00, 0x00, 0x00, // [5]
            0x00, 0x00, 0x00, 0x00, // [6]
            0x00, 0x00, 0x00, 0x00, // [7]
            0x00, 0x00, 0x00, 0x00, // [8]
            0x00, 0x00, 0x00, 0x00, // [9]
            0x00, 0x00, 0x00, 0x00, // [10]
            0x00, 0x00, 0x00, 0x00, // [11]
            0x00, 0x00, 0x00, 0x00, // [12]
            0x00, 0x00, 0x00, 0x00, // [13]
            0x00, 0x00, 0x00, 0x00, // [14]
            0x00, 0x00, 0x00, 0x00, // [15]
            0x01, 0x00, 0x00, 0x00, // vulkanBatchedDescriptorSetUpdate = 1
        ];
        assert_eq!(encoded, GOLDEN);
    }

    #[test]
    fn capset_list_mask_matches_advertised_entries() {
        let list = CapsetList::gfxstream_guest_angle_default();
        let expected_mask = CapsetId::GfxstreamVulkan.bit_mask()
            | CapsetId::GfxstreamComposer.bit_mask()
            | CapsetId::CrossDomain.bit_mask();
        assert_eq!(list.supported_id_mask(), expected_mask);
        assert_eq!(supported_capset_id_mask(list.infos()), expected_mask);
        assert_eq!(list.infos().len(), 3);
    }
}
