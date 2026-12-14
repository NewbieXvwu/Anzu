// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral virtio-gpu DRM device model for Android's minigbm, gfxstream
//! encoders and ranchu hwc3.

#![forbid(unsafe_code)]

pub mod backend;
pub mod fake;
pub mod file;
pub mod gem;
pub mod mem;

pub use backend::{
    Backend, BackendFeatures, CapsetInfo, ContextInitParams, MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN,
    MAX_RINGS,
};
pub use fake::FakeBackend;
pub use file::{
    DRIVER_DATE, DRIVER_DESC, DRIVER_MAJOR, DRIVER_MINOR, DRIVER_NAME, DRIVER_PATCHLEVEL,
    DrmDevice, DrmFile,
};
pub use gem::{GemObject, GemTable};
pub use mem::{NoMemory, TestMemory, UserMemory};

#[cfg(test)]
mod layout_tests {
    use core::mem::{offset_of, size_of};

    use anzu_abi::drm::{
        drm_gem_close, drm_get_cap, drm_version, drm_virtgpu_context_init,
        drm_virtgpu_context_set_param, drm_virtgpu_get_caps, drm_virtgpu_getparam,
    };

    #[test]
    fn arm64_ioctl_struct_layouts_match_encoders() {
        assert_eq!(size_of::<drm_version>(), 64);
        assert_eq!(offset_of!(drm_version, version_major), 0);
        assert_eq!(offset_of!(drm_version, version_minor), 4);
        assert_eq!(offset_of!(drm_version, version_patchlevel), 8);
        assert_eq!(offset_of!(drm_version, name_len), 16);
        assert_eq!(offset_of!(drm_version, name), 24);
        assert_eq!(offset_of!(drm_version, date_len), 32);
        assert_eq!(offset_of!(drm_version, date), 40);
        assert_eq!(offset_of!(drm_version, desc_len), 48);
        assert_eq!(offset_of!(drm_version, desc), 56);

        assert_eq!(size_of::<drm_get_cap>(), 16);
        assert_eq!(offset_of!(drm_get_cap, capability), 0);
        assert_eq!(offset_of!(drm_get_cap, value), 8);

        assert_eq!(size_of::<drm_gem_close>(), 8);
        assert_eq!(offset_of!(drm_gem_close, handle), 0);
        assert_eq!(offset_of!(drm_gem_close, pad), 4);

        assert_eq!(size_of::<drm_virtgpu_getparam>(), 16);
        assert_eq!(offset_of!(drm_virtgpu_getparam, param), 0);
        assert_eq!(offset_of!(drm_virtgpu_getparam, value), 8);

        assert_eq!(size_of::<drm_virtgpu_get_caps>(), 24);
        assert_eq!(offset_of!(drm_virtgpu_get_caps, cap_set_id), 0);
        assert_eq!(offset_of!(drm_virtgpu_get_caps, cap_set_ver), 4);
        assert_eq!(offset_of!(drm_virtgpu_get_caps, addr), 8);
        assert_eq!(offset_of!(drm_virtgpu_get_caps, size), 16);
        assert_eq!(offset_of!(drm_virtgpu_get_caps, pad), 20);

        assert_eq!(size_of::<drm_virtgpu_context_init>(), 16);
        assert_eq!(offset_of!(drm_virtgpu_context_init, num_params), 0);
        assert_eq!(offset_of!(drm_virtgpu_context_init, pad), 4);
        assert_eq!(offset_of!(drm_virtgpu_context_init, ctx_set_params), 8);

        assert_eq!(size_of::<drm_virtgpu_context_set_param>(), 16);
        assert_eq!(offset_of!(drm_virtgpu_context_set_param, param), 0);
        assert_eq!(offset_of!(drm_virtgpu_context_set_param, value), 8);
    }
}
