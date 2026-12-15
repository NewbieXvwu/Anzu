// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral virtio-gpu DRM device model for Android's minigbm, gfxstream
//! encoders and ranchu hwc3.

#![forbid(unsafe_code)]

pub mod backend;
pub mod fake;
pub mod file;
pub mod gem;
pub mod mem;
pub mod sync;

pub use backend::{
    Backend, BackendFeatures, BlobMapping, CapsetInfo, ContextInitParams, ExecBufferParams,
    MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN, MAX_RINGS, ResourceCreateBlobParams, ResourceCreateParams,
    TransferBox, TransferParams,
};
pub use fake::FakeBackend;
pub use file::{
    DRIVER_DATE, DRIVER_DESC, DRIVER_MAJOR, DRIVER_MINOR, DRIVER_NAME, DRIVER_PATCHLEVEL,
    DrmDevice, DrmFile,
};
pub use gem::{DmaBuf, GemObject, GemTable, ResourceKind};
pub use mem::{NoMemory, TestMemory, UserMemory};
pub use sync::{Fence, SYNC_POLLIN, SyncFile};

#[cfg(test)]
mod layout_tests {
    use core::mem::{offset_of, size_of};

    use anzu_abi::drm::{
        drm_gem_close, drm_get_cap, drm_mode_create_dumb, drm_mode_destroy_dumb, drm_mode_map_dumb,
        drm_prime_handle, drm_version, drm_virtgpu_3d_box, drm_virtgpu_3d_transfer_from_host,
        drm_virtgpu_3d_transfer_to_host, drm_virtgpu_3d_wait, drm_virtgpu_context_init,
        drm_virtgpu_context_set_param, drm_virtgpu_execbuffer, drm_virtgpu_get_caps,
        drm_virtgpu_getparam, drm_virtgpu_map, drm_virtgpu_resource_create,
        drm_virtgpu_resource_create_blob, drm_virtgpu_resource_info, sync_fence_info,
        sync_file_info, sync_merge_data, sync_set_deadline,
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

        assert_eq!(size_of::<drm_virtgpu_resource_create>(), 56);
        assert_eq!(offset_of!(drm_virtgpu_resource_create, bo_handle), 40);
        assert_eq!(offset_of!(drm_virtgpu_resource_create, res_handle), 44);
        assert_eq!(offset_of!(drm_virtgpu_resource_create, size), 48);

        assert_eq!(size_of::<drm_virtgpu_resource_create_blob>(), 48);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, bo_handle), 8);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, res_handle), 12);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, size), 16);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, cmd_size), 28);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, cmd), 32);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, blob_id), 40);

        assert_eq!(size_of::<drm_virtgpu_resource_info>(), 16);
        assert_eq!(offset_of!(drm_virtgpu_resource_info, res_handle), 4);
        assert_eq!(offset_of!(drm_virtgpu_resource_info, size), 8);
        assert_eq!(offset_of!(drm_virtgpu_resource_info, blob_mem), 12);

        assert_eq!(size_of::<drm_virtgpu_map>(), 16);
        assert_eq!(offset_of!(drm_virtgpu_map, offset), 0);
        assert_eq!(offset_of!(drm_virtgpu_map, handle), 8);

        assert_eq!(size_of::<drm_virtgpu_3d_box>(), 24);
        assert_eq!(size_of::<drm_virtgpu_3d_transfer_to_host>(), 44);
        assert_eq!(offset_of!(drm_virtgpu_3d_transfer_to_host, box_), 4);
        assert_eq!(offset_of!(drm_virtgpu_3d_transfer_to_host, level), 28);
        assert_eq!(offset_of!(drm_virtgpu_3d_transfer_to_host, offset), 32);
        assert_eq!(offset_of!(drm_virtgpu_3d_transfer_to_host, stride), 36);
        assert_eq!(
            offset_of!(drm_virtgpu_3d_transfer_to_host, layer_stride),
            40
        );
        assert_eq!(size_of::<drm_virtgpu_3d_transfer_from_host>(), 44);

        assert_eq!(size_of::<drm_mode_create_dumb>(), 32);
        assert_eq!(offset_of!(drm_mode_create_dumb, handle), 16);
        assert_eq!(offset_of!(drm_mode_create_dumb, pitch), 20);
        assert_eq!(offset_of!(drm_mode_create_dumb, size), 24);

        assert_eq!(size_of::<drm_mode_map_dumb>(), 16);
        assert_eq!(offset_of!(drm_mode_map_dumb, handle), 0);
        assert_eq!(offset_of!(drm_mode_map_dumb, offset), 8);

        assert_eq!(size_of::<drm_mode_destroy_dumb>(), 4);

        assert_eq!(size_of::<drm_prime_handle>(), 12);
        assert_eq!(offset_of!(drm_prime_handle, handle), 0);
        assert_eq!(offset_of!(drm_prime_handle, flags), 4);
        assert_eq!(offset_of!(drm_prime_handle, fd), 8);

        assert_eq!(size_of::<drm_virtgpu_execbuffer>(), 64);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, flags), 0);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, size), 4);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, command), 8);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, bo_handles), 16);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, num_bo_handles), 24);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, fence_fd), 28);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, ring_idx), 32);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, num_in_syncobjs), 40);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, num_out_syncobjs), 44);

        assert_eq!(size_of::<drm_virtgpu_3d_wait>(), 8);
        assert_eq!(offset_of!(drm_virtgpu_3d_wait, handle), 0);
        assert_eq!(offset_of!(drm_virtgpu_3d_wait, flags), 4);

        assert_eq!(size_of::<sync_merge_data>(), 48);
        assert_eq!(offset_of!(sync_merge_data, name), 0);
        assert_eq!(offset_of!(sync_merge_data, fd2), 32);
        assert_eq!(offset_of!(sync_merge_data, fence), 36);
        assert_eq!(offset_of!(sync_merge_data, flags), 40);
        assert_eq!(offset_of!(sync_merge_data, pad), 44);

        assert_eq!(size_of::<sync_file_info>(), 56);
        assert_eq!(offset_of!(sync_file_info, name), 0);
        assert_eq!(offset_of!(sync_file_info, status), 32);
        assert_eq!(offset_of!(sync_file_info, flags), 36);
        assert_eq!(offset_of!(sync_file_info, num_fences), 40);
        assert_eq!(offset_of!(sync_file_info, pad), 44);
        assert_eq!(offset_of!(sync_file_info, sync_fence_info), 48);

        assert_eq!(size_of::<sync_fence_info>(), 80);
        assert_eq!(offset_of!(sync_fence_info, obj_name), 0);
        assert_eq!(offset_of!(sync_fence_info, driver_name), 32);
        assert_eq!(offset_of!(sync_fence_info, status), 64);
        assert_eq!(offset_of!(sync_fence_info, flags), 68);
        assert_eq!(offset_of!(sync_fence_info, timestamp_ns), 72);

        assert_eq!(size_of::<sync_set_deadline>(), 16);
        assert_eq!(offset_of!(sync_set_deadline, deadline_ns), 0);
        assert_eq!(offset_of!(sync_set_deadline, pad), 8);
    }
}
