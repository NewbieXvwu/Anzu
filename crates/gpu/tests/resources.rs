// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for #198: `VIRTGPU_RESOURCE_CREATE`, `RESOURCE_CREATE_BLOB`,
//! `RESOURCE_INFO`, `MAP` + `map_offset`, `TRANSFER_TO_HOST`,
//! `TRANSFER_FROM_HOST`, dumb buffers (`MODE_CREATE_DUMB`, `MODE_MAP_DUMB`,
//! `MODE_DESTROY_DUMB`), and PRIME (`PRIME_HANDLE_TO_FD`, `PRIME_FD_TO_HANDLE`,
//! `DmaBuf` double-import and lifetime rules).

use std::sync::Arc;

use anzu_abi::drm::{
    DRM_CLOEXEC, DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_GEM_FLINK, DRM_IOCTL_GEM_OPEN,
    DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_MAP_DUMB,
    DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_VIRTGPU_MAP,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
    DRM_IOCTL_VIRTGPU_RESOURCE_INFO, DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
    DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, DRM_RDWR, VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
    VIRTGPU_BLOB_FLAG_USE_MAPPABLE, VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_GUEST,
    VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_MEM_HOST3D_GUEST,
};
use anzu_abi::errno::{EBADF, EFAULT, EINVAL, ENOENT, ENOSYS};
use anzu_gpu::{
    BackendFeatures, DrmDevice, DrmFile, FakeBackend, NoMemory, TestMemory, TransferBox,
};

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn encode_resource_create(width: u32, height: u32, size: u32) -> [u8; 56] {
    let mut b = [0u8; 56];
    put_u32(&mut b, 0, 2); // target = PIPE_TEXTURE_2D
    put_u32(&mut b, 4, 1); // format
    put_u32(&mut b, 12, width);
    put_u32(&mut b, 16, height);
    put_u32(&mut b, 20, 1); // depth
    put_u32(&mut b, 24, 1); // array_size
    put_u32(&mut b, 48, size);
    b
}

fn encode_blob_create(
    blob_mem: u32,
    blob_flags: u32,
    size: u64,
    cmd_size: u32,
    cmd_ptr: u64,
    blob_id: u64,
) -> [u8; 48] {
    let mut b = [0u8; 48];
    put_u32(&mut b, 0, blob_mem);
    put_u32(&mut b, 4, blob_flags);
    put_u64(&mut b, 16, size);
    put_u32(&mut b, 28, cmd_size);
    put_u64(&mut b, 32, cmd_ptr);
    put_u64(&mut b, 40, blob_id);
    b
}

fn encode_resource_info(handle: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    put_u32(&mut b, 0, handle);
    b
}

fn encode_virtgpu_map(handle: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    put_u32(&mut b, 8, handle);
    b
}

fn encode_transfer(
    handle: u32,
    box_: TransferBox,
    level: u32,
    offset: u32,
    stride: u32,
    layer_stride: u32,
) -> [u8; 44] {
    let mut b = [0u8; 44];
    put_u32(&mut b, 0, handle);
    put_u32(&mut b, 4, box_.x);
    put_u32(&mut b, 8, box_.y);
    put_u32(&mut b, 12, box_.z);
    put_u32(&mut b, 16, box_.w);
    put_u32(&mut b, 20, box_.h);
    put_u32(&mut b, 24, box_.d);
    put_u32(&mut b, 28, level);
    put_u32(&mut b, 32, offset);
    put_u32(&mut b, 36, stride);
    put_u32(&mut b, 40, layer_stride);
    b
}

fn encode_create_dumb(width: u32, height: u32, bpp: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    put_u32(&mut b, 0, height);
    put_u32(&mut b, 4, width);
    put_u32(&mut b, 8, bpp);
    b
}

fn encode_map_dumb(handle: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    put_u32(&mut b, 0, handle);
    b
}

fn encode_destroy_dumb(handle: u32) -> [u8; 4] {
    handle.to_le_bytes()
}

fn encode_gem_close(handle: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    put_u32(&mut b, 0, handle);
    b
}

fn encode_prime(handle: u32, flags: u32, fd: i32) -> [u8; 12] {
    let mut b = [0u8; 12];
    put_u32(&mut b, 0, handle);
    put_u32(&mut b, 4, flags);
    put_i32(&mut b, 8, fd);
    b
}

#[test]
fn resource_create_info_map_and_2d_validation() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();

    // Size 0 rounds up to one 4 KiB page (`virtgpu_ioctl.c`).
    let mut rc = encode_resource_create(64, 64, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut rc, &mut NoMemory)
        .unwrap();
    let handle = get_u32(&rc, 40);
    let res_id = get_u32(&rc, 44);
    assert_eq!(handle, 1);
    assert_eq!(res_id, 1);
    // Implicit 3D context creation happened.
    assert!(file.context().is_some());

    // RESOURCE_INFO returns res_handle, rounded size, and blob_mem == 0 for classic resources.
    let mut info = encode_resource_info(handle);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u32(&info, 4), res_id);
    assert_eq!(get_u32(&info, 8), 4096);
    assert_eq!(get_u32(&info, 12), 0);

    // Bad handle -> ENOENT (`virtio_gpu_resource_info_ioctl`).
    let mut bad_info = encode_resource_info(999);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
            &mut bad_info,
            &mut NoMemory
        ),
        Err(ENOENT)
    );

    // MAP returns a page-aligned fake mmap offset; map_offset calls backend.map_blob.
    let mut map_arg = encode_virtgpu_map(handle);
    file.ioctl(DRM_IOCTL_VIRTGPU_MAP, &mut map_arg, &mut NoMemory)
        .unwrap();
    let offset = get_u64(&map_arg, 0);
    assert_ne!(offset, 0);
    assert_eq!(offset % 4096, 0);
    let mapping = file.map_offset(offset).unwrap();
    assert_ne!(mapping.addr, 0);
    assert_eq!(mapping.size, 4096);
    assert_eq!(
        device.with_backend(|b| b.mapped_resources().to_vec()),
        vec![res_id]
    );

    // MAP with bad handle -> ENOENT; map_offset with bad offset -> ENOENT.
    let mut bad_map = encode_virtgpu_map(42);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_MAP, &mut bad_map, &mut NoMemory),
        Err(ENOENT)
    );
    assert_eq!(file.map_offset(0xdead_0000), Err(ENOENT));

    // Without 3D, 3D-only parameters on RESOURCE_CREATE fail with EINVAL.
    let mut file_2d = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    let mut bad_2d = encode_resource_create(16, 16, 1024);
    put_u32(&mut bad_2d, 20, 2); // depth > 1
    assert_eq!(
        file_2d.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE,
            &mut bad_2d,
            &mut NoMemory
        ),
        Err(EINVAL)
    );
    let mut bad_target = encode_resource_create(16, 16, 1024);
    put_u32(&mut bad_target, 0, 1); // target != 2
    assert_eq!(
        file_2d.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE,
            &mut bad_target,
            &mut NoMemory
        ),
        Err(EINVAL)
    );
    let mut ok_2d = encode_resource_create(16, 16, 1024);
    file_2d
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut ok_2d, &mut NoMemory)
        .unwrap();
}

#[test]
fn resource_create_blob_modes_flags_and_unsupported_context_features() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    // 1. GUEST blob (mappable + shareable, blob_id=0, cmd_size=0).
    let mut guest = encode_blob_create(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        5000,
        0,
        0,
        0,
    );
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut guest, &mut mem)
        .unwrap();
    let h_guest = get_u32(&guest, 8);
    let r_guest = get_u32(&guest, 12);
    let mut info = encode_resource_info(h_guest);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info, &mut mem)
        .unwrap();
    assert_eq!(get_u32(&info, 4), r_guest);
    assert_eq!(get_u32(&info, 8), 8192); // page aligned
    assert_eq!(get_u32(&info, 12), VIRTGPU_BLOB_MEM_GUEST);

    // 2. HOST3D blob with inline dword-aligned command buffer.
    let cmd_bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let cmd_addr = mem.alloc_bytes(&cmd_bytes);
    let mut host3d = encode_blob_create(
        VIRTGPU_BLOB_MEM_HOST3D,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        4096,
        cmd_bytes.len() as u32,
        cmd_addr,
        77,
    );
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut host3d,
        &mut mem,
    )
    .unwrap();
    let h_host3d = get_u32(&host3d, 8);
    let mut map_arg = encode_virtgpu_map(h_host3d);
    file.ioctl(DRM_IOCTL_VIRTGPU_MAP, &mut map_arg, &mut mem)
        .unwrap();
    let m = file.map_offset(get_u64(&map_arg, 0)).unwrap();
    assert_eq!(m.size, 4096);
    assert_eq!(
        device.with_backend(|b| b.created_blobs()[1].1.cmd.clone()),
        Some(cmd_bytes.to_vec())
    );

    // 3. HOST3D_GUEST blob.
    let mut h3dg = encode_blob_create(
        VIRTGPU_BLOB_MEM_HOST3D_GUEST,
        VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        4096,
        0,
        0,
        88,
    );
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut h3dg, &mut mem)
        .unwrap();
    let h_h3dg = get_u32(&h3dg, 8);
    let mut info = encode_resource_info(h_h3dg);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info, &mut mem)
        .unwrap();
    assert_eq!(get_u32(&info, 12), VIRTGPU_BLOB_MEM_HOST3D_GUEST);

    // 4. Non-mappable HOST3D blob fails on map_offset (`virtgpu_vram.c`).
    let mut unmappable = encode_blob_create(
        VIRTGPU_BLOB_MEM_HOST3D,
        VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        4096,
        0,
        0,
        99,
    );
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut unmappable,
        &mut mem,
    )
    .unwrap();
    let mut map_arg = encode_virtgpu_map(get_u32(&unmappable, 8));
    file.ioctl(DRM_IOCTL_VIRTGPU_MAP, &mut map_arg, &mut mem)
        .unwrap();
    assert_eq!(file.map_offset(get_u64(&map_arg, 0)), Err(EINVAL));

    // 5. Validation errors:
    // - Unknown blob_flags bit -> EINVAL
    let mut bad = encode_blob_create(VIRTGPU_BLOB_MEM_GUEST, 1 << 10, 4096, 0, 0, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut bad, &mut mem),
        Err(EINVAL)
    );
    // - CROSS_DEVICE flag when backend doesn't support it -> EINVAL
    let mut bad_xdev = encode_blob_create(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
        4096,
        0,
        0,
        0,
    );
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut bad_xdev,
            &mut mem
        ),
        Err(EINVAL)
    );
    // - GUEST blob with nonzero blob_id or cmd_size -> EINVAL
    let mut bad_guest = encode_blob_create(VIRTGPU_BLOB_MEM_GUEST, 0, 4096, 0, 0, 1);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut bad_guest,
            &mut mem
        ),
        Err(EINVAL)
    );
    // - HOST3D blob with unaligned cmd_size -> EINVAL
    let mut bad_cmd_align = encode_blob_create(VIRTGPU_BLOB_MEM_HOST3D, 0, 4096, 3, cmd_addr, 1);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut bad_cmd_align,
            &mut mem
        ),
        Err(EINVAL)
    );
    // - Bad cmd pointer -> EFAULT
    let mut bad_cmd_ptr = encode_blob_create(VIRTGPU_BLOB_MEM_HOST3D, 0, 4096, 4, 0, 1);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut bad_cmd_ptr,
            &mut mem
        ),
        Err(EFAULT)
    );
    // - Invalid blob_mem -> EINVAL
    let mut bad_mem = encode_blob_create(99, 0, 4096, 0, 0, 0);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut bad_mem,
            &mut mem
        ),
        Err(EINVAL)
    );

    // 6. Feature-gated blob errors:
    // - has_resource_blob == false -> EINVAL
    let mut no_blob = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_resource_blob: false,
        ..BackendFeatures::default()
    }));
    let mut req = encode_blob_create(VIRTGPU_BLOB_MEM_GUEST, 0, 4096, 0, 0, 0);
    assert_eq!(
        no_blob.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut req, &mut mem),
        Err(EINVAL)
    );
    // - has_virgl_3d == false rejects HOST3D / HOST3D_GUEST -> EINVAL
    let mut no_3d = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    let mut req_h3d = encode_blob_create(VIRTGPU_BLOB_MEM_HOST3D, 0, 4096, 0, 0, 1);
    assert_eq!(
        no_3d.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut req_h3d,
            &mut mem
        ),
        Err(EINVAL)
    );
    // - has_host_visible == false rejects mappable HOST3D -> EINVAL
    let mut no_hv = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_host_visible: false,
        ..BackendFeatures::default()
    }));
    let mut req_map_h3d = encode_blob_create(
        VIRTGPU_BLOB_MEM_HOST3D,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
        4096,
        0,
        0,
        1,
    );
    assert_eq!(
        no_hv.ioctl(
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
            &mut req_map_h3d,
            &mut mem
        ),
        Err(EINVAL)
    );
}

#[test]
fn transfers_to_and_from_host_and_error_rules() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    let mut rc = encode_resource_create(32, 32, 4096);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut rc, &mut mem)
        .unwrap();
    let h_classic = get_u32(&rc, 40);
    let r_classic = get_u32(&rc, 44);

    let mut guest_blob = encode_blob_create(VIRTGPU_BLOB_MEM_GUEST, 0, 4096, 0, 0, 0);
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut guest_blob,
        &mut mem,
    )
    .unwrap();
    let h_guest = get_u32(&guest_blob, 8);

    let mut h3dg = encode_blob_create(VIRTGPU_BLOB_MEM_HOST3D_GUEST, 0, 4096, 0, 0, 5);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut h3dg, &mut mem)
        .unwrap();
    let h_h3dg = get_u32(&h3dg, 8);
    let r_h3dg = get_u32(&h3dg, 12);

    let bx = TransferBox {
        x: 0,
        y: 0,
        z: 0,
        w: 32,
        h: 32,
        d: 1,
    };

    // Valid transfers on classic resource (stride/layer_stride must be 0).
    let mut to = encode_transfer(h_classic, bx, 0, 0, 0, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut to, &mut mem)
        .unwrap();
    let mut from = encode_transfer(h_classic, bx, 0, 0, 0, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, &mut from, &mut mem)
        .unwrap();
    assert_eq!(
        device.with_backend(|b| b.transfers_to_host()[0].resource_id),
        r_classic
    );
    assert_eq!(
        device.with_backend(|b| b.transfers_from_host()[0].resource_id),
        r_classic
    );

    // Non-zero stride on non-host3d-blob -> EINVAL (`virtgpu_ioctl.c`).
    let mut bad_stride = encode_transfer(h_classic, bx, 0, 0, 128, 0);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST,
            &mut bad_stride,
            &mut mem
        ),
        Err(EINVAL)
    );
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
            &mut bad_stride,
            &mut mem
        ),
        Err(EINVAL)
    );

    // Non-zero stride IS allowed on HOST3D_GUEST blob.
    let mut ok_stride = encode_transfer(h_h3dg, bx, 0, 64, 128, 4096);
    file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut ok_stride, &mut mem)
        .unwrap();
    file.ioctl(
        DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
        &mut ok_stride,
        &mut mem,
    )
    .unwrap();
    assert_eq!(
        device.with_backend(|b| b.transfers_to_host()[1].resource_id),
        r_h3dg
    );

    // Guest-only blob cannot be transferred -> EINVAL.
    let mut guest_xfer = encode_transfer(h_guest, bx, 0, 0, 0, 0);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST,
            &mut guest_xfer,
            &mut mem
        ),
        Err(EINVAL)
    );
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
            &mut guest_xfer,
            &mut mem
        ),
        Err(EINVAL)
    );

    // Bad handle -> ENOENT.
    let mut bad_handle = encode_transfer(999, bx, 0, 0, 0, 0);
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST,
            &mut bad_handle,
            &mut mem
        ),
        Err(ENOENT)
    );
    assert_eq!(
        file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
            &mut bad_handle,
            &mut mem
        ),
        Err(ENOENT)
    );

    // TRANSFER_FROM_HOST without 3D -> ENOSYS (`virtgpu_ioctl.c`).
    let mut file_2d = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    assert_eq!(
        file_2d.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
            &mut bad_handle,
            &mut mem
        ),
        Err(ENOSYS)
    );
}

#[test]
fn dumb_buffer_create_map_destroy_and_errors() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();

    // Valid 100x50x32 dumb buffer: pitch = 400, raw size = 20000, page aligned = 20480.
    let mut dumb = encode_create_dumb(100, 50, 32);
    file.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut dumb, &mut NoMemory)
        .unwrap();
    let handle = get_u32(&dumb, 16);
    let pitch = get_u32(&dumb, 20);
    let size = get_u64(&dumb, 24);
    assert_eq!(handle, 1);
    assert_eq!(pitch, 400);
    assert_eq!(size, 20480);

    // MODE_MAP_DUMB returns page-aligned offset usable by map_offset.
    let mut map_dumb = encode_map_dumb(handle);
    file.ioctl(DRM_IOCTL_MODE_MAP_DUMB, &mut map_dumb, &mut NoMemory)
        .unwrap();
    let offset = get_u64(&map_dumb, 8);
    assert_eq!(offset % 4096, 0);
    let mapping = file.map_offset(offset).unwrap();
    assert_eq!(mapping.size, 20480);

    // MODE_DESTROY_DUMB closes the handle and destroys the resource.
    let mut destroy = encode_destroy_dumb(handle);
    file.ioctl(DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy, &mut NoMemory)
        .unwrap();
    assert_eq!(
        device.with_backend(|b| b.destroyed_resources().to_vec()),
        vec![1]
    );

    // Destroying again or bad handle -> EINVAL (`drm_gem_handle_delete`).
    assert_eq!(
        file.ioctl(DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy, &mut NoMemory),
        Err(EINVAL)
    );
    // Mapping closed/unknown dumb handle -> ENOENT and zeroes offset.
    let mut bad_map = encode_map_dumb(handle);
    put_u64(&mut bad_map, 8, 0x9999);
    assert_eq!(
        file.ioctl(DRM_IOCTL_MODE_MAP_DUMB, &mut bad_map, &mut NoMemory),
        Err(ENOENT)
    );
    assert_eq!(get_u64(&bad_map, 8), 0);

    // Invalid dumb buffer dimensions / bpp != 32 -> EINVAL.
    let mut bad_bpp = encode_create_dumb(64, 64, 16);
    assert_eq!(
        file.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut bad_bpp, &mut NoMemory),
        Err(EINVAL)
    );
    let mut zero_dim = encode_create_dumb(0, 64, 32);
    assert_eq!(
        file.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut zero_dim, &mut NoMemory),
        Err(EINVAL)
    );
}

#[test]
fn prime_export_double_import_and_resource_lifetime_rule() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file_a = device.open();
    let mut file_b = device.open();
    let mut mem = TestMemory::new();

    // Create a shareable blob on file_a.
    let mut blob = encode_blob_create(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        4096,
        0,
        0,
        0,
    );
    file_a
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut blob, &mut mem)
        .unwrap();
    let ha = get_u32(&blob, 8);
    let res_id = get_u32(&blob, 12);
    assert!(device.with_backend(|b| b.has_resource(res_id)));

    // Invalid PRIME flags -> EINVAL (`drivers/gpu/drm/drm_prime.c`).
    let mut bad_flags = encode_prime(ha, 1 << 10, -1);
    assert_eq!(
        file_a.ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut bad_flags, &mut mem),
        Err(EINVAL)
    );
    // Missing handle -> ENOENT.
    let mut bad_handle = encode_prime(77, DRM_CLOEXEC, -1);
    assert_eq!(
        file_a.ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut bad_handle, &mut mem),
        Err(ENOENT)
    );
    // Invalid fd on FD_TO_HANDLE -> EBADF.
    let mut bad_fd = encode_prime(0, 0, 999);
    assert_eq!(
        file_b.ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut bad_fd, &mut mem),
        Err(EBADF)
    );

    // Export from file_a via both the ioctl (fd) and the direct DmaBuf API.
    let mut export = encode_prime(ha, DRM_CLOEXEC | DRM_RDWR, -1);
    file_a
        .ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut export, &mut mem)
        .unwrap();
    let prime_fd = get_i32(&export, 8);
    assert!(prime_fd >= 0);

    let dmabuf_direct = file_a
        .prime_handle_to_dmabuf(ha, DRM_CLOEXEC | DRM_RDWR)
        .unwrap();
    assert_eq!(dmabuf_direct.resource_id(), res_id);
    assert_eq!(dmabuf_direct.size(), 4096);

    // Re-importing into file_a returns the original handle `ha`.
    let mut reimport_a = encode_prime(0, 0, prime_fd);
    file_a
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut reimport_a, &mut mem)
        .unwrap();
    assert_eq!(get_u32(&reimport_a, 0), ha);

    // Importing twice into file_b returns the SAME handle both times.
    let mut import_b1 = encode_prime(0, 0, prime_fd);
    file_b
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut import_b1, &mut mem)
        .unwrap();
    let hb = get_u32(&import_b1, 0);
    assert_eq!(hb, 1);

    let mut import_b2 = encode_prime(0, 0, prime_fd);
    file_b
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut import_b2, &mut mem)
        .unwrap();
    assert_eq!(get_u32(&import_b2, 0), hb);
    assert_eq!(file_b.prime_dmabuf_to_handle(&dmabuf_direct), hb);
    assert_eq!(file_b.gem_handle_count(), 1);

    // Lifetime rule: resource lives until its LAST handle AND LAST DmaBuf are gone.
    // 1. Close file_a's handle -> still alive (file_b + prime_fd + dmabuf_direct).
    let mut close_a = encode_gem_close(ha);
    file_a
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_a, &mut mem)
        .unwrap();
    assert!(device.with_backend(|b| b.has_resource(res_id)));

    // 2. Close file_b's handle -> still alive (prime_fd + dmabuf_direct).
    let mut close_b = encode_gem_close(hb);
    file_b
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_b, &mut mem)
        .unwrap();
    assert!(device.with_backend(|b| b.has_resource(res_id)));

    // 3. Close prime_fd -> still alive (dmabuf_direct).
    assert!(mem.close_dmabuf(prime_fd).is_some());
    assert!(device.with_backend(|b| b.has_resource(res_id)));

    // 4. Drop final DmaBuf -> now destroyed in backend!
    drop(dmabuf_direct);
    assert!(!device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(
        device.with_backend(|b| b.destroyed_resources().to_vec()),
        vec![res_id]
    );
}

#[test]
fn gem_handle_numbering_lowest_free_and_gem_close_pad_validation() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();

    // Handles are allocated as the lowest free integer starting at 1
    // (`drm_gem_handle_create_tail` in `drivers/gpu/drm/drm_gem.c`).
    let mut c1 = encode_resource_create(16, 16, 4096);
    let mut c2 = encode_resource_create(16, 16, 4096);
    let mut c3 = encode_resource_create(16, 16, 4096);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut c1, &mut NoMemory)
        .unwrap();
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut c2, &mut NoMemory)
        .unwrap();
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut c3, &mut NoMemory)
        .unwrap();
    let (h1, r1) = (get_u32(&c1, 40), get_u32(&c1, 44));
    let (h2, r2) = (get_u32(&c2, 40), get_u32(&c2, 44));
    let (h3, _r3) = (get_u32(&c3, 40), get_u32(&c3, 44));
    assert_eq!((h1, h2, h3), (1, 2, 3));

    // `GEM_CLOSE` with non-zero `pad` returns EINVAL and leaves the handle open
    // (`drivers/gpu/drm/drm_gem.c`, `drm_gem_close_ioctl`).
    let mut bad_pad = encode_gem_close(h2);
    put_u32(&mut bad_pad, 4, 1);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut bad_pad, &mut NoMemory),
        Err(EINVAL)
    );
    assert!(file.gem_object(h2).is_some());
    assert_eq!(device.with_backend(|b| b.destroy_count(r2)), 0);

    // Close middle handle (2) -> next allocation reuses 2.
    let mut close2 = encode_gem_close(h2);
    file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close2, &mut NoMemory)
        .unwrap();
    assert_eq!(device.with_backend(|b| b.destroy_count(r2)), 1);
    // Double close and unknown handle -> EINVAL.
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close2, &mut NoMemory),
        Err(EINVAL)
    );
    let mut close_zero = encode_gem_close(0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_zero, &mut NoMemory),
        Err(EINVAL)
    );
    let mut close_unknown = encode_gem_close(99);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_unknown, &mut NoMemory),
        Err(EINVAL)
    );

    let mut c4 = encode_resource_create(16, 16, 4096);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut c4, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u32(&c4, 40), 2);

    // Close handle 1 -> next allocation reuses 1.
    let mut close1 = encode_gem_close(h1);
    file.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close1, &mut NoMemory)
        .unwrap();
    assert_eq!(device.with_backend(|b| b.destroy_count(r1)), 1);
    let mut c5 = encode_resource_create(16, 16, 4096);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut c5, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u32(&c5, 40), 1);

    // FLINK and GEM_OPEN remain rejected on render nodes.
    let mut flink = [0u8; 8];
    put_u32(&mut flink, 0, 1);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_FLINK, &mut flink, &mut NoMemory),
        Err(EINVAL)
    );
    let mut gem_open = [0u8; 16];
    put_u32(&mut gem_open, 0, 1);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GEM_OPEN, &mut gem_open, &mut NoMemory),
        Err(EINVAL)
    );
}

#[test]
fn prime_double_export_reimport_after_all_handles_closed_and_file_drop() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file_a = device.open();
    let mut file_b = device.open();
    let mut mem = TestMemory::new();

    let mut blob = encode_blob_create(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        8192,
        0,
        0,
        0,
    );
    file_a
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut blob, &mut mem)
        .unwrap();
    let ha = get_u32(&blob, 8);
    let res_id = get_u32(&blob, 12);

    // Exporting the same handle twice returns two dma-bufs of the exact same
    // underlying GEM object (`drivers/gpu/drm/drm_prime.c`).
    let dmabuf1 = file_a.prime_handle_to_dmabuf(ha, DRM_CLOEXEC).unwrap();
    let dmabuf2 = file_a
        .prime_handle_to_dmabuf(ha, DRM_CLOEXEC | DRM_RDWR)
        .unwrap();
    assert!(Arc::ptr_eq(dmabuf1.gem_object(), dmabuf2.gem_object()));
    assert_eq!(dmabuf1.resource_id(), res_id);
    assert_eq!(dmabuf2.resource_id(), res_id);
    assert_eq!(dmabuf1.flags(), DRM_CLOEXEC);
    assert_eq!(dmabuf2.flags(), DRM_CLOEXEC | DRM_RDWR);

    let mut export_fd = encode_prime(ha, DRM_CLOEXEC | DRM_RDWR, -1);
    file_a
        .ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut export_fd, &mut mem)
        .unwrap();
    let fd1 = get_i32(&export_fd, 8);

    // Close all GEM handles across file_a -> object stays alive via dma-bufs.
    let mut close_a = encode_gem_close(ha);
    file_a
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_a, &mut mem)
        .unwrap();
    assert_eq!(file_a.gem_handle_count(), 0);
    assert!(device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 0);

    // Re-importing after ALL handles were closed yields a working handle to
    // the exact same backend resource.
    let mut import_b = encode_prime(0, 0, fd1);
    file_b
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut import_b, &mut mem)
        .unwrap();
    let hb = get_u32(&import_b, 0);
    assert_eq!(hb, 1);

    let mut info = encode_resource_info(hb);
    file_b
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u32(&info, 4), res_id);
    assert_eq!(get_u32(&info, 8), 8192);

    // Drop every dma-buf reference; resource stays alive through file_b's handle.
    assert!(mem.close_dmabuf(fd1).is_some());
    drop(dmabuf1);
    drop(dmabuf2);
    assert!(device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 0);

    // Dropping file_b releases its remaining handles and destroys the resource once.
    drop(file_b);
    assert!(!device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 1);
}

#[test]
fn virtgpu_mapping_outlives_gem_close_while_new_mmap_authorization_is_revoked() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file_a = device.open();
    let mut file_b = device.open();
    let mut mem = TestMemory::new();

    let mut blob = encode_blob_create(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        4096,
        0,
        0,
        0,
    );
    file_a
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut blob, &mut mem)
        .unwrap();
    let handle_a = get_u32(&blob, 8);
    let res_id = get_u32(&blob, 12);

    // Export to file_b via PRIME so the object stays alive even after file_a
    // closes its handle and drops its mapping.
    let mut export = encode_prime(handle_a, DRM_CLOEXEC, -1);
    file_a
        .ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut export, &mut mem)
        .unwrap();
    let prime_fd = get_i32(&export, 8);
    let mut import_b = encode_prime(0, 0, prime_fd);
    file_b
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut import_b, &mut mem)
        .unwrap();
    let handle_b = get_u32(&import_b, 0);

    let mut map_arg = encode_virtgpu_map(handle_a);
    file_a
        .ioctl(DRM_IOCTL_VIRTGPU_MAP, &mut map_arg, &mut NoMemory)
        .unwrap();
    let offset = get_u64(&map_arg, 0);

    // Establish an active mapping on file_a (`drm_gem_mmap` / `drm_gem_vm_open`).
    let mapping = file_a.mmap_offset(offset).unwrap();
    assert_eq!(mapping.resource_id(), res_id);
    assert_eq!(mapping.size(), 4096);
    assert_eq!(mapping.mmap_offset(), offset);

    // Close file_a's GEM handle while its mapping AND file_b's handle are alive.
    let mut close_a = encode_gem_close(handle_a);
    file_a
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_a, &mut NoMemory)
        .unwrap();
    assert!(file_a.gem_object(handle_a).is_none());

    // The existing mapping and backend resource stay alive, but Linux revokes
    // per-file VMA authorization on GEM_CLOSE (`drm_gem_handle_delete`), so
    // BOTH lookup APIs on file_a reject new mappings with ENOENT even though
    // file_b and the existing GemMapping still hold references to the object.
    assert!(device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 0);
    assert_eq!(file_a.map_offset(offset), Err(ENOENT));
    assert!(matches!(file_a.mmap_offset(offset), Err(ENOENT)));

    // Dropping file_a's last mapping still leaves file_b holding the object,
    // and file_a still cannot remap until it re-imports.
    drop(mapping);
    assert!(device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(file_a.map_offset(offset), Err(ENOENT));
    assert!(matches!(file_a.mmap_offset(offset), Err(ENOENT)));

    // Re-importing the dma-buf into file_a restores authorization for BOTH APIs.
    let mut reimport_a = encode_prime(0, 0, prime_fd);
    file_a
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut reimport_a, &mut mem)
        .unwrap();
    let new_handle_a = get_u32(&reimport_a, 0);
    assert_eq!(new_handle_a, 1);
    assert_eq!(file_a.map_offset(offset).unwrap().size, 4096);
    let remapped = file_a.mmap_offset(offset).unwrap();
    assert_eq!(remapped.resource_id(), res_id);

    // Close file_b's handle, file_a's re-imported handle, and the dma-buf fd;
    // the backend resource must stay alive until `remapped` is dropped AND
    // must outlive dropping `file_a` itself.
    let mut close_b = encode_gem_close(handle_b);
    file_b
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_b, &mut NoMemory)
        .unwrap();
    let mut close_a2 = encode_gem_close(new_handle_a);
    file_a
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_a2, &mut NoMemory)
        .unwrap();
    assert!(mem.close_dmabuf(prime_fd).is_some());
    drop(file_a);
    assert!(device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 0);

    drop(remapped);
    assert!(!device.with_backend(|b| b.has_resource(res_id)));
    assert_eq!(device.with_backend(|b| b.destroy_count(res_id)), 1);
}
