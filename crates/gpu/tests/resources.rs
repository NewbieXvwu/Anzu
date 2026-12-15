// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for #198: `VIRTGPU_RESOURCE_CREATE`, `RESOURCE_CREATE_BLOB`,
//! `RESOURCE_INFO`, `MAP` + `map_offset`, `TRANSFER_TO_HOST`,
//! `TRANSFER_FROM_HOST`, dumb buffers (`MODE_CREATE_DUMB`, `MODE_MAP_DUMB`,
//! `MODE_DESTROY_DUMB`), and PRIME (`PRIME_HANDLE_TO_FD`, `PRIME_FD_TO_HANDLE`,
//! `DmaBuf` double-import and lifetime rules).

use anzu_abi::drm::{
    DRM_CLOEXEC, DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB,
    DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD,
    DRM_IOCTL_VIRTGPU_MAP, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
    DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, DRM_RDWR,
    VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE, VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
    VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_GUEST, VIRTGPU_BLOB_MEM_HOST3D,
    VIRTGPU_BLOB_MEM_HOST3D_GUEST,
};
use anzu_abi::errno::{EBADF, EFAULT, EINVAL, ENOENT, ENOSYS};
use anzu_gpu::{
    BackendFeatures, DrmDevice, DrmFile, FakeBackend, MAX_BLOB_CMD_SIZE, MAX_RESOURCE_LAST_LEVEL,
    MAX_RESOURCE_SAMPLES, MAX_RESOURCE_SIZE, MAX_RESOURCE_TARGET, NoMemory, TestMemory,
    TransferBox, VIRTGPU_RESOURCE_FLAG_Y_0_TOP,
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

/// Full-field encoder for `struct drm_virtgpu_resource_create` (56 bytes).
#[allow(clippy::too_many_arguments)]
fn encode_resource_create_full(
    target: u32,
    format: u32,
    bind: u32,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    last_level: u32,
    nr_samples: u32,
    flags: u32,
    size: u32,
    stride: u32,
) -> [u8; 56] {
    let mut b = [0u8; 56];
    put_u32(&mut b, 0, target);
    put_u32(&mut b, 4, format);
    put_u32(&mut b, 8, bind);
    put_u32(&mut b, 12, width);
    put_u32(&mut b, 16, height);
    put_u32(&mut b, 20, depth);
    put_u32(&mut b, 24, array_size);
    put_u32(&mut b, 28, last_level);
    put_u32(&mut b, 32, nr_samples);
    put_u32(&mut b, 36, flags);
    put_u32(&mut b, 48, size);
    put_u32(&mut b, 52, stride);
    b
}

/// Full-field encoder for `struct drm_virtgpu_resource_create_blob` (48 bytes),
/// including the `pad` field at offset 24.
fn encode_blob_create_full(
    blob_mem: u32,
    blob_flags: u32,
    size: u64,
    pad: u32,
    cmd_size: u32,
    cmd_ptr: u64,
    blob_id: u64,
) -> [u8; 48] {
    let mut b = [0u8; 48];
    put_u32(&mut b, 0, blob_mem);
    put_u32(&mut b, 4, blob_flags);
    put_u64(&mut b, 16, size);
    put_u32(&mut b, 24, pad);
    put_u32(&mut b, 28, cmd_size);
    put_u64(&mut b, 32, cmd_ptr);
    put_u64(&mut b, 40, blob_id);
    b
}

#[test]
fn resource_create_table_driven_validation_and_overflow() {
    struct Case {
        name: &'static str,
        virgl_3d: bool,
        req: [u8; 56],
        expected: Result<u64, i64>,
    }

    let max_u32_aligned = u32::try_from(MAX_RESOURCE_SIZE).unwrap();
    let cases = [
        // 3D valid baseline and minigbm bind flags / Y_0_TOP / MSAA power-of-two / size 0.
        Case {
            name: "3d valid 2d texture",
            virgl_3d: true,
            req: encode_resource_create_full(
                2,
                1,
                0x0002_000a,
                64,
                64,
                1,
                1,
                0,
                0,
                VIRTGPU_RESOURCE_FLAG_Y_0_TOP,
                16384,
                256,
            ),
            expected: Ok(16384),
        },
        Case {
            name: "3d valid size 0 rounds to PAGE_SIZE",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 16, 16, 1, 1, 0, 0, 0, 0, 0),
            expected: Ok(4096),
        },
        Case {
            name: "3d valid size 0 with stride rounds stride*height to page",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 50, 1, 1, 0, 0, 0, 0, 256),
            expected: Ok(16384), // 256 * 50 = 12800 -> page_align = 16384
        },
        Case {
            name: "3d valid max target, last_level, nr_samples power of two",
            virgl_3d: true,
            req: encode_resource_create_full(
                MAX_RESOURCE_TARGET,
                1,
                u32::MAX,
                16,
                16,
                4,
                2,
                MAX_RESOURCE_LAST_LEVEL,
                MAX_RESOURCE_SAMPLES,
                0,
                4096,
                0,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "3d valid max page-aligned u32 size",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 0, 0, max_u32_aligned, 0),
            expected: Ok(MAX_RESOURCE_SIZE),
        },
        // 3D invalid neighbours.
        Case {
            name: "3d width == 0",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 0, 64, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d height == 0",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 0, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d format == 0",
            virgl_3d: true,
            req: encode_resource_create_full(2, 0, 0, 64, 64, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d unknown flag bit",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 0, 2, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d target > MAX_RESOURCE_TARGET",
            virgl_3d: true,
            req: encode_resource_create_full(
                MAX_RESOURCE_TARGET + 1,
                1,
                0,
                64,
                64,
                1,
                1,
                0,
                0,
                0,
                4096,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d depth == 0",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 0, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d array_size == 0",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 0, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d last_level > MAX_RESOURCE_LAST_LEVEL",
            virgl_3d: true,
            req: encode_resource_create_full(
                2,
                1,
                0,
                64,
                64,
                1,
                1,
                MAX_RESOURCE_LAST_LEVEL + 1,
                0,
                0,
                4096,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d nr_samples > MAX_RESOURCE_SAMPLES",
            virgl_3d: true,
            req: encode_resource_create_full(
                2,
                1,
                0,
                64,
                64,
                1,
                1,
                0,
                MAX_RESOURCE_SAMPLES * 2,
                0,
                4096,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d nr_samples non-power-of-two (3)",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 3, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d size smaller than stride*height",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 0, 0, 4096, 256),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d size u32::MAX overflows MAX_RESOURCE_SIZE after page align",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 0, 0, u32::MAX, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d stride * height overflow near u32::MAX",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, u32::MAX, 1, 1, 0, 0, 0, 0, u32::MAX),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d stride * height * depth * array_size overflow",
            virgl_3d: true,
            req: encode_resource_create_full(3, 1, 0, 64, 65536, 65536, 65536, 0, 0, 0, 0, 65536),
            expected: Err(EINVAL),
        },
        // 2D-only mode (`has_virgl_3d = false`): valid and each invalid neighbour.
        Case {
            name: "2d valid target=2 depth=1 array=1 last_level=1 samples=1",
            virgl_3d: false,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 1, 1, 0, 16384, 256),
            expected: Ok(16384),
        },
        Case {
            name: "2d target != 2 rejected",
            virgl_3d: false,
            req: encode_resource_create_full(3, 1, 0, 64, 64, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "2d depth > 1 rejected",
            virgl_3d: false,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 2, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "2d array_size > 1 rejected",
            virgl_3d: false,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 2, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "2d last_level > 1 rejected",
            virgl_3d: false,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 2, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "2d nr_samples > 1 rejected",
            virgl_3d: false,
            req: encode_resource_create_full(2, 1, 0, 64, 64, 1, 1, 0, 2, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "2d non-virtio-2d virgl format (R8_UNORM=64) rejected",
            virgl_3d: false,
            req: encode_resource_create_full(2, 64, 0, 64, 64, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d unknown format rejected",
            virgl_3d: true,
            req: encode_resource_create_full(2, 9999, 0, 64, 64, 1, 1, 0, 0, 0, 4096, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d stride smaller than tight row bytes (64*4=256 > 252)",
            virgl_3d: true,
            req: encode_resource_create_full(2, 1, 0, 64, 16, 1, 1, 0, 0, 0, 4096, 252),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d DXT1 (4x4 8B/block) stride smaller than 5 blocks (40 > 36)",
            virgl_3d: true,
            req: encode_resource_create_full(2, 106, 0, 17, 9, 1, 1, 0, 0, 0, 4096, 36),
            expected: Err(EINVAL),
        },
        Case {
            name: "3d DXT1 (4x4 8B/block) valid padded stride=64 size=4096",
            virgl_3d: true,
            req: encode_resource_create_full(2, 106, 0x000a, 17, 9, 1, 1, 0, 0, 0, 0, 64),
            expected: Ok(4096),
        },
        Case {
            name: "3d R8_UNORM (1 bpp) valid stride=64",
            virgl_3d: true,
            req: encode_resource_create_full(2, 64, 0x000a, 64, 64, 1, 1, 0, 0, 0, 0, 64),
            expected: Ok(4096),
        },
        Case {
            name: "3d B5G6R5_UNORM (2 bpp) valid stride=128",
            virgl_3d: true,
            req: encode_resource_create_full(2, 7, 0x000a, 64, 32, 1, 1, 0, 0, 0, 0, 128),
            expected: Ok(4096),
        },
        Case {
            name: "3d R16G16B16A16_FLOAT (8 bpp) valid stride=512",
            virgl_3d: true,
            req: encode_resource_create_full(2, 94, 0x000a, 64, 16, 1, 1, 0, 0, 0, 0, 512),
            expected: Ok(8192),
        },
    ];

    for case in cases {
        let device = DrmDevice::new(FakeBackend::new().with_features(BackendFeatures {
            has_virgl_3d: case.virgl_3d,
            ..BackendFeatures::default()
        }));
        let mut file = device.open();
        let mut req = case.req;
        let res = file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut req, &mut NoMemory);
        match case.expected {
            Ok(expected_size) => {
                assert_eq!(res, Ok(()), "case '{}' should succeed", case.name);
                let bo_handle = get_u32(&req, 40);
                let res_handle = get_u32(&req, 44);
                assert_eq!(bo_handle, 1, "case '{}'", case.name);
                assert_eq!(res_handle, 1, "case '{}'", case.name);
                assert_eq!(
                    device.with_backend(|b| b.created_resources().len()),
                    1,
                    "case '{}'",
                    case.name
                );
                assert_eq!(
                    device.with_backend(|b| b.created_resources()[0].1.size),
                    expected_size,
                    "case '{}'",
                    case.name
                );
                // Confirm RESOURCE_INFO reports the page-aligned size.
                let mut info = encode_resource_info(bo_handle);
                file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info, &mut NoMemory)
                    .unwrap();
                assert_eq!(get_u32(&info, 4), res_handle);
                assert_eq!(get_u32(&info, 8), u32::try_from(expected_size).unwrap());
            }
            Err(errno) => {
                assert_eq!(res, Err(errno), "case '{}' wrong errno", case.name);
                assert!(
                    device.with_backend(|b| b.created_resources().is_empty()),
                    "case '{}' must not reach backend.create_resource",
                    case.name
                );
                assert!(
                    device.with_backend(|b| b.created_contexts().is_empty()),
                    "case '{}' must not lazily create context on rejection",
                    case.name
                );
            }
        }
    }
}

#[test]
fn resource_create_blob_table_driven_validation_and_overflow() {
    struct Case {
        name: &'static str,
        features: BackendFeatures,
        req: [u8; 48],
        expected: Result<u64, i64>,
    }

    let default_feat = BackendFeatures::default();
    let mut probe_mem = TestMemory::new();
    let cmd_addr = probe_mem.alloc_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let cases = [
        // Valid blob_mem x blob_flags combinations.
        Case {
            name: "guest mappable size 1 rounds up to 4096",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                1,
                0,
                0,
                0,
                0,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "host3d mappable+shareable+cross_device with cmd",
            features: BackendFeatures {
                has_cross_device: true,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE
                    | VIRTGPU_BLOB_FLAG_USE_SHAREABLE
                    | VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
                4097,
                0,
                8,
                cmd_addr,
                7,
            ),
            expected: Ok(8192),
        },
        Case {
            name: "host3d_guest shareable no cmd",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D_GUEST,
                VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
                8192,
                0,
                0,
                0,
                42,
            ),
            expected: Ok(8192),
        },
        Case {
            name: "host3d non-mappable allowed without has_host_visible",
            features: BackendFeatures {
                has_host_visible: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
                4096,
                0,
                0,
                0,
                3,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "host3d_guest mappable allowed without has_host_visible",
            features: BackendFeatures {
                has_host_visible: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                4,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "guest blob allowed without 3D",
            features: BackendFeatures {
                has_virgl_3d: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                0,
            ),
            expected: Ok(4096),
        },
        // Invalid neighbours.
        Case {
            name: "has_resource_blob false",
            features: BackendFeatures {
                has_resource_blob: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "non-zero pad rejected",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                1,
                0,
                0,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "unknown blob_flags bit",
            features: default_feat,
            req: encode_blob_create_full(VIRTGPU_BLOB_MEM_GUEST, 1 << 5, 4096, 0, 0, 0, 0),
            expected: Err(EINVAL),
        },
        // Linux `verify_blob` (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, v6.12)
        // only checks `has_cross_device` for `USE_CROSS_DEVICE`; it does not
        // require `USE_SHAREABLE`.
        Case {
            name: "USE_CROSS_DEVICE without USE_SHAREABLE succeeds when has_cross_device",
            features: BackendFeatures {
                has_cross_device: true,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "USE_CROSS_DEVICE without has_cross_device feature",
            features: BackendFeatures {
                has_cross_device: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_SHAREABLE | VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "unknown blob_mem 0",
            features: default_feat,
            req: encode_blob_create_full(0, VIRTGPU_BLOB_FLAG_USE_MAPPABLE, 4096, 0, 0, 0, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "unknown blob_mem 4",
            features: default_feat,
            req: encode_blob_create_full(4, VIRTGPU_BLOB_FLAG_USE_MAPPABLE, 4096, 0, 0, 0, 0),
            expected: Err(EINVAL),
        },
        Case {
            name: "host3d without 3D support",
            features: BackendFeatures {
                has_virgl_3d: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "host3d_guest without 3D support",
            features: BackendFeatures {
                has_virgl_3d: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Err(EINVAL),
        },
        // Per Linux `verify_blob` and the virtio-gpu spec (`description.tex`),
        // `blob_id` is an opaque context-local u64 for host3d blobs; 0 is valid
        // at the DRM ioctl layer (only `VIRTGPU_BLOB_MEM_GUEST` rejects non-zero).
        Case {
            name: "host3d with blob_id == 0 succeeds",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                0,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "host3d_guest with blob_id == 0 succeeds",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                0,
            ),
            expected: Ok(4096),
        },
        Case {
            name: "guest blob with non-zero blob_id",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "guest blob with non-zero cmd_size",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                4,
                cmd_addr,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "host3d unaligned cmd_size",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                6,
                cmd_addr,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "host3d cmd_size > MAX_BLOB_CMD_SIZE",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                MAX_BLOB_CMD_SIZE + 4,
                cmd_addr,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "host3d unmapped cmd_ptr faults with EFAULT",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                8,
                0xdead_beef,
                1,
            ),
            expected: Err(EFAULT),
        },
        Case {
            name: "host3d mappable without has_host_visible",
            features: BackendFeatures {
                has_host_visible: false,
                ..default_feat
            },
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_HOST3D,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                4096,
                0,
                0,
                0,
                1,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "size == 0",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                0,
                0,
                0,
                0,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "size > MAX_RESOURCE_SIZE",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                MAX_RESOURCE_SIZE + 1,
                0,
                0,
                0,
                0,
            ),
            expected: Err(EINVAL),
        },
        Case {
            name: "size u64::MAX overflows page_align",
            features: default_feat,
            req: encode_blob_create_full(
                VIRTGPU_BLOB_MEM_GUEST,
                VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                u64::MAX,
                0,
                0,
                0,
                0,
            ),
            expected: Err(EINVAL),
        },
    ];

    for case in cases {
        let device = DrmDevice::new(FakeBackend::new().with_features(case.features));
        let mut file = device.open();
        let mut mem = TestMemory::new();
        let alloc_addr = mem.alloc_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(alloc_addr, cmd_addr);
        let mut req = case.req;
        let res = file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut req, &mut mem);
        match case.expected {
            Ok(expected_size) => {
                assert_eq!(res, Ok(()), "case '{}' should succeed", case.name);
                assert_eq!(get_u32(&req, 8), 1, "case '{}'", case.name);
                assert_eq!(get_u32(&req, 12), 1, "case '{}'", case.name);
                assert_eq!(
                    device.with_backend(|b| b.created_blobs().len()),
                    1,
                    "case '{}'",
                    case.name
                );
                assert_eq!(
                    device.with_backend(|b| b.created_blobs()[0].1.size),
                    expected_size,
                    "case '{}'",
                    case.name
                );
            }
            Err(errno) => {
                assert_eq!(res, Err(errno), "case '{}' wrong errno", case.name);
                assert!(
                    device.with_backend(|b| b.created_blobs().is_empty()),
                    "case '{}' must not reach backend.create_blob",
                    case.name
                );
                assert!(
                    device.with_backend(|b| b.created_contexts().is_empty()),
                    "case '{}' must not lazily create context on rejection",
                    case.name
                );
            }
        }
    }
}

#[test]
fn transfer_table_driven_validation_and_overflow() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    // 1. 3D texture: 64x32x4 B8G8R8A8_UNORM (4 bpp), last_level = 2
    //    (mip 0: 64x32x4 = 32768 B, mip 1: 32x16x2 = 4096 B, mip 2: 16x8x1 = 512 B),
    //    size = 32768 bytes (8 pages), stride = 0.
    let mut r_tex3d = encode_resource_create_full(3, 1, 0, 64, 32, 4, 1, 2, 0, 0, 32768, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_tex3d, &mut mem)
        .unwrap();
    let h_tex3d = get_u32(&r_tex3d, 40);

    // 2. HOST3D VRAM blob (no guest storage -> transfers rejected).
    let mut r_vram = encode_blob_create_full(
        VIRTGPU_BLOB_MEM_HOST3D,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
        4096,
        0,
        0,
        0,
        11,
    );
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut r_vram,
        &mut mem,
    )
    .unwrap();
    let h_vram = get_u32(&r_vram, 8);

    // 3. GUEST-only blob (no host resource -> transfers rejected).
    let mut r_guest = encode_blob_create_full(
        VIRTGPU_BLOB_MEM_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
        4096,
        0,
        0,
        0,
        0,
    );
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut r_guest,
        &mut mem,
    )
    .unwrap();
    let h_guest = get_u32(&r_guest, 8);

    // 4. HOST3D_GUEST blob (4096 bytes) for explicit stride / layer_stride tests.
    let mut r_h3dg = encode_blob_create_full(
        VIRTGPU_BLOB_MEM_HOST3D_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
        4096,
        0,
        0,
        0,
        12,
    );
    file.ioctl(
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
        &mut r_h3dg,
        &mut mem,
    )
    .unwrap();
    let h_h3dg = get_u32(&r_h3dg, 8);

    struct Case {
        name: &'static str,
        handle: u32,
        bx: TransferBox,
        level: u32,
        offset: u32,
        stride: u32,
        layer_stride: u32,
        ok: bool,
    }

    let cases = [
        // Valid classic 3D mip transfers.
        Case {
            name: "tex3d mip 0 exact full extent within 32768 bytes (64x32x4x4bpp)",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 64,
                h: 32,
                d: 4,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: true,
        },
        Case {
            name: "tex3d mip 1 exact bounds (32x16x2, row_stride=128, span=7*128+64=960)",
            handle: h_tex3d,
            bx: TransferBox {
                x: 16,
                y: 8,
                z: 1,
                w: 16,
                h: 8,
                d: 1,
            },
            level: 1,
            offset: 31808, // 31808 + 960 = 32768
            stride: 0,
            layer_stride: 0,
            ok: true,
        },
        Case {
            name: "tex3d mip 2 exact bounds (16x8x1)",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 16,
                h: 8,
                d: 1,
            },
            level: 2,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: true,
        },
        // Out-of-bounds neighbours for tex3d.
        Case {
            name: "tex3d w == 0",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 0,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d h == 0",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 0,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d d == 0",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: 0,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d x + w exceeds mip 0 width by 1",
            handle: h_tex3d,
            bx: TransferBox {
                x: 1,
                y: 0,
                z: 0,
                w: 64,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d y + h exceeds mip 1 height by 1",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 9,
                z: 0,
                w: 1,
                h: 8,
                d: 1,
            },
            level: 1,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d z + d exceeds mip 2 depth (1)",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: 2,
            },
            level: 2,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d level > last_level",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: 1,
            },
            level: 3,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d offset + span exceeds backing store by 1 byte",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 16,
                h: 8,
                d: 1,
            },
            level: 1,
            offset: 31809, // 31809 + (7*128 + 64) = 32769 > 32768
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d x + w u32 overflow",
            handle: h_tex3d,
            bx: TransferBox {
                x: u32::MAX,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d y + h u32 overflow",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: u32::MAX,
                z: 0,
                w: 1,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d z + d u32 overflow",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: u32::MAX,
                w: 1,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "tex3d non-zero stride rejected on classic resource",
            handle: h_tex3d,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 8,
                h: 8,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 64,
            layer_stride: 0,
            ok: false,
        },
        // Blob storage rules: VRAM (HOST3D) and GUEST-only blobs both reject transfers.
        Case {
            name: "HOST3D VRAM blob rejects transfer (no guest storage)",
            handle: h_vram,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 4,
                h: 4,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "GUEST blob rejects transfer (no host resource)",
            handle: h_guest,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 4,
                h: 4,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
        // HOST3D_GUEST explicit stride / layer_stride and overflow checks.
        Case {
            name: "HOST3D_GUEST exact fit with stride and layer_stride",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 32,
                h: 32,
                d: 2,
            },
            level: 0,
            offset: 32, // 32 + 2048 + (31*64 + 32) = 4096
            stride: 64,
            layer_stride: 2048,
            ok: true,
        },
        Case {
            name: "HOST3D_GUEST offset exceeds by 1 byte",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 32,
                h: 32,
                d: 2,
            },
            level: 0,
            offset: 33,
            stride: 64,
            layer_stride: 2048,
            ok: false,
        },
        Case {
            name: "HOST3D_GUEST stride < w rejected",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 32,
                h: 4,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 31,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "HOST3D_GUEST layer_stride < slice_span rejected",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 32,
                h: 32,
                d: 2,
            },
            level: 0,
            offset: 0,
            stride: 64,
            layer_stride: 2015, // slice_span = 31*64 + 32 = 2016
            ok: false,
        },
        Case {
            name: "HOST3D_GUEST stride * h overflow near u32::MAX",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: u32::MAX,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: u32::MAX,
            layer_stride: 0,
            ok: false,
        },
        Case {
            name: "HOST3D_GUEST layer_stride * d overflow near u32::MAX",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: u32::MAX,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: u32::MAX,
            ok: false,
        },
        Case {
            name: "HOST3D_GUEST offset u32::MAX overflows backing store",
            handle: h_h3dg,
            bx: TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 1,
                h: 1,
                d: 1,
            },
            level: 0,
            offset: u32::MAX,
            stride: 0,
            layer_stride: 0,
            ok: false,
        },
    ];

    for case in cases {
        let before_to = device.with_backend(|b| b.transfers_to_host().len());
        let before_from = device.with_backend(|b| b.transfers_from_host().len());
        let mut req_to = encode_transfer(
            case.handle,
            case.bx,
            case.level,
            case.offset,
            case.stride,
            case.layer_stride,
        );
        let mut req_from = req_to;

        let res_to = file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut req_to, &mut mem);
        let res_from = file.ioctl(
            DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST,
            &mut req_from,
            &mut mem,
        );
        if case.ok {
            assert_eq!(
                res_to,
                Ok(()),
                "TO_HOST case '{}' should succeed",
                case.name
            );
            assert_eq!(
                res_from,
                Ok(()),
                "FROM_HOST case '{}' should succeed",
                case.name
            );
            assert_eq!(
                device.with_backend(|b| b.transfers_to_host().len()),
                before_to + 1
            );
            assert_eq!(
                device.with_backend(|b| b.transfers_from_host().len()),
                before_from + 1
            );
        } else {
            assert_eq!(
                res_to,
                Err(EINVAL),
                "TO_HOST case '{}' must return EINVAL",
                case.name
            );
            assert_eq!(
                res_from,
                Err(EINVAL),
                "FROM_HOST case '{}' must return EINVAL",
                case.name
            );
            assert_eq!(
                device.with_backend(|b| b.transfers_to_host().len()),
                before_to,
                "TO_HOST case '{}' must not call backend",
                case.name
            );
            assert_eq!(
                device.with_backend(|b| b.transfers_from_host().len()),
                before_from,
                "FROM_HOST case '{}' must not call backend",
                case.name
            );
        }
    }

    // 2D-only mode (`has_virgl_3d = false`): TRANSFER_TO_HOST rejects level != 0,
    // z != 0, and d != 1 before calling the backend.
    let dev_2d = DrmDevice::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    let mut file_2d = dev_2d.open();
    let mut r_2d = encode_resource_create_full(2, 1, 0, 32, 32, 1, 1, 0, 0, 0, 4096, 0);
    file_2d
        .ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_2d, &mut mem)
        .unwrap();
    let h_2d = get_u32(&r_2d, 40);

    for (label, bx, level) in [
        (
            "2d level != 0",
            TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 8,
                h: 8,
                d: 1,
            },
            1,
        ),
        (
            "2d z != 0",
            TransferBox {
                x: 0,
                y: 0,
                z: 1,
                w: 8,
                h: 8,
                d: 1,
            },
            0,
        ),
        (
            "2d d != 1",
            TransferBox {
                x: 0,
                y: 0,
                z: 0,
                w: 8,
                h: 8,
                d: 2,
            },
            0,
        ),
    ] {
        let mut req = encode_transfer(h_2d, bx, level, 0, 0, 0);
        assert_eq!(
            file_2d.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut req, &mut mem),
            Err(EINVAL),
            "case '{label}' must fail"
        );
    }
    assert!(dev_2d.with_backend(|b| b.transfers_to_host().is_empty()));
}

#[test]
fn transfer_property_no_accepted_request_addresses_outside_backing_store() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    // 4096-byte HOST3D_GUEST blob.
    let backing_size = 4096u64;
    let mut blob = encode_blob_create_full(
        VIRTGPU_BLOB_MEM_HOST3D_GUEST,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
        backing_size,
        0,
        0,
        0,
        99,
    );
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut blob, &mut mem)
        .unwrap();
    let handle = get_u32(&blob, 8);

    // Exhaustively sweep boundary values (including 0, 1, exact page edges,
    // u32::MAX - 1, u32::MAX) across every transfer field and prove using u128
    // exact arithmetic that every accepted transfer stays strictly inside
    // `0..backing_size`.
    let dims = [0u32, 1, 2, 64, 4096, 4097, u32::MAX - 1, u32::MAX];
    let depths = [0u32, 1, 2, u32::MAX];
    let offsets = [0u32, 1, 2048, 4095, 4096, u32::MAX];
    let strides = [0u32, 1, 64, 4096, u32::MAX];
    let layer_strides = [0u32, 1, 2048, 4096, u32::MAX];

    let mut accepted = 0usize;
    for &w in &dims {
        for &h in &dims {
            for &d in &depths {
                for &offset in &offsets {
                    for &stride in &strides {
                        for &layer_stride in &layer_strides {
                            let bx = TransferBox {
                                x: 0,
                                y: 0,
                                z: 0,
                                w,
                                h,
                                d,
                            };
                            let mut req =
                                encode_transfer(handle, bx, 0, offset, stride, layer_stride);
                            let res =
                                file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut req, &mut mem);
                            if res.is_ok() {
                                accepted += 1;
                                // Independent u128 proof: highest byte index touched + 1 <= backing_size.
                                let w128 = u128::from(w);
                                let h128 = u128::from(h);
                                let d128 = u128::from(d);
                                assert!(w128 > 0 && h128 > 0 && d128 > 0);
                                let row_step = if stride != 0 {
                                    assert!(u128::from(stride) >= w128);
                                    u128::from(stride)
                                } else {
                                    w128
                                };
                                let slice_span = (h128 - 1) * row_step + w128;
                                let total_span = if d128 == 1 {
                                    slice_span
                                } else {
                                    let layer_step = if layer_stride != 0 {
                                        assert!(u128::from(layer_stride) >= slice_span);
                                        u128::from(layer_stride)
                                    } else {
                                        h128 * row_step
                                    };
                                    (d128 - 1) * layer_step + slice_span
                                };
                                let end = u128::from(offset) + total_span;
                                assert!(
                                    end <= u128::from(backing_size),
                                    "accepted transfer out of bounds: w={w} h={h} d={d} off={offset} stride={stride} layer={layer_stride} end={end}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        accepted > 0,
        "boundary sweep should include valid accepted transfers"
    );
    assert_eq!(
        device.with_backend(|b| b.transfers_to_host().len()),
        accepted,
        "backend must have received only the accepted transfers"
    );
}

#[test]
fn resource_create_bind_forwarding_and_format_aware_transfers() {
    // Verify 2D mode zeroes `bind` (matching Linux `virtio_gpu_resource_create_ioctl`)
    // whereas 3D mode forwards `bind` unchanged so the backend decides `(format, bind, target)`
    // compatibility.
    let dev_2d = DrmDevice::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    let mut f2d = dev_2d.open();
    let mut r2d = encode_resource_create_full(2, 1, 0x000a, 32, 32, 1, 1, 0, 0, 0, 4096, 128);
    f2d.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r2d, &mut NoMemory)
        .unwrap();
    assert_eq!(dev_2d.with_backend(|b| b.created_resources()[0].1.bind), 0);

    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    // 1. Padded 4-bpp minigbm texture: 50x16 R8G8B8A8_UNORM (format 67),
    //    stride = 256 (aligned to 64 bytes), size = 4096.
    //    Full 50x16 span = 15 * 256 + 50 * 4 = 4040 bytes.
    let mut r_padded = encode_resource_create_full(2, 67, 0x000a, 50, 16, 1, 1, 0, 0, 0, 0, 256);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_padded, &mut mem)
        .unwrap();
    let h_padded = get_u32(&r_padded, 40);
    assert_eq!(
        device.with_backend(|b| b.created_resources()[0].1.bind),
        0x000a
    );

    // 2. 32-bpp dumb buffer: 64x32 (pitch = 256, size = 8192).
    let mut r_dumb = [0u8; 32];
    put_u32(&mut r_dumb, 0, 32); // height
    put_u32(&mut r_dumb, 4, 64); // width
    put_u32(&mut r_dumb, 8, 32); // bpp
    file.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut r_dumb, &mut mem)
        .unwrap();
    let h_dumb = get_u32(&r_dumb, 16);
    assert_eq!(get_u32(&r_dumb, 20), 256);
    assert_eq!(get_u64(&r_dumb, 24), 8192);

    // 3. 1-bpp R8_UNORM (format 64, used by minigbm for planar YUV/linear buffers):
    //    64x64, tight stride = 64, size = 4096.
    let mut r_r8 = encode_resource_create_full(2, 64, 0x0008, 64, 64, 1, 1, 0, 0, 0, 4096, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_r8, &mut mem)
        .unwrap();
    let h_r8 = get_u32(&r_r8, 40);

    // 4. 2-bpp B5G6R5_UNORM (format 7): 64x32, size = 4096.
    let mut r_565 = encode_resource_create_full(2, 7, 0x000a, 64, 32, 1, 1, 0, 0, 0, 4096, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_565, &mut mem)
        .unwrap();
    let h_565 = get_u32(&r_565, 40);

    // 5. 8-bpp R16G16B16A16_FLOAT (format 94): 32x16, size = 4096 (32*8*16 = 4096).
    let mut r_f16 = encode_resource_create_full(2, 94, 0x000a, 32, 16, 1, 1, 0, 0, 0, 4096, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_f16, &mut mem)
        .unwrap();
    let h_f16 = get_u32(&r_f16, 40);

    // 6. 4x4 block-compressed DXT1_RGBA (format 106, 8 B/block):
    //    non-multiple-of-4 dimensions 17x9 -> 5x3 blocks (row = 40 B, stride = 64 B),
    //    size = 4096. Full span = 2 * 64 + 40 = 168 B.
    let mut r_dxt1 = encode_resource_create_full(2, 106, 0x0008, 17, 9, 1, 1, 0, 0, 0, 4096, 64);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_dxt1, &mut mem)
        .unwrap();
    let h_dxt1 = get_u32(&r_dxt1, 40);

    let cases = [
        // Padded 50x16 4-bpp (stride 256, size 4096)
        (
            "padded 50x16 exact fit at off=56 (56+4040=4096)",
            h_padded,
            0,
            0,
            50,
            16,
            56,
            true,
        ),
        (
            "padded 50x16 1 byte past at off=57",
            h_padded,
            0,
            0,
            50,
            16,
            57,
            false,
        ),
        (
            "padded 50x1 single row exact fit at off=3896 (3896+200=4096)",
            h_padded,
            0,
            15,
            50,
            1,
            3896,
            true,
        ),
        (
            "padded 50x1 single row 1 byte past at off=3897",
            h_padded,
            0,
            15,
            50,
            1,
            3897,
            false,
        ),
        // Dumb 64x32 32-bpp (pitch 256, size 8192)
        (
            "dumb 64x32 exact full transfer",
            h_dumb,
            0,
            0,
            64,
            32,
            0,
            true,
        ),
        (
            "dumb 64x32 off=1 overflows 8192",
            h_dumb,
            0,
            0,
            64,
            32,
            1,
            false,
        ),
        (
            "dumb 16x4 sub-rect exact fit (3*256+64=832, off=7360)",
            h_dumb,
            48,
            28,
            16,
            4,
            7360,
            true,
        ),
        (
            "dumb 16x4 sub-rect 1 byte past (off=7361)",
            h_dumb,
            48,
            28,
            16,
            4,
            7361,
            false,
        ),
        // 1-bpp R8_UNORM 64x64 (size 4096)
        ("r8 64x64 exact full", h_r8, 0, 0, 64, 64, 0, true),
        ("r8 64x64 off=1 fails", h_r8, 0, 0, 64, 64, 1, false),
        // 2-bpp B5G6R5_UNORM 64x32 (size 4096)
        ("rgb565 64x32 exact full", h_565, 0, 0, 64, 32, 0, true),
        ("rgb565 64x32 off=1 fails", h_565, 0, 0, 64, 32, 1, false),
        // 8-bpp R16G16B16A16_FLOAT 32x16 (size 4096)
        ("rgba16f 32x16 exact full", h_f16, 0, 0, 32, 16, 0, true),
        ("rgba16f 32x16 off=1 fails", h_f16, 0, 0, 32, 16, 1, false),
        // 4x4 DXT1 17x9 (stride 64, span 2*64+40=168, size 4096)
        (
            "dxt1 17x9 exact fit (off=3928, 3928+168=4096)",
            h_dxt1,
            0,
            0,
            17,
            9,
            3928,
            true,
        ),
        (
            "dxt1 17x9 1 byte past (off=3929)",
            h_dxt1,
            0,
            0,
            17,
            9,
            3929,
            false,
        ),
    ];

    for (name, handle, x, y, w, h, offset, ok) in cases {
        let bx = TransferBox {
            x,
            y,
            z: 0,
            w,
            h,
            d: 1,
        };
        let mut req = encode_transfer(handle, bx, 0, offset, 0, 0);
        let res = file.ioctl(DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &mut req, &mut mem);
        if ok {
            assert_eq!(res, Ok(()), "case '{name}' should succeed");
        } else {
            assert_eq!(res, Err(EINVAL), "case '{name}' should return EINVAL");
        }
    }
}

#[test]
fn transfer_property_classic_and_dumb_match_format_aware_oracle() {
    // Independent u128 format-aware transfer oracle (does not call `FormatLayout`).
    #[allow(clippy::too_many_arguments)]
    fn oracle_valid(
        res_w: u32,
        res_h: u32,
        res_d: u32,
        target: u32,
        last_level: u32,
        res_stride: u32,
        backing_size: u64,
        bw: u32,
        bh: u32,
        block_bytes: u32,
        bx: TransferBox,
        level: u32,
        offset: u32,
    ) -> bool {
        if bx.w == 0 || bx.h == 0 || bx.d == 0 || level > last_level {
            return false;
        }
        let mip_w = (res_w >> level).max(1);
        let mip_h = (res_h >> level).max(1);
        let mip_d = if target == 3 {
            (res_d >> level).max(1)
        } else {
            res_d
        };
        let (Some(xe), Some(ye), Some(ze)) = (
            bx.x.checked_add(bx.w),
            bx.y.checked_add(bx.h),
            bx.z.checked_add(bx.d),
        ) else {
            return false;
        };
        if xe > mip_w || ye > mip_h || ze > mip_d {
            return false;
        }
        let ceil_div = |n: u32, d: u32| -> u128 { u128::from(n).div_ceil(u128::from(d)) };
        let box_row_bytes = ceil_div(bx.w, bw) * u128::from(block_bytes);
        let box_block_rows = ceil_div(bx.h, bh);
        let mip_row_bytes = ceil_div(mip_w, bw) * u128::from(block_bytes);
        let row_stride = if level == 0 && res_stride != 0 {
            u128::from(res_stride).max(box_row_bytes)
        } else {
            mip_row_bytes
        };
        let slice_span = (box_block_rows - 1) * row_stride + box_row_bytes;
        let total_span = if bx.d == 1 {
            slice_span
        } else {
            let mip_block_rows = ceil_div(mip_h, bh);
            let layer_step = row_stride * mip_block_rows;
            u128::from(bx.d - 1) * layer_step + slice_span
        };
        u128::from(offset) + total_span <= u128::from(backing_size)
    }

    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    struct Fixture {
        name: &'static str,
        handle: u32,
        w: u32,
        h: u32,
        d: u32,
        target: u32,
        last_level: u32,
        stride: u32,
        size: u64,
        bw: u32,
        bh: u32,
        block_bytes: u32,
    }

    // Create representative minigbm classic resources + a 32-bpp dumb buffer.
    let mut r_dumb = [0u8; 32];
    put_u32(&mut r_dumb, 0, 16); // height
    put_u32(&mut r_dumb, 4, 32); // width
    put_u32(&mut r_dumb, 8, 32); // bpp
    file.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut r_dumb, &mut mem)
        .unwrap();
    let h_dumb = get_u32(&r_dumb, 16);

    let mut r_rgba_pad = encode_resource_create_full(2, 67, 0x000a, 50, 16, 1, 1, 1, 0, 0, 0, 256);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_rgba_pad, &mut mem)
        .unwrap();
    let h_rgba_pad = get_u32(&r_rgba_pad, 40);

    let mut r_r8 = encode_resource_create_full(2, 64, 0x0008, 32, 16, 1, 1, 1, 0, 0, 4096, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_r8, &mut mem)
        .unwrap();
    let h_r8 = get_u32(&r_r8, 40);

    let mut r_565 = encode_resource_create_full(3, 7, 0x000a, 16, 16, 4, 1, 1, 0, 0, 4096, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_565, &mut mem)
        .unwrap();
    let h_565 = get_u32(&r_565, 40);

    let mut r_dxt1 = encode_resource_create_full(2, 106, 0x0008, 17, 9, 1, 1, 1, 0, 0, 4096, 64);
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut r_dxt1, &mut mem)
        .unwrap();
    let h_dxt1 = get_u32(&r_dxt1, 40);

    let fixtures = [
        Fixture {
            name: "dumb-32bpp-32x16",
            handle: h_dumb,
            w: 32,
            h: 16,
            d: 1,
            target: 2,
            last_level: 0,
            stride: 128,
            size: 4096,
            bw: 1,
            bh: 1,
            block_bytes: 4,
        },
        Fixture {
            name: "classic-rgba8-padded-50x16",
            handle: h_rgba_pad,
            w: 50,
            h: 16,
            d: 1,
            target: 2,
            last_level: 1,
            stride: 256,
            size: 4096,
            bw: 1,
            bh: 1,
            block_bytes: 4,
        },
        Fixture {
            name: "classic-r8-32x16",
            handle: h_r8,
            w: 32,
            h: 16,
            d: 1,
            target: 2,
            last_level: 1,
            stride: 0,
            size: 4096,
            bw: 1,
            bh: 1,
            block_bytes: 1,
        },
        Fixture {
            name: "classic-rgb565-3d-16x16x4",
            handle: h_565,
            w: 16,
            h: 16,
            d: 4,
            target: 3,
            last_level: 1,
            stride: 0,
            size: 4096,
            bw: 1,
            bh: 1,
            block_bytes: 2,
        },
        Fixture {
            name: "classic-dxt1-padded-17x9",
            handle: h_dxt1,
            w: 17,
            h: 9,
            d: 1,
            target: 2,
            last_level: 1,
            stride: 64,
            size: 4096,
            bw: 4,
            bh: 4,
            block_bytes: 8,
        },
    ];

    let xs = [0u32, 1, 16, u32::MAX];
    let ws = [0u32, 1, 5, 16, 17, 32, 50, 51, u32::MAX];
    let hs = [0u32, 1, 4, 8, 9, 16, 17];
    let ds = [0u32, 1, 2, 4, 5];
    let levels = [0u32, 1, 2];
    let offsets = [
        0u32,
        56,
        57,
        2048,
        3896,
        3897,
        3928,
        3929,
        4095,
        4096,
        u32::MAX,
    ];

    let mut total_accepted = 0usize;
    for fx in &fixtures {
        let mut fx_accepted = 0usize;
        for &x in &xs {
            for &w in &ws {
                for &h in &hs {
                    for &d in &ds {
                        for &level in &levels {
                            for &offset in &offsets {
                                let bx = TransferBox {
                                    x,
                                    y: 0,
                                    z: 0,
                                    w,
                                    h,
                                    d,
                                };
                                let mut req = encode_transfer(fx.handle, bx, level, offset, 0, 0);
                                let res = file.ioctl(
                                    DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST,
                                    &mut req,
                                    &mut mem,
                                );
                                let expected = oracle_valid(
                                    fx.w,
                                    fx.h,
                                    fx.d,
                                    fx.target,
                                    fx.last_level,
                                    fx.stride,
                                    fx.size,
                                    fx.bw,
                                    fx.bh,
                                    fx.block_bytes,
                                    bx,
                                    level,
                                    offset,
                                );
                                assert_eq!(
                                    res.is_ok(),
                                    expected,
                                    "oracle mismatch on {}: bx={bx:?} level={level} off={offset} res={res:?}",
                                    fx.name
                                );
                                if res.is_ok() {
                                    fx_accepted += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(
            fx_accepted > 0,
            "fixture {} had zero accepted cases",
            fx.name
        );
        total_accepted += fx_accepted;
    }
    assert_eq!(
        device.with_backend(|b| b.transfers_to_host().len()),
        total_accepted
    );
}
