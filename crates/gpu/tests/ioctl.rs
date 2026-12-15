// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for `anzu-gpu` DRM and virtio-gpu ioctls, capability queries,
//! context initialization, and per-file GEM handle lifetimes.

use std::sync::Arc;

use anzu_abi::drm::{
    DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_CLIENT_CAP_ASPECT_RATIO, DRM_CLIENT_CAP_ATOMIC,
    DRM_CLIENT_CAP_STEREO_3D, DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_WRITEBACK_CONNECTORS,
    DRM_IOCTL_AUTH_MAGIC, DRM_IOCTL_BASE, DRM_IOCTL_DROP_MASTER, DRM_IOCTL_GEM_CLOSE,
    DRM_IOCTL_GET_CAP, DRM_IOCTL_GET_CLIENT, DRM_IOCTL_GET_MAGIC, DRM_IOCTL_GET_UNIQUE,
    DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_MAP_DUMB,
    DRM_IOCTL_SET_CLIENT_CAP, DRM_IOCTL_SET_MASTER, DRM_IOCTL_SET_VERSION, DRM_IOCTL_VERSION,
    DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_IOCTL_VIRTGPU_GETPARAM,
    DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT, VIRTGPU_CONTEXT_PARAM_CAPSET_ID,
    VIRTGPU_CONTEXT_PARAM_DEBUG_NAME, VIRTGPU_CONTEXT_PARAM_NUM_RINGS,
    VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK, VIRTGPU_DRM_CAPSET_CROSS_DOMAIN,
    VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, VIRTGPU_DRM_CAPSET_VIRGL, VIRTGPU_PARAM_3D_FEATURES,
    VIRTGPU_PARAM_CAPSET_QUERY_FIX, VIRTGPU_PARAM_CONTEXT_INIT, VIRTGPU_PARAM_CROSS_DEVICE,
    VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME, VIRTGPU_PARAM_HOST_VISIBLE, VIRTGPU_PARAM_RESOURCE_BLOB,
    VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs,
};
use anzu_abi::errno::{EACCES, EBUSY, EEXIST, EFAULT, EINVAL, ENOMEM, ENOSYS, ENOTTY, EOPNOTSUPP};
use anzu_gpu::{
    BackendFeatures, CapsetInfo, ContextInitParams, DEFAULT_CALLER_PID, DEVICE_UNIQUE, DRIVER_DATE,
    DRIVER_DESC, DRIVER_MAJOR, DRIVER_MINOR, DRIVER_NAME, DRIVER_PATCHLEVEL, DRM_IF_MAJOR,
    DRM_IF_MINOR, DrmCaller, DrmDevice, DrmFile, DrmNodeKind, FakeBackend, GemObject,
    MAX_DEBUG_NAME_LEN, NoMemory, OVERFLOW_UID, TestMemory,
};

fn put_u32(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn put_u64(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

fn get_i32(buf: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn get_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn encode_version(
    name_len: u64,
    name_ptr: u64,
    date_len: u64,
    date_ptr: u64,
    desc_len: u64,
    desc_ptr: u64,
) -> [u8; 64] {
    let mut buf = [0u8; 64];
    put_u64(&mut buf, 16, name_len);
    put_u64(&mut buf, 24, name_ptr);
    put_u64(&mut buf, 32, date_len);
    put_u64(&mut buf, 40, date_ptr);
    put_u64(&mut buf, 48, desc_len);
    put_u64(&mut buf, 56, desc_ptr);
    buf
}

fn encode_get_cap(capability: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    put_u64(&mut buf, 0, capability);
    buf
}

fn encode_gem_close(handle: u32) -> [u8; 8] {
    let mut buf = [0u8; 8];
    put_u32(&mut buf, 0, handle);
    buf
}

fn encode_getparam(param: u64, value_ptr: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    put_u64(&mut buf, 0, param);
    put_u64(&mut buf, 8, value_ptr);
    buf
}

fn encode_get_caps(cap_set_id: u32, cap_set_ver: u32, addr: u64, size: u32) -> [u8; 24] {
    let mut buf = [0u8; 24];
    put_u32(&mut buf, 0, cap_set_id);
    put_u32(&mut buf, 4, cap_set_ver);
    put_u64(&mut buf, 8, addr);
    put_u32(&mut buf, 16, size);
    buf
}

fn encode_context_init(num_params: u32, params_ptr: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    put_u32(&mut buf, 0, num_params);
    put_u64(&mut buf, 8, params_ptr);
    buf
}

fn alloc_ctx_params(mem: &mut TestMemory, entries: &[(u64, u64)]) -> u64 {
    let mut raw = vec![0u8; entries.len() * 16];
    for (i, &(param, value)) in entries.iter().enumerate() {
        put_u64(&mut raw, i * 16, param);
        put_u64(&mut raw, i * 16 + 8, value);
    }
    mem.alloc_bytes(&raw)
}

#[test]
fn drm_version_two_pass_truncation_and_faults() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();

    // Pass 1 (libdrm drmGetVersion pattern): zero lengths and NULL pointers.
    let mut ver = encode_version(0, 0, 0, 0, 0, 0);
    file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem).unwrap();
    assert_eq!(get_i32(&ver, 0), DRIVER_MAJOR);
    assert_eq!(get_i32(&ver, 4), DRIVER_MINOR);
    assert_eq!(get_i32(&ver, 8), DRIVER_PATCHLEVEL);
    assert_eq!(get_u64(&ver, 16), DRIVER_NAME.len() as u64);
    assert_eq!(get_u64(&ver, 32), DRIVER_DATE.len() as u64);
    assert_eq!(get_u64(&ver, 48), DRIVER_DESC.len() as u64);

    // Pass 2: allocate buffers with trailing sentinel bytes to verify exact lengths.
    let name_addr = mem.alloc_bytes(&[0xaa; 16]);
    let date_addr = mem.alloc_bytes(&[0xbb; 8]);
    let desc_addr = mem.alloc_bytes(&[0xcc; 16]);
    let mut ver = encode_version(
        DRIVER_NAME.len() as u64,
        name_addr,
        DRIVER_DATE.len() as u64,
        date_addr,
        DRIVER_DESC.len() as u64,
        desc_addr,
    );
    file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem).unwrap();
    assert_eq!(
        mem.read_vec(name_addr, DRIVER_NAME.len()).unwrap(),
        b"virtio_gpu"
    );
    assert_eq!(
        mem.read_vec(name_addr + DRIVER_NAME.len() as u64, 1)
            .unwrap(),
        [0xaa]
    );
    assert_eq!(mem.read_vec(date_addr, DRIVER_DATE.len()).unwrap(), b"0");
    assert_eq!(
        mem.read_vec(desc_addr, DRIVER_DESC.len()).unwrap(),
        b"virtio GPU"
    );

    // Truncated buffer copies the prefix and still returns the full length.
    let short_addr = mem.alloc_bytes(&[0x55; 8]);
    let mut ver = encode_version(4, short_addr, 0, 0, 0, 0);
    file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem).unwrap();
    assert_eq!(get_u64(&ver, 16), DRIVER_NAME.len() as u64);
    assert_eq!(mem.read_vec(short_addr, 5).unwrap(), b"virt\x55");

    // Non-zero length with NULL pointer does not fault (`drm_copy_field`).
    let mut ver = encode_version(32, 0, 32, 0, 32, 0);
    file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem).unwrap();
    assert_eq!(get_u64(&ver, 16), DRIVER_NAME.len() as u64);

    // Zero length with invalid non-zero pointer does not fault (`if (len && buf)`).
    let mut ver = encode_version(0, 0xdead_beef, 0, 0, 0, 0);
    file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem).unwrap();

    // Non-zero length with unmapped or read-only pointer returns EFAULT.
    let mut ver = encode_version(10, 0xdead_beef, 0, 0, 0, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem),
        Err(EFAULT)
    );

    let ro_addr = mem.alloc_readonly(&[0u8; 16]);
    let mut ver = encode_version(10, ro_addr, 0, 0, 0, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VERSION, &mut ver, &mut mem),
        Err(EFAULT)
    );
}

#[test]
fn drm_get_cap_render_kms_and_errors() {
    let mut file = DrmFile::new(FakeBackend::new());

    let query = |file: &mut DrmFile<FakeBackend>, cap: u32| -> Result<u64, i64> {
        let mut arg = encode_get_cap(u64::from(cap));
        // Pre-fill value with non-zero to ensure drm_getcap clears it first.
        put_u64(&mut arg, 8, 0xfeed_face);
        file.ioctl(DRM_IOCTL_GET_CAP, &mut arg, &mut NoMemory)?;
        Ok(get_u64(&arg, 8))
    };

    assert_eq!(query(&mut file, DRM_CAP_TIMESTAMP_MONOTONIC), Ok(1));
    assert_eq!(
        query(&mut file, DRM_CAP_PRIME),
        Ok(u64::from(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT))
    );
    assert_eq!(query(&mut file, DRM_CAP_SYNCOBJ), Ok(1));
    assert_eq!(query(&mut file, DRM_CAP_SYNCOBJ_TIMELINE), Ok(1));
    assert_eq!(query(&mut file, DRM_CAP_DUMB_BUFFER), Ok(1));
    assert_eq!(query(&mut file, DRM_CAP_VBLANK_HIGH_CRTC), Ok(1));
    assert_eq!(query(&mut file, DRM_CAP_DUMB_PREFERRED_DEPTH), Ok(0));
    assert_eq!(query(&mut file, DRM_CAP_DUMB_PREFER_SHADOW), Ok(0));
    assert_eq!(query(&mut file, DRM_CAP_ASYNC_PAGE_FLIP), Ok(0));
    assert_eq!(query(&mut file, DRM_CAP_PAGE_FLIP_TARGET), Ok(0));
    assert_eq!(query(&mut file, DRM_CAP_CURSOR_WIDTH), Ok(64));
    assert_eq!(query(&mut file, DRM_CAP_CURSOR_HEIGHT), Ok(64));
    assert_eq!(query(&mut file, DRM_CAP_ADDFB2_MODIFIERS), Ok(0));
    assert_eq!(query(&mut file, DRM_CAP_CRTC_IN_VBLANK_EVENT), Ok(1));
    assert_eq!(query(&mut file, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP), Ok(0));

    // Unknown capability returns EINVAL and zeroes `value`.
    let mut arg = encode_get_cap(999);
    put_u64(&mut arg, 8, 0x1234);
    assert_eq!(
        file.ioctl(DRM_IOCTL_GET_CAP, &mut arg, &mut NoMemory),
        Err(EINVAL)
    );
    assert_eq!(get_u64(&arg, 8), 0);

    // Without DRIVER_MODESET, KMS caps return EOPNOTSUPP while render caps work.
    let render_only = FakeBackend::new().with_features(BackendFeatures {
        has_modeset: false,
        has_syncobj: false,
        has_syncobj_timeline: false,
        ..BackendFeatures::default()
    });
    let mut ro_file = DrmFile::new(render_only);
    assert_eq!(query(&mut ro_file, DRM_CAP_TIMESTAMP_MONOTONIC), Ok(1));
    assert_eq!(
        query(&mut ro_file, DRM_CAP_PRIME),
        Ok(u64::from(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT))
    );
    assert_eq!(query(&mut ro_file, DRM_CAP_SYNCOBJ), Ok(0));
    assert_eq!(query(&mut ro_file, DRM_CAP_DUMB_BUFFER), Err(EOPNOTSUPP));
}

#[test]
fn virtgpu_getparam_all_params_and_errors() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();

    // Allocate 8 bytes with sentinel in upper 4 bytes to verify `sizeof(int)` write.
    let out_addr = mem.alloc_bytes(&[0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd]);

    let getparam = |file: &mut DrmFile<FakeBackend>, mem: &mut TestMemory, param: u32| -> i32 {
        let mut arg = encode_getparam(u64::from(param), out_addr);
        file.ioctl(DRM_IOCTL_VIRTGPU_GETPARAM, &mut arg, mem)
            .unwrap();
        let bytes = mem.read_vec(out_addr, 8).unwrap();
        // Upper 4 bytes must remain untouched (Linux copies `sizeof(int)`).
        assert_eq!(&bytes[4..8], &[0xaa, 0xbb, 0xcc, 0xdd]);
        i32::from_le_bytes(bytes[0..4].try_into().unwrap())
    };

    assert_eq!(getparam(&mut file, &mut mem, VIRTGPU_PARAM_3D_FEATURES), 1);
    assert_eq!(
        getparam(&mut file, &mut mem, VIRTGPU_PARAM_CAPSET_QUERY_FIX),
        1
    );
    assert_eq!(
        getparam(&mut file, &mut mem, VIRTGPU_PARAM_RESOURCE_BLOB),
        1
    );
    assert_eq!(getparam(&mut file, &mut mem, VIRTGPU_PARAM_HOST_VISIBLE), 1);
    assert_eq!(getparam(&mut file, &mut mem, VIRTGPU_PARAM_CROSS_DEVICE), 0);
    assert_eq!(getparam(&mut file, &mut mem, VIRTGPU_PARAM_CONTEXT_INIT), 1);
    assert_eq!(
        getparam(&mut file, &mut mem, VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME),
        1
    );
    let expected_mask =
        (1i32 << VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN) | (1i32 << VIRTGPU_DRM_CAPSET_CROSS_DOMAIN);
    assert_eq!(
        getparam(&mut file, &mut mem, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs),
        expected_mask
    );

    // Toggling backend features reflects in GETPARAM; CAPSET_QUERY_FIX stays 1.
    let minimal = FakeBackend::new()
        .with_features(BackendFeatures {
            has_virgl_3d: false,
            has_resource_blob: false,
            has_host_visible: false,
            has_cross_device: true,
            has_context_init: false,
            ..BackendFeatures::default()
        })
        .without_capsets();
    let mut min_file = DrmFile::new(minimal);
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_3D_FEATURES),
        0
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_CAPSET_QUERY_FIX),
        1
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_RESOURCE_BLOB),
        0
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_HOST_VISIBLE),
        0
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_CROSS_DEVICE),
        1
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_CONTEXT_INIT),
        0
    );
    assert_eq!(
        getparam(&mut min_file, &mut mem, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs),
        0
    );

    // Unknown param returns EINVAL even with NULL output pointer.
    let mut bad_param = encode_getparam(99, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GETPARAM, &mut bad_param, &mut mem),
        Err(EINVAL)
    );

    // Valid param with bad or read-only output pointer returns EFAULT.
    let mut bad_ptr = encode_getparam(u64::from(VIRTGPU_PARAM_3D_FEATURES), 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GETPARAM, &mut bad_ptr, &mut mem),
        Err(EFAULT)
    );
    let ro_addr = mem.alloc_readonly(&[0u8; 8]);
    let mut ro_ptr = encode_getparam(u64::from(VIRTGPU_PARAM_3D_FEATURES), ro_addr);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GETPARAM, &mut ro_ptr, &mut mem),
        Err(EFAULT)
    );
}

#[test]
fn virtgpu_get_caps_versions_sizing_and_errors() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();

    // Version 0 and Version 1 of GFXSTREAM_VULKAN.
    let buf0 = mem.alloc(16);
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 0, buf0, 16);
    file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(mem.read_vec(buf0, 16).unwrap(), b"gfxstream-vk-v0!");

    let buf1 = mem.alloc(16);
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 1, buf1, 16);
    file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(mem.read_vec(buf1, 16).unwrap(), b"gfxstream-vk-v1!");

    // Caller asks for fewer bytes than max_size: truncates cleanly.
    let small_buf = mem.alloc_bytes(&[0xee; 10]);
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, 0, small_buf, 5);
    file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(mem.read_vec(small_buf, 6).unwrap(), b"cross\xee");

    // Caller asks for more bytes than max_size: copies max_size bytes only.
    let big_buf = mem.alloc_bytes(&[0xdd; 16]);
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, 0, big_buf, 16);
    file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(mem.read_vec(big_buf, 9).unwrap(), b"crossdom\xdd");

    // Short backend payload is zero-padded up to min(args.size, max_size).
    let mut short_backend = FakeBackend::new();
    short_backend.add_capset(
        CapsetInfo {
            id: VIRTGPU_DRM_CAPSET_CROSS_DOMAIN,
            max_version: 0,
            max_size: 8,
        },
        0,
        b"hi".to_vec(),
    );
    let mut short_file = DrmFile::new(short_backend);
    let pad_buf = mem.alloc_bytes(&[0xff; 8]);
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_CROSS_DOMAIN, 0, pad_buf, 8);
    short_file
        .ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(mem.read_vec(pad_buf, 8).unwrap(), b"hi\0\0\0\0\0\0");

    // Error cases per `drivers/gpu/drm/virtio/virtgpu_ioctl.c`:
    // 1. size == 0 -> EINVAL
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 0, buf0, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem),
        Err(EINVAL)
    );
    // 2. unsupported capset id -> EINVAL
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_VIRGL, 0, buf0, 16);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem),
        Err(EINVAL)
    );
    // 3. version > max_version -> EINVAL
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 2, buf0, 16);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem),
        Err(EINVAL)
    );
    // 4. invalid destination address -> EFAULT
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 0, 0, 16);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem),
        Err(EFAULT)
    );
    // 5. no capsets advertised -> ENOSYS (checked before size == 0)
    let mut no_caps_file = DrmFile::new(FakeBackend::new().without_capsets());
    let mut arg = encode_get_caps(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN, 0, buf0, 0);
    assert_eq!(
        no_caps_file.ioctl(DRM_IOCTL_VIRTGPU_GET_CAPS, &mut arg, &mut mem),
        Err(ENOSYS)
    );
}

#[test]
fn virtgpu_context_init_valid_second_init_and_bad_context_type() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file = device.open();
    let mut mem = TestMemory::new();

    // Bad context type (unsupported capset ID): EINVAL, and does not poison the file.
    let bad_type_params = alloc_ctx_params(
        &mut mem,
        &[(
            u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID),
            u64::from(VIRTGPU_DRM_CAPSET_VIRGL),
        )],
    );
    let mut arg = encode_context_init(1, bad_type_params);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );
    assert!(file.context().is_none());

    // Capset ID > MAX_CAPSET_ID (63) -> EINVAL.
    let huge_capset = alloc_ctx_params(
        &mut mem,
        &[(u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID), 64)],
    );
    let mut arg = encode_context_init(1, huge_capset);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // Valid context init with all 4 parameters.
    let dbg_addr = mem.alloc_bytes(b"gfxstream-test\0");
    let valid_params = alloc_ctx_params(
        &mut mem,
        &[
            (
                u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID),
                u64::from(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN),
            ),
            (u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS), 4),
            (u64::from(VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK), 0b101),
            (u64::from(VIRTGPU_CONTEXT_PARAM_DEBUG_NAME), dbg_addr),
        ],
    );
    let mut arg = encode_context_init(4, valid_params);
    file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem)
        .unwrap();

    let expected = ContextInitParams {
        ctx_id: 1,
        capset_id: Some(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN),
        num_rings: 4,
        poll_rings_mask: 0b101,
        debug_name: Some("gfxstream-test".to_string()),
    };
    assert_eq!(file.context(), Some(&expected));
    assert_eq!(
        device.with_backend(|b| b.created_contexts().to_vec()),
        vec![expected]
    );

    // Second CONTEXT_INIT on the same file returns EEXIST (`virtgpu_ioctl.c`).
    let mut second = encode_context_init(1, valid_params);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut second, &mut mem),
        Err(EEXIST)
    );
    assert_eq!(device.with_backend(|b| b.created_contexts().len()), 1);

    // Dropping the file destroys its context and frees ctx_id 1 for reuse.
    drop(file);
    assert_eq!(
        device.with_backend(|b| b.destroyed_contexts().to_vec()),
        vec![1]
    );
    let next_file = device.open();
    assert_eq!(next_file.ctx_id(), Some(1));
}

#[test]
fn virtgpu_context_init_validation_edge_cases() {
    let mut mem = TestMemory::new();

    // num_params == 0 with NULL pointer succeeds; second call returns EEXIST.
    let mut file = DrmFile::new(FakeBackend::new());
    let mut arg = encode_context_init(0, 0);
    file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(file.context().unwrap().capset_id, None);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EEXIST)
    );

    // num_params > 4 -> EINVAL.
    let mut file = DrmFile::new(FakeBackend::new());
    let mut arg = encode_context_init(5, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // Bad ctx_set_params pointer -> EFAULT.
    let mut arg = encode_context_init(1, 0);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EFAULT)
    );

    // Unknown param -> EINVAL.
    let p = alloc_ctx_params(&mut mem, &[(99, 0)]);
    let mut arg = encode_context_init(1, p);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // Duplicate CAPSET_ID -> EINVAL.
    let p = alloc_ctx_params(
        &mut mem,
        &[
            (
                u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID),
                u64::from(VIRTGPU_DRM_CAPSET_CROSS_DOMAIN),
            ),
            (
                u64::from(VIRTGPU_CONTEXT_PARAM_CAPSET_ID),
                u64::from(VIRTGPU_DRM_CAPSET_GFXSTREAM_VULKAN),
            ),
        ],
    );
    let mut arg = encode_context_init(2, p);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // NUM_RINGS > MAX_RINGS (64) -> EINVAL.
    let p = alloc_ctx_params(
        &mut mem,
        &[(u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS), 65)],
    );
    let mut arg = encode_context_init(1, p);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // POLL_RINGS_MASK with bit outside num_rings -> EINVAL.
    let p = alloc_ctx_params(
        &mut mem,
        &[
            (u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS), 2),
            (u64::from(VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK), 0b100),
        ],
    );
    let mut arg = encode_context_init(2, p);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // Bad DEBUG_NAME pointer -> EFAULT.
    let p = alloc_ctx_params(
        &mut mem,
        &[(u64::from(VIRTGPU_CONTEXT_PARAM_DEBUG_NAME), 0)],
    );
    let mut arg = encode_context_init(1, p);
    assert_eq!(
        file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EFAULT)
    );

    // Long DEBUG_NAME truncated to MAX_DEBUG_NAME_LEN (64 bytes) and 64 rings with u64::MAX mask.
    let long_name = vec![b'a'; 100];
    let long_addr = mem.alloc_bytes(&long_name);
    let p = alloc_ctx_params(
        &mut mem,
        &[
            (u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS), 64),
            (u64::from(VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK), u64::MAX),
            (u64::from(VIRTGPU_CONTEXT_PARAM_DEBUG_NAME), long_addr),
        ],
    );
    let mut arg = encode_context_init(3, p);
    file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem)
        .unwrap();
    assert_eq!(
        file.context().unwrap().debug_name.as_deref().map(str::len),
        Some(MAX_DEBUG_NAME_LEN)
    );

    // Disabled context_init or 3D -> EINVAL.
    let mut no_ctx = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_context_init: false,
        ..BackendFeatures::default()
    }));
    let mut arg = encode_context_init(0, 0);
    assert_eq!(
        no_ctx.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    let mut no_3d = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    assert_eq!(
        no_3d.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(EINVAL)
    );

    // Backend error propagates without marking the context created.
    let mut failing_backend = FakeBackend::new();
    failing_backend.set_fail_create_context(Some(ENOMEM));
    let device = DrmDevice::new(failing_backend);
    let mut fail_file = device.open();
    let mut arg = encode_context_init(0, 0);
    assert_eq!(
        fail_file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, &mut mem),
        Err(ENOMEM)
    );
    assert!(fail_file.context().is_none());
    drop(fail_file);
    assert!(device.with_backend(|b| b.destroyed_contexts().is_empty()));
}

#[test]
fn gem_handle_table_isolation_reuse_and_close() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut file_a = device.open();
    let mut file_b = device.open();

    // Distinct per-file ctx_ids.
    assert_eq!(file_a.ctx_id(), Some(1));
    assert_eq!(file_b.ctx_id(), Some(2));

    let res1 = Arc::new(GemObject::new(101, 4096));
    let res2 = Arc::new(GemObject::new(102, 8192));

    let h1 = file_a.insert_gem_object(Arc::clone(&res1));
    let h2 = file_a.insert_gem_object(Arc::clone(&res2));
    assert_eq!(h1, 1);
    assert_eq!(h2, 2);
    assert_eq!(file_a.gem_handle_count(), 2);

    // Share res1 into file_b under file_b's independent handle table.
    let hb1 = file_b.insert_gem_object(Arc::clone(&res1));
    assert_eq!(hb1, 1);
    drop(res1);
    drop(res2);

    // Closing handle 0 or an unknown handle returns EINVAL (`drivers/gpu/drm/drm_gem.c`).
    let mut close0 = encode_gem_close(0);
    assert_eq!(
        file_a.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close0, &mut NoMemory),
        Err(EINVAL)
    );
    let mut close_missing = encode_gem_close(99);
    assert_eq!(
        file_a.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_missing, &mut NoMemory),
        Err(EINVAL)
    );
    // Handle 2 exists in file_a, not in file_b.
    let mut close_other = encode_gem_close(h2);
    assert_eq!(
        file_b.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_other, &mut NoMemory),
        Err(EINVAL)
    );

    // Closing h1 in file_a keeps resource 101 alive because file_b still holds it.
    let mut close_h1 = encode_gem_close(h1);
    file_a
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_h1, &mut NoMemory)
        .unwrap();
    assert!(file_a.gem_object(h1).is_none());
    assert!(device.with_backend(|b| b.destroyed_resources().is_empty()));

    // Double close returns EINVAL.
    assert_eq!(
        file_a.ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_h1, &mut NoMemory),
        Err(EINVAL)
    );

    // Lowest freed handle (1) is reused on next insertion (IDR semantics).
    let res3 = Arc::new(GemObject::new(103, 4096));
    assert_eq!(file_a.insert_gem_object(res3), 1);

    // Closing hb1 in file_b drops the last reference to resource 101.
    let mut close_hb1 = encode_gem_close(hb1);
    file_b
        .ioctl(DRM_IOCTL_GEM_CLOSE, &mut close_hb1, &mut NoMemory)
        .unwrap();
    assert_eq!(
        device.with_backend(|b| b.destroyed_resources().to_vec()),
        vec![101]
    );

    // Dropping file_a releases its remaining handles (resources 103 and 102).
    drop(file_a);
    let mut destroyed = device.with_backend(|b| b.destroyed_resources().to_vec());
    destroyed.sort_unstable();
    assert_eq!(destroyed, vec![101, 102, 103]);
}

#[test]
fn unknown_ioctls_and_struct_size_compatibility() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut buf = [0u8; 64];

    // Non-DRM ioctl type ('T' = 0x54, TCGETS) -> ENOTTY (`drivers/gpu/drm/drm_ioctl.c`).
    assert_eq!(file.ioctl(0x5401, &mut buf, &mut NoMemory), Err(ENOTTY));

    // Unknown DRM core ioctl (type 'd', nr 0x3f) -> EINVAL.
    let unknown_core = (u32::from(DRM_IOCTL_BASE) << 8) | 0x3f;
    assert_eq!(
        file.ioctl(unknown_core, &mut buf, &mut NoMemory),
        Err(EINVAL)
    );

    // Unknown DRM driver ioctl (type 'd', nr 0x9f in 0x40..0xa0) -> EINVAL.
    let unknown_drv = (3u32 << 30) | (16u32 << 16) | (u32::from(DRM_IOCTL_BASE) << 8) | 0x9f;
    assert_eq!(
        file.ioctl(unknown_drv, &mut buf, &mut NoMemory),
        Err(EINVAL)
    );

    // Argument slice smaller than `_IOC_SIZE(request)` -> EINVAL.
    let mut too_small = [0u8; 4];
    assert_eq!(
        file.ioctl(DRM_IOCTL_GET_CAP, &mut too_small, &mut NoMemory),
        Err(EINVAL)
    );

    // Shorter user struct size in request (older ABI): zero-extended in, truncated out.
    let short_version_cmd = (3u32 << 30) | (12u32 << 16) | (u32::from(DRM_IOCTL_BASE) << 8);
    let mut short_buf = [0xffu8; 12];
    file.ioctl(short_version_cmd, &mut short_buf, &mut NoMemory)
        .unwrap();
    assert_eq!(get_i32(&short_buf, 0), DRIVER_MAJOR);
    assert_eq!(get_i32(&short_buf, 4), DRIVER_MINOR);
    assert_eq!(get_i32(&short_buf, 8), DRIVER_PATCHLEVEL);

    // Larger user struct size in request (newer ABI): trailing output bytes zero-padded.
    let long_getcap_cmd = (3u32 << 30) | (24u32 << 16) | (u32::from(DRM_IOCTL_BASE) << 8) | 0x0c;
    let mut long_buf = [0xeeu8; 24];
    put_u64(&mut long_buf, 0, u64::from(DRM_CAP_TIMESTAMP_MONOTONIC));
    file.ioctl(long_getcap_cmd, &mut long_buf, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&long_buf, 8), 1);
    assert_eq!(&long_buf[16..24], &[0u8; 8]);
}

fn put_i32(buf: &mut [u8], offset: usize, val: i32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn encode_set_version(di_maj: i32, di_min: i32, dd_maj: i32, dd_min: i32) -> [u8; 16] {
    let mut buf = [0u8; 16];
    put_i32(&mut buf, 0, di_maj);
    put_i32(&mut buf, 4, di_min);
    put_i32(&mut buf, 8, dd_maj);
    put_i32(&mut buf, 12, dd_min);
    buf
}

fn encode_set_client_cap(cap: u64, val: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    put_u64(&mut buf, 0, cap);
    put_u64(&mut buf, 8, val);
    buf
}

#[test]
fn render_node_rejects_primary_and_master_ioctls_with_eacces() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut render = device.open_render();
    let mut mem = TestMemory::new();

    assert_eq!(render.node_kind(), DrmNodeKind::Render);
    assert!(!render.is_master());
    assert!(render.is_authenticated());

    // Render nodes reject primary-only, dumb-buffer, GET_CLIENT, and master
    // ioctls with EACCES (`drivers/gpu/drm/drm_ioctl.c`, `drm_ioctls[]` table
    // and `drm_ioctl_permit`).
    let mut uniq = [0u8; 16];
    assert_eq!(
        render.ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem),
        Err(EACCES)
    );
    let mut auth = [0u8; 4];
    assert_eq!(
        render.ioctl(DRM_IOCTL_GET_MAGIC, &mut auth, &mut NoMemory),
        Err(EACCES)
    );
    assert_eq!(
        render.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut auth, &mut NoMemory),
        Err(EACCES)
    );
    let mut client = [0u8; 40];
    put_i32(&mut client, 0, 0);
    assert_eq!(
        render.ioctl(DRM_IOCTL_GET_CLIENT, &mut client, &mut NoMemory),
        Err(EACCES)
    );
    let mut create_dumb = [0u8; 32];
    put_u32(&mut create_dumb, 0, 64);
    put_u32(&mut create_dumb, 4, 64);
    put_u32(&mut create_dumb, 8, 32);
    assert_eq!(
        render.ioctl(DRM_IOCTL_MODE_CREATE_DUMB, &mut create_dumb, &mut NoMemory),
        Err(EACCES)
    );
    let mut map_dumb = [0u8; 16];
    assert_eq!(
        render.ioctl(DRM_IOCTL_MODE_MAP_DUMB, &mut map_dumb, &mut NoMemory),
        Err(EACCES)
    );
    let mut destroy_dumb = [0u8; 4];
    assert_eq!(
        render.ioctl(
            DRM_IOCTL_MODE_DESTROY_DUMB,
            &mut destroy_dumb,
            &mut NoMemory
        ),
        Err(EACCES)
    );
    let mut sv = encode_set_version(1, 4, -1, -1);
    assert_eq!(
        render.ioctl(DRM_IOCTL_SET_VERSION, &mut sv, &mut NoMemory),
        Err(EACCES)
    );
    let mut cap = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_UNIVERSAL_PLANES), 1);
    assert_eq!(
        render.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut cap, &mut NoMemory),
        Err(EACCES)
    );
    assert_eq!(
        render.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory),
        Err(EACCES)
    );
    assert_eq!(
        render.ioctl(DRM_IOCTL_DROP_MASTER, &mut [], &mut NoMemory),
        Err(EACCES)
    );
}

#[test]
fn primary_node_get_unique_set_version_magic_auth_and_get_client() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut primary1 = device.open_primary();
    let mut primary2 = device.open_primary();
    let mut mem = TestMemory::new();

    assert_eq!(primary1.node_kind(), DrmNodeKind::Primary);
    assert!(primary1.is_master());
    assert!(primary1.is_authenticated());
    assert!(!primary2.is_master());
    assert!(!primary2.is_authenticated());

    // `GET_UNIQUE` starts empty until `SET_VERSION` (1.4+) runs `drm_set_busid`
    // (`drivers/gpu/drm/drm_ioctl.c`, `drm_getunique`).
    let mut uniq = [0u8; 16];
    let sentinel = mem.alloc_bytes(&[0xcc; 32]);
    put_u64(&mut uniq, 0, 32);
    put_u64(&mut uniq, 8, sentinel);
    primary1
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem)
        .unwrap();
    assert_eq!(get_u64(&uniq, 0), 0);
    assert_eq!(mem.read_vec(sentinel, 4).unwrap(), [0xcc; 4]);

    // `SET_VERSION`: non-master gets EACCES; invalid interface version returns
    // EINVAL while still writing back current interface/driver versions and
    // leaving master->unique unset.
    let mut sv = encode_set_version(DRM_IF_MAJOR, DRM_IF_MINOR, -1, -1);
    assert_eq!(
        primary2.ioctl(DRM_IOCTL_SET_VERSION, &mut sv, &mut NoMemory),
        Err(EACCES)
    );
    let mut bad_sv = encode_set_version(2, 0, -1, -1);
    assert_eq!(
        primary1.ioctl(DRM_IOCTL_SET_VERSION, &mut bad_sv, &mut NoMemory),
        Err(EINVAL)
    );
    assert_eq!(get_i32(&bad_sv, 0), DRM_IF_MAJOR);
    assert_eq!(get_i32(&bad_sv, 4), DRM_IF_MINOR);
    assert_eq!(get_i32(&bad_sv, 8), DRIVER_MAJOR);
    assert_eq!(get_i32(&bad_sv, 12), DRIVER_MINOR);

    // Master unique is still empty after failed interface SET_VERSION.
    let mut uniq_check = [0u8; 16];
    primary1
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq_check, &mut mem)
        .unwrap();
    assert_eq!(get_u64(&uniq_check, 0), 0);

    // Fresh masters verify Linux 6.12 `drm_setversion` bus-ID threshold (1.1+):
    // - 1.0 leaves master->unique empty.
    let dev_v10 = DrmDevice::new(FakeBackend::new());
    let mut m10 = dev_v10.open_primary();
    let mut sv10 = encode_set_version(1, 0, -1, -1);
    m10.ioctl(DRM_IOCTL_SET_VERSION, &mut sv10, &mut NoMemory)
        .unwrap();
    let mut u10 = [0u8; 16];
    m10.ioctl(DRM_IOCTL_GET_UNIQUE, &mut u10, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&u10, 0), 0);

    // - 1.1 initializes master->unique.
    let dev_v11 = DrmDevice::new(FakeBackend::new());
    let mut m11 = dev_v11.open_primary();
    let mut sv11 = encode_set_version(1, 1, -1, -1);
    m11.ioctl(DRM_IOCTL_SET_VERSION, &mut sv11, &mut NoMemory)
        .unwrap();
    let mut u11 = [0u8; 16];
    m11.ioctl(DRM_IOCTL_GET_UNIQUE, &mut u11, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&u11, 0), DEVICE_UNIQUE.len() as u64);

    // - 1.3 initializes master->unique.
    let dev_v13 = DrmDevice::new(FakeBackend::new());
    let mut m13 = dev_v13.open_primary();
    let mut sv13 = encode_set_version(1, 3, -1, -1);
    m13.ioctl(DRM_IOCTL_SET_VERSION, &mut sv13, &mut NoMemory)
        .unwrap();
    let mut u13 = [0u8; 16];
    m13.ioctl(DRM_IOCTL_GET_UNIQUE, &mut u13, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&u13, 0), DEVICE_UNIQUE.len() as u64);

    // - Valid interface (1.1+) with invalid driver version sets master->unique
    //   before failing `dd_major`/`dd_minor` validation (`drm_setversion`).
    let dev_bad_dd = DrmDevice::new(FakeBackend::new());
    let mut m_bad_dd = dev_bad_dd.open_primary();
    let mut sv_bad_dd = encode_set_version(1, 1, 99, -1);
    assert_eq!(
        m_bad_dd.ioctl(DRM_IOCTL_SET_VERSION, &mut sv_bad_dd, &mut NoMemory),
        Err(EINVAL)
    );
    assert_eq!(get_i32(&sv_bad_dd, 0), DRM_IF_MAJOR);
    assert_eq!(get_i32(&sv_bad_dd, 4), DRM_IF_MINOR);
    assert_eq!(get_i32(&sv_bad_dd, 8), DRIVER_MAJOR);
    assert_eq!(get_i32(&sv_bad_dd, 12), DRIVER_MINOR);
    let mut u_bad_dd = [0u8; 16];
    m_bad_dd
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut u_bad_dd, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&u_bad_dd, 0), DEVICE_UNIQUE.len() as u64);

    // Valid SET_VERSION(1, 4, -1, -1) populates master->unique on primary1.
    primary1
        .ioctl(DRM_IOCTL_SET_VERSION, &mut sv, &mut NoMemory)
        .unwrap();
    assert_eq!(get_i32(&sv, 0), DRM_IF_MAJOR);
    assert_eq!(get_i32(&sv, 4), DRM_IF_MINOR);
    assert_eq!(get_i32(&sv, 8), DRIVER_MAJOR);
    assert_eq!(get_i32(&sv, 12), DRIVER_MINOR);

    // `GET_UNIQUE` after negotiation:
    // 1. Query length with 0 capacity.
    let mut uniq = [0u8; 16];
    primary1
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem)
        .unwrap();
    assert_eq!(get_u64(&uniq, 0), DEVICE_UNIQUE.len() as u64);

    // 2. Short buffer: updates unique_len and leaves guest buffer untouched.
    let short_dst = mem.alloc_bytes(&[0x55; 8]);
    put_u64(&mut uniq, 0, 3);
    put_u64(&mut uniq, 8, short_dst);
    primary2
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem)
        .unwrap();
    assert_eq!(get_u64(&uniq, 0), DEVICE_UNIQUE.len() as u64);
    assert_eq!(mem.read_vec(short_dst, 8).unwrap(), [0x55; 8]);

    // 3. Invalid pointer with short capacity does NOT fault (no copy attempted).
    put_u64(&mut uniq, 0, 3);
    put_u64(&mut uniq, 8, 0xdead_beef);
    primary1
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem)
        .unwrap();
    assert_eq!(get_u64(&uniq, 0), DEVICE_UNIQUE.len() as u64);

    // 4. Invalid pointer with sufficient capacity faults with EFAULT.
    put_u64(&mut uniq, 0, DEVICE_UNIQUE.len() as u64);
    put_u64(&mut uniq, 8, 0xdead_beef);
    assert_eq!(
        primary1.ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem),
        Err(EFAULT)
    );

    // 5. Sufficient valid buffer receives the entire unique string.
    let dst = mem.alloc_bytes(&[0xaa; 32]);
    put_u64(&mut uniq, 0, DEVICE_UNIQUE.len() as u64);
    put_u64(&mut uniq, 8, dst);
    primary1
        .ioctl(DRM_IOCTL_GET_UNIQUE, &mut uniq, &mut mem)
        .unwrap();
    assert_eq!(
        mem.read_vec(dst, DEVICE_UNIQUE.len()).unwrap(),
        DEVICE_UNIQUE.as_bytes()
    );
    assert_eq!(
        mem.read_vec(dst + DEVICE_UNIQUE.len() as u64, 1).unwrap(),
        [0xaa]
    );

    // `GET_CLIENT` on primary reports auth, guest caller PID, and overflowuid (65534),
    // distinguishing two different guest callers invoking the same DrmFile.
    let mut client = [0u8; 40];
    put_i32(&mut client, 0, 0);
    primary2
        .ioctl_with_caller(
            DRM_IOCTL_GET_CLIENT,
            &mut client,
            &mut NoMemory,
            DrmCaller::new(1001),
        )
        .unwrap();
    assert_eq!(get_i32(&client, 4), 0); // unauthenticated
    assert_eq!(get_u64(&client, 8), 1001);
    assert_eq!(get_u64(&client, 16), OVERFLOW_UID);
    assert_eq!(get_u64(&client, 24), 0);
    assert_eq!(get_u64(&client, 32), 0);

    put_i32(&mut client, 0, 0);
    primary2
        .ioctl_with_caller(
            DRM_IOCTL_GET_CLIENT,
            &mut client,
            &mut NoMemory,
            DrmCaller::new(2002),
        )
        .unwrap();
    assert_eq!(get_i32(&client, 4), 0);
    assert_eq!(get_u64(&client, 8), 2002);
    assert_eq!(get_u64(&client, 16), OVERFLOW_UID);

    put_i32(&mut client, 0, 0);
    primary2
        .ioctl(DRM_IOCTL_GET_CLIENT, &mut client, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u64(&client, 8), u64::from(DEFAULT_CALLER_PID));

    put_i32(&mut client, 0, 1);
    assert_eq!(
        primary2.ioctl(DRM_IOCTL_GET_CLIENT, &mut client, &mut NoMemory),
        Err(EINVAL)
    );

    // `GET_MAGIC` / `AUTH_MAGIC` flow (`drivers/gpu/drm/drm_auth.c`).
    let mut auth = [0u8; 4];
    primary2
        .ioctl(DRM_IOCTL_GET_MAGIC, &mut auth, &mut NoMemory)
        .unwrap();
    let magic = get_u32(&auth, 0);
    assert_ne!(magic, 0);

    // Repeated GET_MAGIC returns the same token.
    let mut auth_again = [0u8; 4];
    primary2
        .ioctl(DRM_IOCTL_GET_MAGIC, &mut auth_again, &mut NoMemory)
        .unwrap();
    assert_eq!(get_u32(&auth_again, 0), magic);

    // Non-master cannot call AUTH_MAGIC -> EACCES.
    assert_eq!(
        primary2.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut auth, &mut NoMemory),
        Err(EACCES)
    );

    // Unknown or zero magic -> EINVAL.
    let mut zero_magic = [0u8; 4];
    assert_eq!(
        primary1.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut zero_magic, &mut NoMemory),
        Err(EINVAL)
    );
    let mut bad_magic = [0u8; 4];
    put_u32(&mut bad_magic, 0, 0x9999);
    assert_eq!(
        primary1.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut bad_magic, &mut NoMemory),
        Err(EINVAL)
    );

    // Master authenticates primary2; re-authenticating same magic returns EINVAL.
    primary1
        .ioctl(DRM_IOCTL_AUTH_MAGIC, &mut auth, &mut NoMemory)
        .unwrap();
    assert!(primary2.is_authenticated());
    assert_eq!(
        primary1.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut auth, &mut NoMemory),
        Err(EINVAL)
    );

    put_i32(&mut client, 0, 0);
    primary2
        .ioctl_with_caller(
            DRM_IOCTL_GET_CLIENT,
            &mut client,
            &mut NoMemory,
            DrmCaller::new(2002),
        )
        .unwrap();
    assert_eq!(get_i32(&client, 4), 1);
    assert_eq!(get_u64(&client, 8), 2002);
    assert_eq!(get_u64(&client, 16), OVERFLOW_UID);
}

#[test]
fn primary_master_handover_drop_per_master_magic_and_permissions() {
    let device = DrmDevice::new(FakeBackend::new());
    let mut a = device.open_primary();
    let mut b = device.open_primary();
    let mut c = device.open_primary();
    let mut unpriv = device.open_primary_unprivileged();

    assert!(a.is_master());
    assert!(!b.is_master());
    assert!(!c.is_master());

    // C obtains a magic token under A's master M1.
    let mut c_magic = [0u8; 4];
    c.ioctl(DRM_IOCTL_GET_MAGIC, &mut c_magic, &mut NoMemory)
        .unwrap();
    assert_ne!(get_u32(&c_magic, 0), 0);

    // While A holds master: B gets EBUSY on SET_MASTER, EINVAL on DROP_MASTER;
    // unprivileged primary gets EACCES on both.
    assert_eq!(
        b.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory),
        Err(EBUSY)
    );
    assert_eq!(
        b.ioctl(DRM_IOCTL_DROP_MASTER, &mut [], &mut NoMemory),
        Err(EINVAL)
    );
    assert_eq!(
        unpriv.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory),
        Err(EACCES)
    );
    assert_eq!(
        unpriv.ioctl(DRM_IOCTL_DROP_MASTER, &mut [], &mut NoMemory),
        Err(EACCES)
    );

    // A calling SET_MASTER while already master is a no-op.
    a.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory)
        .unwrap();

    // A drops master, B creates a FRESH master M2.
    a.ioctl(DRM_IOCTL_DROP_MASTER, &mut [], &mut NoMemory)
        .unwrap();
    assert!(!a.is_master());
    b.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory)
        .unwrap();
    assert!(b.is_master());

    // B's fresh master M2 MUST NOT consume C's old M1 token (`drm_auth.c`).
    assert_eq!(
        b.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut c_magic, &mut NoMemory),
        Err(EINVAL)
    );
    assert!(!c.is_authenticated());

    // B drops master, and A re-acquires its OWN master M1 -> A CAN authenticate
    // C's M1 token.
    b.ioctl(DRM_IOCTL_DROP_MASTER, &mut [], &mut NoMemory)
        .unwrap();
    assert!(!b.is_master());
    a.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory)
        .unwrap();
    assert!(a.is_master());
    a.ioctl(DRM_IOCTL_AUTH_MAGIC, &mut c_magic, &mut NoMemory)
        .unwrap();
    assert!(c.is_authenticated());

    // Dropping the current master file releases master automatically.
    drop(a);
    b.ioctl(DRM_IOCTL_SET_MASTER, &mut [], &mut NoMemory)
        .unwrap();
    assert!(b.is_master());
}

#[test]
fn set_client_cap_with_and_without_modesetting_and_validation() {
    // Without DRIVER_MODESET -> every SET_CLIENT_CAP returns EOPNOTSUPP.
    let no_kms = DrmDevice::new(FakeBackend::new().with_features(BackendFeatures {
        has_modeset: false,
        ..BackendFeatures::default()
    }));
    let mut f_no_kms = no_kms.open_primary();
    let mut cap = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_UNIVERSAL_PLANES), 1);
    assert_eq!(
        f_no_kms.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut cap, &mut NoMemory),
        Err(EOPNOTSUPP)
    );

    // Without DRIVER_ATOMIC -> ATOMIC returns EOPNOTSUPP while UNIVERSAL_PLANES works.
    let no_atomic = DrmDevice::new(FakeBackend::new().with_features(BackendFeatures {
        has_atomic: false,
        ..BackendFeatures::default()
    }));
    let mut f_no_atomic = no_atomic.open_primary();
    let mut c_up = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_UNIVERSAL_PLANES), 1);
    f_no_atomic
        .ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_up, &mut NoMemory)
        .unwrap();
    assert!(f_no_atomic.universal_planes());
    let mut c_atom = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 1);
    assert_eq!(
        f_no_atomic.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_atom, &mut NoMemory),
        Err(EOPNOTSUPP)
    );

    // Test DRM_CLIENT_CAP_ATOMIC with values 0, 1, 2, 3 from a FRESH primary file
    // (`drivers/gpu/drm/drm_ioctl.c`, `drm_setclientcap` lines 338-354).
    let dev = DrmDevice::new(FakeBackend::new());
    let mut f_atomic = dev.open_primary();
    assert!(!f_atomic.atomic());
    assert!(!f_atomic.universal_planes());
    assert!(!f_atomic.aspect_ratio_allowed());

    // Value 1 enables atomic, universal_planes, and aspect_ratio_allowed.
    let mut c_a1 = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 1);
    f_atomic
        .ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_a1, &mut NoMemory)
        .unwrap();
    assert!(f_atomic.atomic());
    assert!(f_atomic.universal_planes());
    assert!(f_atomic.aspect_ratio_allowed());

    // Value 0 clears all three flags.
    let mut c_a0 = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 0);
    f_atomic
        .ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_a0, &mut NoMemory)
        .unwrap();
    assert!(!f_atomic.atomic());
    assert!(!f_atomic.universal_planes());
    assert!(!f_atomic.aspect_ratio_allowed());

    // Value 2 is accepted and enables the same three flags (cursor hotspot is
    // controlled by DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT, not ATOMIC).
    let mut c_a2 = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 2);
    f_atomic
        .ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_a2, &mut NoMemory)
        .unwrap();
    assert!(f_atomic.atomic());
    assert!(f_atomic.universal_planes());
    assert!(f_atomic.aspect_ratio_allowed());

    // Value 3 is rejected with EINVAL without disturbing state.
    let mut c_a3 = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 3);
    assert_eq!(
        f_atomic.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_a3, &mut NoMemory),
        Err(EINVAL)
    );
    assert!(f_atomic.atomic());
    assert!(f_atomic.universal_planes());
    assert!(f_atomic.aspect_ratio_allowed());

    // Other client caps on a fresh primary file.
    let mut f = dev.open_primary();
    let mut c_wb = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_WRITEBACK_CONNECTORS), 1);
    assert_eq!(
        f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_wb, &mut NoMemory),
        Err(EINVAL)
    );

    let mut c_s3d = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_STEREO_3D), 1);
    f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_s3d, &mut NoMemory)
        .unwrap();
    assert!(f.stereo_allowed());

    let mut c_ar = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ASPECT_RATIO), 1);
    f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_ar, &mut NoMemory)
        .unwrap();
    assert!(f.aspect_ratio_allowed());

    let mut c_atom1 = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_ATOMIC), 1);
    f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_atom1, &mut NoMemory)
        .unwrap();
    f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut c_wb, &mut NoMemory)
        .unwrap();
    assert!(f.writeback_connectors());

    // Unknown capability or out-of-range value -> EINVAL.
    let mut bad_val = encode_set_client_cap(u64::from(DRM_CLIENT_CAP_STEREO_3D), 2);
    assert_eq!(
        f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut bad_val, &mut NoMemory),
        Err(EINVAL)
    );
    let mut unknown_cap = encode_set_client_cap(99, 1);
    assert_eq!(
        f.ioctl(DRM_IOCTL_SET_CLIENT_CAP, &mut unknown_cap, &mut NoMemory),
        Err(EINVAL)
    );
}
