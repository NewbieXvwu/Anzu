// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for `VIRTGPU_EXECBUFFER`, `VIRTGPU_WAIT`, and `SyncFile`
//! (`SYNC_IOC_MERGE`, `SYNC_IOC_FILE_INFO`, `POLLIN` readiness), following
//! `drivers/gpu/drm/virtio/virtgpu_ioctl.c` and `drivers/dma-buf/sync_file.c`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anzu_abi::drm::{
    DRM_CLOEXEC, DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD,
    DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_EXECBUFFER,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, DRM_IOCTL_VIRTGPU_WAIT, SYNC_IOC_FILE_INFO, SYNC_IOC_MERGE,
    SYNC_IOC_SET_DEADLINE, VIRTGPU_CONTEXT_PARAM_NUM_RINGS, VIRTGPU_EXECBUF_FENCE_FD_IN,
    VIRTGPU_EXECBUF_FENCE_FD_OUT, VIRTGPU_EXECBUF_RING_IDX, VIRTGPU_WAIT_NOWAIT,
};
use anzu_abi::errno::{EBUSY, EFAULT, EINVAL, EIO, EMFILE, ENOENT, ENOSYS, ENOTTY};
use anzu_gpu::{
    BackendFeatures, DrmDevice, DrmFile, FakeBackend, Fence, NoMemory, SYNC_POLLIN, SyncFile,
    TestMemory, UserMemory,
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

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn create_classic_bo(file: &mut DrmFile<FakeBackend>, width: u32, height: u32) -> (u32, u32) {
    let mut arg = [0u8; 56];
    put_u32(&mut arg, 0, 2); // target = PIPE_TEXTURE_2D
    put_u32(&mut arg, 4, 1); // format
    put_u32(&mut arg, 8, 1); // bind
    put_u32(&mut arg, 12, width);
    put_u32(&mut arg, 16, height);
    put_u32(&mut arg, 20, 1); // depth
    put_u32(&mut arg, 24, 1); // array_size
    file.ioctl(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &mut arg, &mut NoMemory)
        .expect("resource_create should succeed");
    (get_u32(&arg, 40), get_u32(&arg, 44))
}

fn init_context_with_rings(file: &mut DrmFile<FakeBackend>, mem: &mut TestMemory, num_rings: u64) {
    let mut param = [0u8; 16];
    put_u64(&mut param, 0, u64::from(VIRTGPU_CONTEXT_PARAM_NUM_RINGS));
    put_u64(&mut param, 8, num_rings);
    let params_ptr = mem.alloc_bytes(&param);

    let mut arg = [0u8; 16];
    put_u32(&mut arg, 0, 1);
    put_u64(&mut arg, 8, params_ptr);
    file.ioctl(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut arg, mem)
        .expect("context_init should succeed");
}

#[allow(clippy::too_many_arguments)]
fn execbuffer(
    file: &mut DrmFile<FakeBackend>,
    mem: &mut TestMemory,
    flags: u32,
    cmd: &[u8],
    bo_handles: &[u32],
    fence_fd: i32,
    ring_idx: u32,
) -> Result<i32, i64> {
    let cmd_ptr = if cmd.is_empty() {
        0
    } else {
        mem.alloc_bytes(cmd)
    };
    let handles_ptr = if bo_handles.is_empty() {
        0
    } else {
        let mut raw = Vec::with_capacity(bo_handles.len() * 4);
        for &h in bo_handles {
            raw.extend_from_slice(&h.to_le_bytes());
        }
        mem.alloc_bytes(&raw)
    };

    let mut arg = [0u8; 64];
    put_u32(&mut arg, 0, flags);
    put_u32(&mut arg, 4, cmd.len() as u32);
    put_u64(&mut arg, 8, cmd_ptr);
    put_u64(&mut arg, 16, handles_ptr);
    put_u32(&mut arg, 24, bo_handles.len() as u32);
    put_i32(&mut arg, 28, fence_fd);
    put_u32(&mut arg, 32, ring_idx);

    file.ioctl(DRM_IOCTL_VIRTGPU_EXECBUFFER, &mut arg, mem)?;
    Ok(get_i32(&arg, 28))
}

fn virtgpu_wait(file: &mut DrmFile<FakeBackend>, handle: u32, flags: u32) -> Result<(), i64> {
    let mut arg = [0u8; 8];
    put_u32(&mut arg, 0, handle);
    put_u32(&mut arg, 4, flags);
    file.ioctl(DRM_IOCTL_VIRTGPU_WAIT, &mut arg, &mut NoMemory)
}

fn sync_merge(
    sync_a: &SyncFile,
    mem: &mut TestMemory,
    name: &str,
    fd2: i32,
    flags: u32,
    pad: u32,
) -> Result<i32, i64> {
    let mut arg = [0u8; 48];
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(31);
    arg[..copy_len].copy_from_slice(&bytes[..copy_len]);
    put_i32(&mut arg, 32, fd2);
    put_i32(&mut arg, 36, -1);
    put_u32(&mut arg, 40, flags);
    put_u32(&mut arg, 44, pad);
    sync_a.ioctl(SYNC_IOC_MERGE, &mut arg, mem)?;
    Ok(get_i32(&arg, 36))
}

#[test]
fn execbuffer_forwards_command_bos_and_ring_idx() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();
    init_context_with_rings(&mut file, &mut mem, 4);

    let (h1, res1) = create_classic_bo(&mut file, 64, 64);
    let (h2, res2) = create_classic_bo(&mut file, 32, 32);

    let payload = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
    execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_RING_IDX,
        &payload,
        &[h1, h2],
        -1,
        3,
    )
    .expect("execbuffer on ring 3 should succeed");

    file.with_backend(|b| {
        assert_eq!(b.submitted_execbuffers().len(), 1);
        let sub = &b.submitted_execbuffers()[0];
        assert_eq!(sub.ctx_id, file.ctx_id().unwrap());
        assert_eq!(sub.ring_idx, 3);
        assert_eq!(sub.command, payload);
        assert_eq!(sub.bo_resource_ids, vec![res1, res2]);
        assert!(sub.in_fence.is_none());
        assert!(!sub.wants_out_fence);
    });
}

#[test]
fn execbuffer_validates_flags_rings_handles_and_3d_feature() {
    // 1. Without 3D features, EXECBUFFER returns ENOSYS
    // (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_execbuffer_ioctl`).
    let mut no3d = DrmFile::new(FakeBackend::new().with_features(BackendFeatures {
        has_virgl_3d: false,
        ..BackendFeatures::default()
    }));
    let mut mem = TestMemory::new();
    assert_eq!(
        execbuffer(&mut no3d, &mut mem, 0, &[1, 2, 3, 4], &[], -1, 0),
        Err(ENOSYS)
    );

    // 2. With 3D enabled, test flag/ring/handle/pointer validation.
    let mut file = DrmFile::new(FakeBackend::new());
    assert_eq!(
        execbuffer(&mut file, &mut mem, 1 << 16, &[0], &[], -1, 0),
        Err(EINVAL)
    );

    // Implicit context has num_rings == 0, so VIRTGPU_EXECBUF_RING_IDX is rejected.
    assert_eq!(
        execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_RING_IDX,
            &[0],
            &[],
            -1,
            0
        ),
        Err(EINVAL)
    );

    // Explicit context with 2 rings accepts ring 1 and rejects ring 2.
    let mut ringed = DrmFile::new(FakeBackend::new());
    init_context_with_rings(&mut ringed, &mut mem, 2);
    assert_eq!(
        execbuffer(
            &mut ringed,
            &mut mem,
            VIRTGPU_EXECBUF_RING_IDX,
            &[0],
            &[],
            -1,
            2
        ),
        Err(EINVAL)
    );
    assert!(
        execbuffer(
            &mut ringed,
            &mut mem,
            VIRTGPU_EXECBUF_RING_IDX,
            &[],
            &[],
            -1,
            1
        )
        .is_ok()
    );

    // Unknown BO handle returns ENOENT (`drm_gem_objects_lookup`).
    assert_eq!(
        execbuffer(&mut ringed, &mut mem, 0, &[1], &[999], -1, 0),
        Err(ENOENT)
    );

    // Null command pointer with non-zero size returns EFAULT.
    let mut bad_cmd = [0u8; 64];
    put_u32(&mut bad_cmd, 4, 16);
    put_u64(&mut bad_cmd, 8, 0);
    assert_eq!(
        ringed.ioctl(DRM_IOCTL_VIRTGPU_EXECBUFFER, &mut bad_cmd, &mut mem),
        Err(EFAULT)
    );

    // Null bo_handles pointer with num_bo_handles > 0 returns EFAULT.
    let mut bad_bos = [0u8; 64];
    put_u64(&mut bad_bos, 16, 0);
    put_u32(&mut bad_bos, 24, 1);
    assert_eq!(
        ringed.ioctl(DRM_IOCTL_VIRTGPU_EXECBUFFER, &mut bad_bos, &mut mem),
        Err(EFAULT)
    );
}

#[test]
fn execbuffer_in_and_out_fences() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();

    // Invalid input fence fd returns EINVAL (`virtio_gpu_execbuffer_ioctl`).
    assert_eq!(
        execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_IN,
            &[1, 2],
            &[],
            999,
            0,
        ),
        Err(EINVAL)
    );

    // First submission requests an out-fence.
    let out_fd1 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[0xaa],
        &[],
        -1,
        0,
    )
    .expect("execbuffer with FENCE_FD_OUT should succeed");
    let sync1 = mem.sync_file(out_fd1).expect("out fence fd installed");
    assert_eq!(sync1.status(), 0);
    assert!(!sync1.is_signaled());
    assert_eq!(sync1.poll_events(), 0);

    // Second submission passes `out_fd1` as FENCE_FD_IN AND requests a new FENCE_FD_OUT
    // in the same ioctl call.
    let out_fd2 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[0xbb],
        &[],
        out_fd1,
        0,
    )
    .expect("execbuffer with FENCE_FD_IN | FENCE_FD_OUT should succeed");
    assert_ne!(out_fd2, out_fd1);

    let sync2 = mem
        .sync_file(out_fd2)
        .expect("second out fence fd installed");
    assert_eq!(sync2.poll_events(), 0);

    file.with_backend(|b| {
        assert_eq!(b.submitted_execbuffers().len(), 2);
        let sub2 = &b.submitted_execbuffers()[1];
        assert!(sub2.wants_out_fence);
        let in_f = sub2.in_fence.as_ref().expect("in_fence forwarded");
        assert_eq!(in_f.name(), sync1.name());
        assert!(!in_f.is_signaled());
    });

    // Signal first fence from the fake backend -> sync1 becomes POLLIN ready,
    // while sync2 stays unsignalled.
    assert!(file.with_backend_mut(|b| b.signal_fence(0)));
    assert!(sync1.is_signaled());
    assert_eq!(sync1.status(), 1);
    assert_eq!(sync1.poll_events(), SYNC_POLLIN);
    assert!(sync1.fences()[0].timestamp_ns() > 0);
    assert_eq!(sync2.poll_events(), 0);

    // Signal second fence -> sync2 becomes POLLIN ready.
    assert!(file.with_backend_mut(|b| b.signal_fence(1)));
    assert_eq!(sync2.poll_events(), SYNC_POLLIN);
}

#[test]
fn virtgpu_wait_nowait_returns_ebusy_and_blocking_wait_unblocks_on_signal() {
    let dev = DrmDevice::new(FakeBackend::new());
    let mut file = dev.open();
    let mut mem = TestMemory::new();

    let (bo, _) = create_classic_bo(&mut file, 64, 64);

    // Idle BO with no fences completes immediately.
    assert_eq!(virtgpu_wait(&mut file, bo, VIRTGPU_WAIT_NOWAIT), Ok(()));
    assert_eq!(virtgpu_wait(&mut file, bo, 0), Ok(()));

    // Unknown handle returns ENOENT; bad flags return EINVAL.
    assert_eq!(virtgpu_wait(&mut file, 4242, 0), Err(ENOENT));
    assert_eq!(virtgpu_wait(&mut file, bo, 0xdead), Err(EINVAL));

    // Attach an unsignalled submission fence to `bo`.
    execbuffer(&mut file, &mut mem, 0, &[1, 2, 3, 4], &[bo], -1, 0)
        .expect("execbuffer referencing BO should succeed");

    // `VIRTGPU_WAIT_NOWAIT` must return EBUSY while unsignalled
    // (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`, `virtio_gpu_wait_ioctl`).
    assert_eq!(virtgpu_wait(&mut file, bo, VIRTGPU_WAIT_NOWAIT), Err(EBUSY));

    // Blocking `VIRTGPU_WAIT` (without NOWAIT) waits until another thread
    // signals the fence from the backend, without deadlocking on `DrmDevice`.
    let dev_bg = dev.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        dev_bg.with_backend_mut(|b| b.signal_fence(0))
    });

    assert_eq!(virtgpu_wait(&mut file, bo, 0), Ok(()));
    assert!(handle.join().unwrap());

    // Now that the fence is signalled, NOWAIT succeeds too.
    assert_eq!(virtgpu_wait(&mut file, bo, VIRTGPU_WAIT_NOWAIT), Ok(()));
}

#[test]
fn virtgpu_wait_synchronizes_across_prime_imported_bo() {
    let dev = DrmDevice::new(FakeBackend::new());
    let mut file_a = dev.open();
    let mut file_b = dev.open();
    let mut mem = TestMemory::new();

    let (handle_a, _) = create_classic_bo(&mut file_a, 16, 16);

    // Export handle_a via PRIME and import into file_b.
    let mut export = [0u8; 12];
    put_u32(&mut export, 0, handle_a);
    put_u32(&mut export, 4, DRM_CLOEXEC);
    put_i32(&mut export, 8, -1);
    file_a
        .ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD, &mut export, &mut mem)
        .expect("PRIME export should succeed");
    let dmabuf_fd = get_i32(&export, 8);

    let mut import = [0u8; 12];
    put_i32(&mut import, 8, dmabuf_fd);
    file_b
        .ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut import, &mut mem)
        .expect("PRIME import should succeed");
    let handle_b = get_u32(&import, 0);

    // Submit work referencing `handle_a`; `file_b` waiting with NOWAIT sees EBUSY
    // on the same underlying GEM object until signalled.
    execbuffer(&mut file_a, &mut mem, 0, &[0x42], &[handle_a], -1, 0)
        .expect("execbuffer on file_a should succeed");
    assert_eq!(
        virtgpu_wait(&mut file_b, handle_b, VIRTGPU_WAIT_NOWAIT),
        Err(EBUSY)
    );

    dev.with_backend_mut(|b| b.signal_all_fences());
    assert_eq!(
        virtgpu_wait(&mut file_b, handle_b, VIRTGPU_WAIT_NOWAIT),
        Ok(())
    );
}

#[test]
fn sync_file_merge_unsignalled_and_signalled_combinations() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();

    let fd1 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[1],
        &[],
        -1,
        0,
    )
    .unwrap();
    let fd2 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[2],
        &[],
        -1,
        0,
    )
    .unwrap();
    let fd3 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[3],
        &[],
        -1,
        0,
    )
    .unwrap();

    let sync1 = mem.sync_file(fd1).unwrap();
    let sync3 = mem.sync_file(fd3).unwrap();

    // 1. Merge two unsignalled fences (`sync1` + `sync2`):
    //    merged signals only once BOTH inputs have signalled.
    let merged_fd = sync_merge(&sync1, &mut mem, "merge-1-2", fd2, 0, 0).unwrap();
    let merged = mem.sync_file(merged_fd).unwrap();
    assert_eq!(merged.name(), "merge-1-2");
    assert_eq!(merged.fences().len(), 2);
    assert_eq!(merged.status(), 0);
    assert_eq!(merged.poll_events(), 0);

    let fired = Arc::new(AtomicBool::new(false));
    let fired_clone = Arc::clone(&fired);
    merged.on_signal(move || fired_clone.store(true, Ordering::Release));

    // Signal first input -> merged is still unsignalled.
    assert!(file.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(sync1.poll_events(), SYNC_POLLIN);
    assert_eq!(merged.status(), 0);
    assert_eq!(merged.poll_events(), 0);
    assert!(!fired.load(Ordering::Acquire));

    // 2. Merge an already-signalled fence (`sync1`) with an unsignalled fence
    //    (`sync3`): per `sync_file_merge` / `add_fence` in
    //    `drivers/dma-buf/sync_file.c`, the already-signalled fence is dropped
    //    and the merged sync_file stays unsignalled until `sync3` signals.
    let mixed_fd = sync_merge(&sync1, &mut mem, "mixed", fd3, 0, 0).unwrap();
    let mixed = mem.sync_file(mixed_fd).unwrap();
    assert_eq!(mixed.fences().len(), 1);
    assert_eq!(mixed.status(), 0);
    assert_eq!(mixed.poll_events(), 0);

    // Signal second input -> `merged` now signals and fires its callback!
    assert!(file.with_backend_mut(|b| b.signal_fence(1)));
    assert_eq!(merged.status(), 1);
    assert_eq!(merged.poll_events(), SYNC_POLLIN);
    assert!(fired.load(Ordering::Acquire));

    // 3. Merge two already-signalled fences (`sync1` + `merged`):
    //    retains one signalled fence and is immediately POLLIN ready.
    let both_done_fd = sync_merge(&sync1, &mut mem, "both-done", merged_fd, 0, 0).unwrap();
    let both_done = mem.sync_file(both_done_fd).unwrap();
    assert_eq!(both_done.fences().len(), 1);
    assert_eq!(both_done.status(), 1);
    assert_eq!(both_done.poll_events(), SYNC_POLLIN);

    // Signal third input -> `mixed` now becomes POLLIN ready too.
    assert!(file.with_backend_mut(|b| b.signal_fence(2)));
    assert_eq!(sync3.poll_events(), SYNC_POLLIN);
    assert_eq!(mixed.status(), 1);
    assert_eq!(mixed.poll_events(), SYNC_POLLIN);

    // 4. Validation errors in `sync_file_ioctl_merge` (`drivers/dma-buf/sync_file.c`):
    //    non-zero flags/pad -> EINVAL; bad fd2 -> ENOENT.
    assert_eq!(sync_merge(&sync1, &mut mem, "bad", fd2, 1, 0), Err(EINVAL));
    assert_eq!(sync_merge(&sync1, &mut mem, "bad", fd2, 0, 1), Err(EINVAL));
    assert_eq!(sync_merge(&sync1, &mut mem, "bad", 999, 0, 0), Err(ENOENT));
}

#[test]
fn sync_file_merge_same_context_keeps_later_seqno_and_propagates_error() {
    // Same timeline context: seqno 2 supersedes seqno 1 (`dma_fence_is_later`
    // in `drivers/dma-buf/sync_file.c`).
    let f1 = Fence::new("virtio_gpu", "ring0", 77, 1);
    let f2 = Fence::new("virtio_gpu", "ring0", 77, 2);
    let s1 = SyncFile::new("s1", Arc::clone(&f1));
    let s2 = SyncFile::new("s2", Arc::clone(&f2));
    let merged = SyncFile::merge("same-ctx", &s1, &s2);
    assert_eq!(merged.fences().len(), 1);
    assert_eq!(merged.fences()[0].seqno(), 2);

    // Errored fence + unsignalled fence stays active until all signal, then
    // reports the negative errno (`drivers/dma-buf/dma-fence-array.c`).
    let err_fence = Fence::new("virtio_gpu", "ring0", 88, 1);
    let ok_fence = Fence::new("virtio_gpu", "ring1", 89, 1);
    assert!(err_fence.signal_with_error(EIO as i32));
    assert_eq!(err_fence.status(), -(EIO as i32));

    let s_err = SyncFile::new("err", err_fence);
    let s_ok = SyncFile::new("ok", Arc::clone(&ok_fence));
    let m_err = SyncFile::merge("m-err", &s_err, &s_ok);
    assert_eq!(m_err.fences().len(), 2);
    assert_eq!(m_err.status(), 0);
    assert_eq!(m_err.poll_events(), 0);

    ok_fence.signal();
    assert_eq!(m_err.status(), -(EIO as i32));
    assert_eq!(m_err.poll_events(), SYNC_POLLIN);
}

#[test]
fn sync_file_info_query_small_array_error_and_per_fence_details() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();
    init_context_with_rings(&mut file, &mut mem, 2);

    let fd1 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX,
        &[1],
        &[],
        -1,
        0,
    )
    .unwrap();
    let fd2 = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX,
        &[2],
        &[],
        -1,
        1,
    )
    .unwrap();

    let sync1 = mem.sync_file(fd1).unwrap();
    let merged_fd = sync_merge(&sync1, &mut mem, "two-fences", fd2, 0, 0).unwrap();
    let merged = mem.sync_file(merged_fd).unwrap();

    // 1. `num_fences == 0` queries the fence count without touching
    //    `sync_fence_info` (`drivers/dma-buf/sync_file.c`,
    //    `sync_file_ioctl_fence_info`).
    let mut info = [0u8; 56];
    put_u32(&mut info, 40, 0);
    put_u64(&mut info, 48, 0); // null pointer must not fault when num_fences == 0
    merged
        .ioctl(SYNC_IOC_FILE_INFO, &mut info, &mut mem)
        .expect("num_fences == 0 query should succeed");
    assert_eq!(read_cstr(&info[0..32]), "two-fences");
    assert_eq!(get_i32(&info, 32), 0);
    assert_eq!(get_u32(&info, 40), 2);

    // 2. Too small an array (`num_fences == 1 < 2`) must return EINVAL
    //    (`if (info.num_fences < num_fences) return -EINVAL;`).
    let small_buf = mem.alloc(80);
    let mut too_small = [0u8; 56];
    put_u32(&mut too_small, 40, 1);
    put_u64(&mut too_small, 48, small_buf);
    assert_eq!(
        merged.ioctl(SYNC_IOC_FILE_INFO, &mut too_small, &mut mem),
        Err(EINVAL)
    );

    // 3. Signal only the first fence, then fetch per-fence info with capacity 4
    //    (larger than 2; kernel writes 2 entries and sets `num_fences = 2`).
    assert!(file.with_backend_mut(|b| b.signal_fence(0)));

    let big_buf = mem.alloc(4 * 80);
    let mut full = [0u8; 56];
    put_u32(&mut full, 40, 4);
    put_u64(&mut full, 48, big_buf);
    merged
        .ioctl(SYNC_IOC_FILE_INFO, &mut full, &mut mem)
        .expect("FILE_INFO with sufficient buffer should succeed");
    assert_eq!(read_cstr(&full[0..32]), "two-fences");
    assert_eq!(get_i32(&full, 32), 0); // second fence still unsignalled
    assert_eq!(get_u32(&full, 40), 2);

    let entries = mem.read_vec(big_buf, 2 * 80).unwrap();
    let e0 = &entries[0..80];
    let e1 = &entries[80..160];

    assert_eq!(read_cstr(&e0[0..32]), "ctx1-ring0");
    assert_eq!(read_cstr(&e0[32..64]), "virtio_gpu");
    assert_eq!(get_i32(e0, 64), 1);
    assert_eq!(get_u32(e0, 68), 0);
    assert!(get_u64(e0, 72) > 0);

    assert_eq!(read_cstr(&e1[0..32]), "ctx1-ring1");
    assert_eq!(read_cstr(&e1[32..64]), "virtio_gpu");
    assert_eq!(get_i32(e1, 64), 0);
    assert_eq!(get_u32(e1, 68), 0);
    assert_eq!(get_u64(e1, 72), 0);

    // 4. Signal second fence -> overall status and entry 1 both become 1 with
    //    a non-zero timestamp.
    assert!(file.with_backend_mut(|b| b.signal_fence(1)));
    let mut after = [0u8; 56];
    put_u32(&mut after, 40, 2);
    put_u64(&mut after, 48, big_buf);
    merged
        .ioctl(SYNC_IOC_FILE_INFO, &mut after, &mut mem)
        .unwrap();
    assert_eq!(get_i32(&after, 32), 1);
    let entries2 = mem.read_vec(big_buf, 2 * 80).unwrap();
    assert_eq!(get_i32(&entries2[80..160], 64), 1);
    assert!(get_u64(&entries2[80..160], 72) > 0);

    // 5. Validation errors: non-zero flags/pad -> EINVAL, unmapped output
    //    buffer -> EFAULT, unknown ioctl -> ENOTTY, SET_DEADLINE pad check.
    let mut bad_flags = [0u8; 56];
    put_u32(&mut bad_flags, 36, 1);
    assert_eq!(
        merged.ioctl(SYNC_IOC_FILE_INFO, &mut bad_flags, &mut mem),
        Err(EINVAL)
    );
    let mut bad_pad = [0u8; 56];
    put_u32(&mut bad_pad, 44, 1);
    assert_eq!(
        merged.ioctl(SYNC_IOC_FILE_INFO, &mut bad_pad, &mut mem),
        Err(EINVAL)
    );
    let mut bad_ptr = [0u8; 56];
    put_u32(&mut bad_ptr, 40, 2);
    put_u64(&mut bad_ptr, 48, 0);
    assert_eq!(
        merged.ioctl(SYNC_IOC_FILE_INFO, &mut bad_ptr, &mut mem),
        Err(EFAULT)
    );
    let mut dummy = [0u8; 16];
    assert_eq!(merged.ioctl(0x1234, &mut dummy, &mut mem), Err(ENOTTY));

    let mut deadline = [0u8; 16];
    put_u64(&mut deadline, 0, 123_456);
    assert_eq!(
        merged.ioctl(SYNC_IOC_SET_DEADLINE, &mut deadline, &mut mem),
        Ok(())
    );
    put_u64(&mut deadline, 8, 1);
    assert_eq!(
        merged.ioctl(SYNC_IOC_SET_DEADLINE, &mut deadline, &mut mem),
        Err(EINVAL)
    );
}

#[test]
fn sync_file_wait_timeout_zero_checks_all_fences() {
    let f1 = Fence::new("virtio_gpu", "ring0", 900, 1);
    let f2 = Fence::new("virtio_gpu", "ring1", 901, 1);
    let s1 = SyncFile::new("s1", Arc::clone(&f1));
    let s2 = SyncFile::new("s2", Arc::clone(&f2));
    let merged = SyncFile::merge("merged", &s1, &s2);
    assert_eq!(merged.fences().len(), 2);

    // Signal only the first fence: zero-timeout wait must check later fences
    // and return false while poll_events() is 0.
    assert!(f1.signal());
    assert_eq!(merged.poll_events(), 0);
    assert!(!merged.wait_timeout(Duration::ZERO));

    // Once the remaining fence signals, zero-timeout wait returns true.
    assert!(f2.signal());
    assert_eq!(merged.poll_events(), SYNC_POLLIN);
    assert!(merged.wait_timeout(Duration::ZERO));
}

#[test]
fn merge_first_outputs_from_two_devices_preserves_both_and_signals_in_either_order() {
    let mut mem = TestMemory::new();

    // Order A: signal dev_a's first fence, then dev_b's first fence.
    let mut dev_a = DrmFile::new(FakeBackend::new());
    let mut dev_b = DrmFile::new(FakeBackend::new());
    let fd_a = execbuffer(
        &mut dev_a,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[1],
        &[],
        -1,
        0,
    )
    .unwrap();
    let fd_b = execbuffer(
        &mut dev_b,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[2],
        &[],
        -1,
        0,
    )
    .unwrap();
    let sync_a = mem.sync_file(fd_a).unwrap();
    let merged_fd1 = sync_merge(&sync_a, &mut mem, "ab", fd_b, 0, 0).unwrap();
    let merged1 = mem.sync_file(merged_fd1).unwrap();
    assert_eq!(merged1.fences().len(), 2);

    assert!(dev_a.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(merged1.status(), 0);
    assert_eq!(merged1.poll_events(), 0);
    assert!(dev_b.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(merged1.status(), 1);
    assert_eq!(merged1.poll_events(), SYNC_POLLIN);

    // Order B: signal dev_d's first fence BEFORE dev_c's first fence.
    let mut dev_c = DrmFile::new(FakeBackend::new());
    let mut dev_d = DrmFile::new(FakeBackend::new());
    let fd_c = execbuffer(
        &mut dev_c,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[3],
        &[],
        -1,
        0,
    )
    .unwrap();
    let fd_d = execbuffer(
        &mut dev_d,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[4],
        &[],
        -1,
        0,
    )
    .unwrap();
    let sync_c = mem.sync_file(fd_c).unwrap();
    let merged_fd2 = sync_merge(&sync_c, &mut mem, "cd", fd_d, 0, 0).unwrap();
    let merged2 = mem.sync_file(merged_fd2).unwrap();
    assert_eq!(merged2.fences().len(), 2);

    assert!(dev_d.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(merged2.status(), 0);
    assert_eq!(merged2.poll_events(), 0);
    assert!(dev_c.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(merged2.status(), 1);
    assert_eq!(merged2.poll_events(), SYNC_POLLIN);
}

#[test]
fn fake_backend_enforces_in_fence_dependency_when_b_finishes_first() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();
    let (bo_a, _) = create_classic_bo(&mut file, 32, 32);
    let (bo_b, _) = create_classic_bo(&mut file, 32, 32);

    // Job A outputs `fd_a` and fences `bo_a`.
    let fd_a = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[1],
        &[bo_a],
        -1,
        0,
    )
    .unwrap();
    // Job B depends on `fd_a`, outputs `fd_b`, and fences `bo_b`.
    let fd_b = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[2],
        &[bo_b],
        fd_a,
        0,
    )
    .unwrap();
    let sync_a = mem.sync_file(fd_a).unwrap();
    let sync_b = mem.sync_file(fd_b).unwrap();

    // Signal job B first: its output fence and BO MUST remain pending until
    // input job A completes.
    assert!(file.with_backend_mut(|b| b.signal_fence(1)));
    assert_eq!(sync_b.status(), 0);
    assert_eq!(sync_b.poll_events(), 0);
    assert_eq!(
        virtgpu_wait(&mut file, bo_b, VIRTGPU_WAIT_NOWAIT),
        Err(EBUSY)
    );

    // Complete job A -> job B's output fence and BO become signalled/idle immediately.
    assert!(file.with_backend_mut(|b| b.signal_fence(0)));
    assert_eq!(sync_a.poll_events(), SYNC_POLLIN);
    assert_eq!(sync_b.status(), 1);
    assert_eq!(sync_b.poll_events(), SYNC_POLLIN);
    assert_eq!(virtgpu_wait(&mut file, bo_b, VIRTGPU_WAIT_NOWAIT), Ok(()));
}

#[test]
fn execbuffer_reserves_out_fd_before_submission_and_releases_on_error() {
    let mut file = DrmFile::new(FakeBackend::new());
    let mut mem = TestMemory::new();
    let (bo, _) = create_classic_bo(&mut file, 64, 64);

    // Exhaust descriptor table (`EMFILE` on next out-fence reservation).
    mem.set_max_fds(Some(0));
    assert_eq!(
        execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[1, 2, 3, 4],
            &[bo],
            -1,
            0,
        ),
        Err(EMFILE)
    );
    // No command was submitted and the BO stayed idle.
    file.with_backend(|b| assert!(b.submitted_execbuffers().is_empty()));
    assert_eq!(virtgpu_wait(&mut file, bo, VIRTGPU_WAIT_NOWAIT), Ok(()));
    assert_eq!(mem.open_fd_count(), 0);

    // Now allow 1 descriptor, inject a backend failure, and verify the reserved
    // descriptor is released cleanly so a subsequent submission succeeds.
    mem.set_max_fds(Some(1));
    file.with_backend_mut(|b| b.set_fail_execbuffer(Some(EINVAL)));
    assert_eq!(
        execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[1, 2, 3, 4],
            &[bo],
            -1,
            0,
        ),
        Err(EINVAL)
    );
    assert_eq!(mem.open_fd_count(), 0);

    file.with_backend_mut(|b| b.set_fail_execbuffer(None));
    let out_fd = execbuffer(
        &mut file,
        &mut mem,
        VIRTGPU_EXECBUF_FENCE_FD_OUT,
        &[5, 6],
        &[bo],
        -1,
        0,
    )
    .expect("slot released after failure should allow subsequent out-fence");
    assert!(out_fd >= 0);
    assert_eq!(mem.open_fd_count(), 1);
}

#[test]
fn sync_file_info_consistent_when_signaled_during_copyout() {
    struct SignalDuringWriteMem {
        inner: TestMemory,
        fence_to_signal: Option<Arc<Fence>>,
    }

    impl UserMemory for SignalDuringWriteMem {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i64> {
            self.inner.read(addr, buf)
        }

        fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), i64> {
            if let Some(fence) = self.fence_to_signal.take() {
                fence.signal();
            }
            self.inner.write(addr, buf)
        }
    }

    let f1 = Fence::new("virtio_gpu", "ring0", 950, 1);
    let f2 = Fence::new("virtio_gpu", "ring1", 951, 1);

    let s1 = SyncFile::new("s1", Arc::clone(&f1));
    let s2 = SyncFile::new("s2", Arc::clone(&f2));
    let merged = SyncFile::merge("race-test", &s1, &s2);
    assert_eq!(merged.fences().len(), 2);
    assert!(f1.signal());

    let mut mem = SignalDuringWriteMem {
        inner: TestMemory::new(),
        fence_to_signal: Some(Arc::clone(&f2)),
    };
    let out_buf = mem.inner.alloc(2 * 80);
    let mut info = [0u8; 56];
    put_u32(&mut info, 40, 2);
    put_u64(&mut info, 48, out_buf);

    merged
        .ioctl(SYNC_IOC_FILE_INFO, &mut info, &mut mem)
        .expect("SYNC_IOC_FILE_INFO should succeed");

    // Fence f2 was signalled DURING copyout (`mem.write`), so BOTH the copied
    // entry and the header `status` must reflect the pre-copyout snapshot (`0`).
    assert_eq!(get_i32(&info, 32), 0);
    assert_eq!(get_u32(&info, 40), 2);
    let entries = mem.inner.read_vec(out_buf, 2 * 80).unwrap();
    assert_eq!(get_i32(&entries[0..80], 64), 1);
    assert_eq!(get_i32(&entries[80..160], 64), 0);
    assert_eq!(get_u64(&entries[80..160], 72), 0);
    // After the call finishes, `f2` is indeed signalled.
    assert_eq!(merged.status(), 1);
}

#[test]
fn fake_backend_ignores_duplicate_completion_while_in_fence_pending() {
    use anzu_abi::errno::EIO;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Order 1: error then duplicate success while dependency A is pending -> EIO wins.
    {
        let mut file = DrmFile::new(FakeBackend::new());
        let mut mem = TestMemory::new();

        let fd_a = execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[1],
            &[],
            -1,
            0,
        )
        .unwrap();
        let fd_b = execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[2],
            &[],
            fd_a,
            0,
        )
        .unwrap();

        let sync_a = mem.sync_file(fd_a).unwrap();
        let sync_b = mem.sync_file(fd_b).unwrap();
        let cb_count = Arc::new(AtomicUsize::new(0));
        let cb_c = Arc::clone(&cb_count);
        sync_b.fences()[0].on_signal(move || {
            cb_c.fetch_add(1, Ordering::SeqCst);
        });

        assert!(file.with_backend_mut(|b| b.signal_fence_with_error(1, -(EIO as i32))));
        assert!(!file.with_backend_mut(|b| b.signal_fence(1)));
        assert_eq!(sync_b.status(), 0);
        assert_eq!(cb_count.load(Ordering::SeqCst), 0);

        assert!(file.with_backend_mut(|b| b.signal_fence(0)));
        assert_eq!(sync_a.status(), 1);
        assert_eq!(cb_count.load(Ordering::SeqCst), 1);

        let info_buf = mem.alloc(80);
        let mut info = [0u8; 56];
        put_u32(&mut info, 40, 1);
        put_u64(&mut info, 48, info_buf);
        sync_b
            .ioctl(SYNC_IOC_FILE_INFO, &mut info, &mut mem)
            .unwrap();
        assert_eq!(get_i32(&info, 32), -(EIO as i32));
        let entry = mem.read_vec(info_buf, 80).unwrap();
        assert_eq!(get_i32(&entry, 64), -(EIO as i32));
    }

    // Order 2: success then duplicate error while dependency A is pending -> success wins.
    {
        let mut file = DrmFile::new(FakeBackend::new());
        let mut mem = TestMemory::new();

        let fd_a = execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[1],
            &[],
            -1,
            0,
        )
        .unwrap();
        let fd_b = execbuffer(
            &mut file,
            &mut mem,
            VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT,
            &[2],
            &[],
            fd_a,
            0,
        )
        .unwrap();

        let sync_a = mem.sync_file(fd_a).unwrap();
        let sync_b = mem.sync_file(fd_b).unwrap();
        let cb_count = Arc::new(AtomicUsize::new(0));
        let cb_c = Arc::clone(&cb_count);
        sync_b.fences()[0].on_signal(move || {
            cb_c.fetch_add(1, Ordering::SeqCst);
        });

        assert!(file.with_backend_mut(|b| b.signal_fence(1)));
        assert!(!file.with_backend_mut(|b| b.signal_fence_with_error(1, -(EIO as i32))));
        assert_eq!(sync_b.status(), 0);
        assert_eq!(cb_count.load(Ordering::SeqCst), 0);

        assert!(file.with_backend_mut(|b| b.signal_fence(0)));
        assert_eq!(sync_a.status(), 1);
        assert_eq!(cb_count.load(Ordering::SeqCst), 1);

        let info_buf = mem.alloc(80);
        let mut info = [0u8; 56];
        put_u32(&mut info, 40, 1);
        put_u64(&mut info, 48, info_buf);
        sync_b
            .ioctl(SYNC_IOC_FILE_INFO, &mut info, &mut mem)
            .unwrap();
        assert_eq!(get_i32(&info, 32), 1);
        let entry = mem.read_vec(info_buf, 80).unwrap();
        assert_eq!(get_i32(&entry, 64), 1);
    }
}
