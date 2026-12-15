// SPDX-License-Identifier: GPL-3.0-or-later
//! The arm64 Linux user ABI as Android's userspace sees it.
//!
//! Host-neutral: nothing here depends on the platform the runtime runs on.
//! Definitions come from bionic's cleaned kernel UAPI headers, never from the
//! kernel tree (see CONTRIBUTING.md).

pub mod auxv;
/// DRM, virtio-gpu, dma-buf, dma-heap and sync_file arm64 UAPI definitions.
pub mod drm;
pub mod errno;
mod syscalls;
/// Android arm64 structures, flags and Binder protocol numbers.
pub mod uapi;
pub mod uffd;

pub use syscalls::{TABLE as SYSCALLS, nr};

/// The name of arm64 syscall `nr`, if it has one.
pub fn syscall_name(nr: u32) -> Option<&'static str> {
    SYSCALLS
        .binary_search_by_key(&nr, |&(n, _)| n)
        .ok()
        .map(|i| SYSCALLS[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of};
    use uapi::*;

    #[test]
    fn table_is_sorted_and_unique() {
        assert!(SYSCALLS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn well_known_numbers() {
        assert_eq!(nr::READ, 63);
        assert_eq!(nr::WRITE, 64);
        assert_eq!(nr::EXIT_GROUP, 94);
        assert_eq!(nr::MMAP, 222);
        assert_eq!(syscall_name(98), Some("futex"));
        assert_eq!(syscall_name(1000), None);
    }

    #[test]
    fn arm64_sched_param_layout() {
        assert_eq!(size_of::<sched_param>(), 4);
        assert_eq!(align_of::<sched_param>(), 4);
        assert_eq!(offset_of!(sched_param, sched_priority), 0);
        assert_eq!(SCHED_OTHER, SCHED_NORMAL);
    }

    #[test]
    fn arm64_file_and_time_layouts() {
        assert_eq!(size_of::<stat>(), 128);
        assert_eq!(offset_of!(stat, st_mode), 16);
        assert_eq!(offset_of!(stat, st_size), 48);
        assert_eq!(offset_of!(stat, st_atime), 72);
        assert_eq!(size_of::<statfs>(), 120);
        assert_eq!(offset_of!(statfs, f_flags), 80);
        assert_eq!(size_of::<timespec>(), 16);
        assert_eq!(offset_of!(timespec, tv_nsec), 8);
        assert_eq!(size_of::<rusage>(), 144);
        assert_eq!(offset_of!(rusage, ru_maxrss), 32);

        // The first name byte precedes the end of the padded C structure.
        assert_eq!(size_of::<linux_dirent64>(), 24);
        assert_eq!(offset_of!(linux_dirent64, d_reclen), 16);
        assert_eq!(offset_of!(linux_dirent64, d_name), 19);
    }

    #[test]
    fn arm64_signal_layouts() {
        assert_eq!(size_of::<sigaction>(), 32);
        assert_eq!(offset_of!(sigaction, sa_mask), 24);
        assert_eq!(size_of::<siginfo>(), 128);
        assert_eq!(size_of::<stack_t>(), 24);
        assert_eq!(offset_of!(stack_t, ss_size), 16);
        assert_eq!(size_of::<sigcontext>(), 4384);
        assert_eq!(align_of::<sigcontext>(), 16);
        assert_eq!(offset_of!(sigcontext, pc), 264);
        assert_eq!(offset_of!(sigcontext, __reserved), 288);
        assert_eq!(size_of::<ucontext>(), 4560);
        assert_eq!(offset_of!(ucontext, uc_sigmask), 40);
        assert_eq!(offset_of!(ucontext, uc_mcontext), 176);
    }

    #[test]
    fn arm64_events_and_futexes() {
        assert_eq!(size_of::<epoll_event>(), 16);
        assert_eq!(align_of::<epoll_event>(), 8);
        assert_eq!(offset_of!(epoll_event, data), 8);
        assert_eq!(EPOLLIN | EPOLLET, 0x8000_0001);
        assert_eq!(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC, 0x8_0801);
        assert_eq!(TFD_NONBLOCK | TFD_CLOEXEC, 0x8_0800);
        assert_eq!(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, 3);
        assert_eq!(FUTEX_WAIT_BITSET_PRIVATE, 137);
        assert_eq!(FUTEX_CLOCK_REALTIME, 256);
        assert_eq!(FUTEX_BITSET_MATCH_ANY, u32::MAX);
    }

    #[test]
    fn arm64_binder_layouts() {
        assert_eq!(size_of::<binder_write_read>(), 48);
        assert_eq!(offset_of!(binder_write_read, read_buffer), 40);
        assert_eq!(size_of::<binder_transaction_data>(), 64);
        assert_eq!(offset_of!(binder_transaction_data, data), 48);
        assert_eq!(size_of::<binder_transaction_data_sg>(), 72);
        assert_eq!(offset_of!(binder_transaction_data_sg, buffers_size), 64);
        assert_eq!(size_of::<flat_binder_object>(), 24);
        assert_eq!(offset_of!(flat_binder_object, cookie), 16);
        assert_eq!(size_of::<binder_fd_array_object>(), 32);
        assert_eq!(size_of::<binder_buffer_object>(), 40);
        assert_eq!(size_of::<binder_version>(), 4);
        assert_eq!(size_of::<binder_extended_error>(), 12);
        assert_eq!(size_of::<binder_handle_cookie>(), 12);
        assert_eq!(offset_of!(binder_handle_cookie, cookie), 4);
    }

    #[test]
    fn arm64_binder_numbers() {
        assert_eq!(BINDER_CURRENT_PROTOCOL_VERSION, 8);
        assert_eq!(BINDER_WRITE_READ, 0xc030_6201);
        assert_eq!(BINDER_SET_MAX_THREADS, 0x4004_6205);
        assert_eq!(BINDER_VERSION, 0xc004_6209);
        assert_eq!(BINDER_SET_CONTEXT_MGR_EXT, 0x4018_620d);
        assert_eq!(BINDER_GET_EXTENDED_ERROR, 0xc00c_6211);
        assert_eq!(BC_TRANSACTION, 0x4040_6300);
        assert_eq!(BC_TRANSACTION_SG, 0x4048_6311);
        assert_eq!(BC_REQUEST_DEATH_NOTIFICATION, 0x400c_630e);
        assert_eq!(BC_ENTER_LOOPER, 0x630c);
        assert_eq!(BR_NOOP, 0x720c);
        assert_eq!(BR_TRANSACTION, 0x8040_7202);
        assert_eq!(BR_TRANSACTION_SEC_CTX, 0x8048_7202);
        assert_eq!(BR_ATTEMPT_ACQUIRE, 0x8018_720b);
    }

    #[test]
    fn arm64_uffd_layouts_and_numbers() {
        use uffd::*;
        assert_eq!(size_of::<uffdio_api>(), 24);
        assert_eq!(offset_of!(uffdio_api, features), 8);
        assert_eq!(offset_of!(uffdio_api, ioctls), 16);
        assert_eq!(size_of::<uffdio_range>(), 16);
        assert_eq!(size_of::<uffdio_register>(), 32);
        assert_eq!(offset_of!(uffdio_register, mode), 16);
        assert_eq!(offset_of!(uffdio_register, ioctls), 24);
        assert_eq!(size_of::<uffdio_copy>(), 40);
        assert_eq!(offset_of!(uffdio_copy, mode), 24);
        assert_eq!(offset_of!(uffdio_copy, copy), 32);
        assert_eq!(size_of::<uffdio_zeropage>(), 32);
        assert_eq!(offset_of!(uffdio_zeropage, mode), 16);
        assert_eq!(offset_of!(uffdio_zeropage, zeropage), 24);
        assert_eq!(size_of::<uffdio_writeprotect>(), 24);
        assert_eq!(size_of::<uffdio_continue>(), 32);
        assert_eq!(size_of::<uffdio_poison>(), 32);
        assert_eq!(size_of::<uffdio_move>(), 40);
        assert_eq!(UFFDIO_API, 0xc018_aa3f);
        assert_eq!(UFFDIO_REGISTER, 0xc020_aa00);
        assert_eq!(UFFDIO_UNREGISTER, 0x8010_aa01);
        assert_eq!(UFFDIO_WAKE, 0x8010_aa02);
        assert_eq!(UFFDIO_COPY, 0xc028_aa03);
        assert_eq!(UFFDIO_ZEROPAGE, 0xc020_aa04);
        assert_eq!(UFFDIO_MOVE, 0xc028_aa05);
        assert_eq!(UFFDIO_WRITEPROTECT, 0xc018_aa06);
        assert_eq!(UFFDIO_CONTINUE, 0xc020_aa07);
        assert_eq!(UFFDIO_POISON, 0xc020_aa08);
        assert_eq!(UFFD_API, 0xAA);
        assert_eq!(UFFD_FEATURE_SIGBUS, 1 << 7);
        assert_eq!(UFFD_USER_MODE_ONLY, 1);
    }

    #[test]
    fn arm64_drm_layouts_and_numbers() {
        use drm::*;
        // Layouts and ioctl encodings follow Linux arm64 UAPI (from bionic's
        // cleaned headers: include/uapi/drm/{drm,drm_mode,virtgpu_drm}.h,
        // include/uapi/linux/{dma-buf,dma-heap,sync_file}.h, and
        // include/uapi/asm-generic/ioctl.h).
        assert_eq!(size_of::<drm_version>(), 64);
        assert_eq!(offset_of!(drm_version, name_len), 16);
        assert_eq!(offset_of!(drm_version, name), 24);
        assert_eq!(size_of::<drm_virtgpu_resource_create_blob>(), 48);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, size), 16);
        assert_eq!(offset_of!(drm_virtgpu_resource_create_blob, blob_id), 40);
        assert_eq!(size_of::<drm_virtgpu_execbuffer>(), 64);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, fence_fd), 28);
        assert_eq!(offset_of!(drm_virtgpu_execbuffer, out_syncobjs), 56);
        assert_eq!(size_of::<drm_mode_atomic>(), 56);
        assert_eq!(offset_of!(drm_mode_atomic, objs_ptr), 8);
        assert_eq!(offset_of!(drm_mode_atomic, user_data), 48);
        assert_eq!(size_of::<drm_event_vblank>(), 32);
        assert_eq!(size_of::<sync_merge_data>(), 48);
        assert_eq!(size_of::<sync_fence_info>(), 80);
        assert_eq!(size_of::<sync_file_info>(), 56);
        assert_eq!(offset_of!(sync_file_info, status), 32);
        assert_eq!(offset_of!(sync_file_info, sync_fence_info), 48);
        assert_eq!(size_of::<dma_buf_sync>(), 8);
        assert_eq!(size_of::<dma_heap_allocation_data>(), 24);

        assert_eq!(DRM_IOCTL_VERSION, 0xc040_6400);
        assert_eq!(DRM_IOCTL_GEM_CLOSE, 0x4008_6409);
        assert_eq!(DRM_IOCTL_GET_CAP, 0xc010_640c);
        assert_eq!(DRM_IOCTL_SET_CLIENT_CAP, 0x4010_640d);
        assert_eq!(DRM_IOCTL_PRIME_HANDLE_TO_FD, 0xc00c_642d);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE, 0xc00c_642e);
        assert_eq!(DRM_IOCTL_MODE_ATOMIC, 0xc038_64bc);
        assert_eq!(DRM_IOCTL_VIRTGPU_EXECBUFFER, 0xc040_6442);
        assert_eq!(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, 0xc030_644a);
        assert_eq!(DRM_IOCTL_VIRTGPU_CONTEXT_INIT, 0xc010_644b);
        assert_eq!(DMA_BUF_IOCTL_SYNC, 0x4008_6200);
        assert_eq!(DMA_HEAP_IOCTL_ALLOC, 0xc018_4800);
        assert_eq!(SYNC_IOC_MERGE, 0xc030_3e03);
        assert_eq!(SYNC_IOC_FILE_INFO, 0xc038_3e04);
    }
}
