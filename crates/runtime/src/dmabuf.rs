// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral `dma-buf` object and `/dev/dma_heap/system` validation model.
//!
//! Deliberately independent of `crates/gpu` so that both `/dev/dma_heap/system`
//! allocations and future DRM `PRIME_HANDLE_TO_FD` exports share the same
//! dma-buf fd semantics.
//!
//! Semantics follow Linux:
//! - `drivers/dma-buf/dma-heap.c` (`dma_heap_ioctl_allocate`, `dma_heap_buffer_alloc`)
//! - `drivers/dma-buf/heaps/system_heap.c` (`system_heap_allocate`)
//! - `drivers/dma-buf/dma-buf.c` (`dma_buf_llseek`, `dma_buf_mmap_internal`,
//!   `dma_buf_set_name`, `dma_buf_ioctl`, `dma_buf_show_fdinfo`)

use std::sync::Mutex;

use anzu_abi::drm::{
    DMA_BUF_NAME_LEN, DMA_BUF_SYNC_RW, DMA_BUF_SYNC_VALID_FLAGS_MASK, DMA_HEAP_VALID_FD_FLAGS,
    DMA_HEAP_VALID_HEAP_FLAGS,
};
use anzu_abi::errno::{EACCES, EINVAL, EOVERFLOW};

/// Linux `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_ACCMODE`, `O_CLOEXEC`
/// (`include/uapi/asm-generic/fcntl.h`).
pub const LINUX_O_RDONLY: u32 = 0;
pub const LINUX_O_WRONLY: u32 = 1;
pub const LINUX_O_RDWR: u32 = 2;
pub const LINUX_O_ACCMODE: u32 = 3;
pub const LINUX_O_CLOEXEC: u32 = 0o200_0000;

/// Linux `lseek` whence values used by `dma_buf_llseek`.
pub const SEEK_SET: u32 = 0;
pub const SEEK_END: u32 = 2;

/// Path of the system dma-buf heap character device.
pub const DMA_HEAP_SYSTEM_PATH: &str = "/dev/dma_heap/system";

/// Validated parameters for a `DMA_HEAP_IOCTL_ALLOC` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapAllocRequest {
    /// Page-aligned buffer size in bytes (always non-zero).
    pub size: u64,
    /// Access mode bits (`LINUX_O_RDONLY`, `LINUX_O_WRONLY`, or `LINUX_O_RDWR`).
    pub accmode: u32,
    /// Whether `O_CLOEXEC` was requested on the returned dma-buf fd.
    pub cloexec: bool,
}

/// Rounds `len` up to a multiple of `page_size` (which must be a power of two).
pub fn page_align(len: u64, page_size: u64) -> Option<u64> {
    debug_assert!(page_size.is_power_of_two());
    let mask = page_size - 1;
    len.checked_add(mask).map(|v| v & !mask)
}

/// Validates a `DMA_HEAP_IOCTL_ALLOC` request against Linux
/// `dma_heap_ioctl_allocate` (`drivers/dma-buf/dma-heap.c`) and
/// `system_heap_allocate` (`drivers/dma-buf/heaps/system_heap.c`).
pub fn validate_heap_alloc(
    len: u64,
    fd_in: u32,
    fd_flags: u32,
    heap_flags: u64,
    page_size: u64,
) -> Result<HeapAllocRequest, i64> {
    if fd_in != 0 {
        return Err(EINVAL);
    }
    if (fd_flags & !DMA_HEAP_VALID_FD_FLAGS) != 0 {
        return Err(EINVAL);
    }
    let accmode = fd_flags & LINUX_O_ACCMODE;
    if accmode == LINUX_O_ACCMODE {
        return Err(EINVAL);
    }
    if (heap_flags & !u64::from(DMA_HEAP_VALID_HEAP_FLAGS)) != 0 {
        return Err(EINVAL);
    }
    if len == 0 {
        return Err(EINVAL);
    }
    let size = page_align(len, page_size).ok_or(EINVAL)?;
    if size == 0 {
        return Err(EINVAL);
    }
    Ok(HeapAllocRequest {
        size,
        accmode,
        cloexec: (fd_flags & LINUX_O_CLOEXEC) != 0,
    })
}

/// A host-neutral `dma-buf` buffer object: size, exporter name, optional debug
/// name set by `DMA_BUF_SET_NAME`, and a generic mapping source `B`.
pub struct DmaBuf<B = ()> {
    size: u64,
    exp_name: String,
    name: Mutex<Option<String>>,
    backing: B,
}

impl<B> DmaBuf<B> {
    /// Creates a new `dma-buf` object of `size` bytes exported by `exp_name`.
    pub fn new(size: u64, exp_name: impl Into<String>, backing: B) -> Self {
        Self {
            size,
            exp_name: exp_name.into(),
            name: Mutex::new(None),
            backing,
        }
    }

    /// Buffer size in bytes (always page-aligned).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Exporter name reported in `/proc/self/fdinfo/<fd>` (`exp_name:`).
    pub fn exp_name(&self) -> &str {
        &self.exp_name
    }

    /// Current buffer name set via `DMA_BUF_SET_NAME`, if any.
    pub fn name(&self) -> Option<String> {
        self.name.lock().unwrap().clone()
    }

    /// Underlying mapping source.
    pub fn backing(&self) -> &B {
        &self.backing
    }

    /// Implements `dma_buf_llseek` (`drivers/dma-buf/dma-buf.c`):
    /// - `(0, SEEK_SET)` returns `0`.
    /// - `(0, SEEK_END)` returns `size`.
    /// - All other `(offset, whence)` pairs return `EINVAL`.
    pub fn lseek(&self, offset: i64, whence: u32) -> Result<i64, i64> {
        if offset != 0 {
            return Err(EINVAL);
        }
        match whence {
            SEEK_SET => Ok(0),
            SEEK_END => i64::try_from(self.size).map_err(|_| EOVERFLOW),
            _ => Err(EINVAL),
        }
    }

    /// Implements `DMA_BUF_IOCTL_SYNC` flag validation
    /// (`drivers/dma-buf/dma-buf.c`, `dma_buf_ioctl`).
    ///
    /// Rejects unknown bits outside `DMA_BUF_SYNC_VALID_FLAGS_MASK` as well as
    /// requests with neither `DMA_BUF_SYNC_READ` nor `DMA_BUF_SYNC_WRITE` set.
    pub fn sync(&self, flags: u64) -> Result<(), i64> {
        if (flags & !u64::from(DMA_BUF_SYNC_VALID_FLAGS_MASK)) != 0 {
            return Err(EINVAL);
        }
        if (flags & u64::from(DMA_BUF_SYNC_RW)) == 0 {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Implements `DMA_BUF_SET_NAME` (`drivers/dma-buf/dma-buf.c`,
    /// `dma_buf_set_name`).
    ///
    /// `raw` is the NUL-stripped byte slice read from userspace. Names of
    /// length `>= DMA_BUF_NAME_LEN` (32, counting NUL) fail with `EINVAL`.
    pub fn set_name(&self, raw: &[u8]) -> Result<(), i64> {
        if raw.len() >= DMA_BUF_NAME_LEN as usize {
            return Err(EINVAL);
        }
        let s = String::from_utf8_lossy(raw).into_owned();
        *self.name.lock().unwrap() = Some(s);
        Ok(())
    }

    /// Validates an `mmap(2)` request against Linux `dma_buf_mmap_internal`
    /// (`drivers/dma-buf/dma-buf.c`).
    pub fn validate_mmap(
        &self,
        offset: u64,
        len: u64,
        page_size: u64,
        prot_write: bool,
        shared: bool,
        accmode: u32,
    ) -> Result<u64, i64> {
        if len == 0 || !offset.is_multiple_of(page_size) {
            return Err(EINVAL);
        }
        let aligned = page_align(len, page_size).ok_or(EINVAL)?;
        let end = offset.checked_add(aligned).ok_or(EINVAL)?;
        if end > self.size {
            return Err(EINVAL);
        }
        // Linux `mm/mmap.c` (`do_mmap`): file mappings require `FMODE_READ`, so
        // `O_WRONLY` descriptors fail with `EACCES` regardless of `prot` or
        // `MAP_SHARED`/`MAP_PRIVATE`; shared writable mappings additionally
        // require `FMODE_WRITE`.
        if accmode == LINUX_O_WRONLY {
            return Err(EACCES);
        }
        if shared && prot_write && accmode == LINUX_O_RDONLY {
            return Err(EACCES);
        }
        Ok(aligned)
    }

    /// Renders `/proc/self/fdinfo/<fd>` text matching Linux `fs/proc/fd.c` and
    /// `dma_buf_show_fdinfo` (`drivers/dma-buf/dma-buf.c`).
    pub fn fdinfo(&self, fd_flags: u32, refcount: usize) -> String {
        let mut out = format!(
            "pos:\t0\nflags:\t0{fd_flags:o}\nsize:\t{}\ncount:\t{refcount}\nexp_name:\t{}\n",
            self.size, self.exp_name
        );
        if let Some(name) = self.name.lock().unwrap().as_deref() {
            out.push_str(&format!("name:\t{name}\n"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::drm::{
        DMA_BUF_SYNC_END, DMA_BUF_SYNC_READ, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE,
    };

    const PAGE: u64 = 16384;

    #[test]
    fn heap_alloc_validation_and_page_rounding() {
        // Exact page multiple.
        let req =
            validate_heap_alloc(3 * PAGE, 0, LINUX_O_RDWR | LINUX_O_CLOEXEC, 0, PAGE).unwrap();
        assert_eq!(
            req,
            HeapAllocRequest {
                size: 3 * PAGE,
                accmode: LINUX_O_RDWR,
                cloexec: true,
            }
        );

        // Non-page-multiple rounds up.
        let req = validate_heap_alloc(PAGE + 1, 0, LINUX_O_RDONLY, 0, PAGE).unwrap();
        assert_eq!(req.size, 2 * PAGE);
        assert_eq!(req.accmode, LINUX_O_RDONLY);
        assert!(!req.cloexec);

        // Zero length, non-zero input fd, bad fd_flags, non-zero heap_flags -> EINVAL.
        assert_eq!(
            validate_heap_alloc(0, 0, LINUX_O_RDWR, 0, PAGE),
            Err(EINVAL)
        );
        assert_eq!(
            validate_heap_alloc(PAGE, 1, LINUX_O_RDWR, 0, PAGE),
            Err(EINVAL)
        );
        assert_eq!(
            validate_heap_alloc(PAGE, 0, LINUX_O_RDWR | 0o4000, 0, PAGE),
            Err(EINVAL)
        );
        assert_eq!(
            validate_heap_alloc(PAGE, 0, LINUX_O_ACCMODE, 0, PAGE),
            Err(EINVAL)
        );
        assert_eq!(
            validate_heap_alloc(PAGE, 0, LINUX_O_RDWR, 1, PAGE),
            Err(EINVAL)
        );
        assert_eq!(
            validate_heap_alloc(u64::MAX, 0, LINUX_O_RDWR, 0, PAGE),
            Err(EINVAL)
        );
    }

    #[test]
    fn dmabuf_lseek_sync_name_fdinfo_and_mmap_checks() {
        let buf = DmaBuf::new(3 * PAGE, "system", ());

        // lseek supports only (0, SEEK_SET) and (0, SEEK_END).
        assert_eq!(buf.lseek(0, SEEK_SET), Ok(0));
        assert_eq!(buf.lseek(0, SEEK_END), Ok((3 * PAGE) as i64));
        assert_eq!(buf.lseek(1, SEEK_SET), Err(EINVAL));
        assert_eq!(buf.lseek(0, 1), Err(EINVAL)); // SEEK_CUR

        // DMA_BUF_IOCTL_SYNC: READ/WRITE/RW with START or END succeed; 0, END alone, or extra bits fail.
        for valid in [
            DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ,
            DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE,
            DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW,
            DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ,
            DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE,
            DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW,
        ] {
            assert_eq!(buf.sync(u64::from(valid)), Ok(()));
        }
        assert_eq!(buf.sync(0), Err(EINVAL));
        assert_eq!(buf.sync(u64::from(DMA_BUF_SYNC_END)), Err(EINVAL));
        assert_eq!(buf.sync(0x100 | u64::from(DMA_BUF_SYNC_RW)), Err(EINVAL));

        // fdinfo before and after DMA_BUF_SET_NAME.
        let before = buf.fdinfo(LINUX_O_RDWR | LINUX_O_CLOEXEC, 1);
        assert!(before.contains("size:\t49152\n"));
        assert!(before.contains("exp_name:\tsystem\n"));
        assert!(!before.contains("\nname:\t"));

        assert_eq!(buf.set_name(&[b'x'; 32]), Err(EINVAL));
        buf.set_name(b"surface-frame").unwrap();
        assert_eq!(buf.name().as_deref(), Some("surface-frame"));
        let after = buf.fdinfo(LINUX_O_RDWR | LINUX_O_CLOEXEC, 2);
        assert!(after.contains("count:\t2\n"));
        assert!(after.contains("name:\tsurface-frame\n"));

        // mmap validation.
        assert_eq!(
            buf.validate_mmap(0, 3 * PAGE, PAGE, true, true, LINUX_O_RDWR),
            Ok(3 * PAGE)
        );
        assert_eq!(
            buf.validate_mmap(PAGE, 2 * PAGE, PAGE, true, true, LINUX_O_RDWR),
            Ok(2 * PAGE)
        );
        assert_eq!(
            buf.validate_mmap(PAGE, 3 * PAGE, PAGE, true, true, LINUX_O_RDWR),
            Err(EINVAL)
        );
        assert_eq!(
            buf.validate_mmap(4096, PAGE, PAGE, true, true, LINUX_O_RDWR),
            Err(EINVAL)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, true, LINUX_O_RDONLY),
            Err(EACCES)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, false, true, LINUX_O_RDONLY),
            Ok(PAGE)
        );
    }

    #[test]
    fn mmap_access_modes_match_linux() {
        let buf = DmaBuf::new(PAGE, "system", ());
        // O_RDONLY: shared read ok, shared write EACCES, private write ok.
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, false, true, LINUX_O_RDONLY),
            Ok(PAGE)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, true, LINUX_O_RDONLY),
            Err(EACCES)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, false, LINUX_O_RDONLY),
            Ok(PAGE)
        );

        // O_WRONLY: no FMODE_READ -> all file mappings fail with EACCES.
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, false, true, LINUX_O_WRONLY),
            Err(EACCES)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, true, LINUX_O_WRONLY),
            Err(EACCES)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, false, false, LINUX_O_WRONLY),
            Err(EACCES)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, false, LINUX_O_WRONLY),
            Err(EACCES)
        );

        // O_RDWR: both shared read and shared write succeed.
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, false, true, LINUX_O_RDWR),
            Ok(PAGE)
        );
        assert_eq!(
            buf.validate_mmap(0, PAGE, PAGE, true, true, LINUX_O_RDWR),
            Ok(PAGE)
        );
    }
}
