// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest transfers stop at the first inaccessible page. No Rust reference
//! ever points into memory that another guest thread can unmap.

fn copy_pages(
    base: u64,
    len: usize,
    page: usize,
    mut transfer: impl FnMut(u64, std::ops::Range<usize>) -> bool,
) -> usize {
    let mut done = 0;
    while done < len {
        let Some(addr) = base.checked_add(done as u64) else {
            break;
        };
        let end = done + (len - done).min(page - addr as usize % page);
        if !transfer(addr, done..end) {
            break;
        }
        done = end;
    }
    done
}

#[derive(Debug, PartialEq)]
enum StringError {
    Fault,
    TooLong,
}

/// The bytes before the NUL of a string at `base` that has one within its
/// first `max` bytes.
fn string_bytes(
    base: u64,
    max: usize,
    page: usize,
    mut read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<Vec<u8>, StringError> {
    let mut chunk = vec![0; page.min(max)];
    let mut out = Vec::new();
    let mut ended = false;
    let copied = copy_pages(base, max, page, |addr, range| {
        let part = &mut chunk[..range.len()];
        if !read(addr, part) {
            return false;
        }
        let n = part.iter().position(|&b| b == 0);
        out.extend_from_slice(&part[..n.unwrap_or(part.len())]);
        ended = n.is_some();
        !ended
    });
    match ended {
        true => Ok(out),
        false if copied == max => Err(StringError::TooLong),
        false => Err(StringError::Fault),
    }
}

#[cfg(target_vendor = "apple")]
pub use darwin::*;

#[cfg(target_vendor = "apple")]
mod darwin {
    use super::{StringError, copy_pages, string_bytes};
    use anzu_abi::errno::{EFAULT, ENAMETOOLONG};
    use mach2::traps::mach_task_self;
    use mach2::vm::{mach_vm_read_overwrite, mach_vm_region, mach_vm_write};
    use mach2::vm_prot::{VM_PROT_READ, VM_PROT_WRITE};
    use mach2::vm_region::{
        VM_REGION_BASIC_INFO_64, VM_REGION_BASIC_INFO_COUNT_64, vm_region_basic_info_64,
    };

    const PAGE: usize = crate::darwin::vm::PAGE as usize;

    fn read_page(addr: u64, dst: &mut [u8]) -> bool {
        let mut got = 0;
        // SAFETY: Mach checks the source. Only the local slice is borrowed.
        let kr = unsafe {
            mach_vm_read_overwrite(
                mach_task_self(),
                addr,
                dst.len() as u64,
                dst.as_mut_ptr() as u64,
                &mut got,
            )
        };
        kr == 0 && got == dst.len() as u64
    }

    /// A path, as Linux's `getname()` copies one: `EFAULT` for a fault
    /// before its NUL, `ENAMETOOLONG` for none within `PATH_MAX` bytes.
    pub fn path(addr: u64) -> Result<String, i64> {
        const PATH_MAX: usize = 4096;
        let bytes = c_string(addr, PATH_MAX, ENAMETOOLONG)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The bytes of a NUL-terminated string with its NUL within `max`
    /// bytes: `EFAULT` for a fault before the NUL, `too_long` for none.
    pub fn c_string(addr: u64, max: usize, too_long: i64) -> Result<Vec<u8>, i64> {
        string_bytes(addr, max, PAGE, read_page).map_err(|e| match e {
            StringError::Fault => EFAULT,
            StringError::TooLong => too_long,
        })
    }

    pub fn read(addr: u64, dst: &mut [u8]) -> usize {
        copy_pages(addr, dst.len(), PAGE, |a, range| {
            read_page(a, &mut dst[range])
        })
    }

    pub fn write(addr: u64, src: &[u8]) -> usize {
        copy_pages(addr, src.len(), PAGE, |a, range| {
            let part = &src[range];
            // SAFETY: Mach checks the destination. The source lives for the call
            // and its size is bounded by one page.
            unsafe {
                mach_vm_write(
                    mach_task_self(),
                    a,
                    part.as_ptr() as usize,
                    part.len() as u32,
                ) == 0
            }
        })
    }

    pub fn output(addr: u64, src: &[u8], success: i64) -> i64 {
        if write(addr, src) == src.len() {
            success
        } else {
            -EFAULT
        }
    }

    /// Limit a single kernel I/O call to contiguous accessible regions.
    /// Keeping one call preserves pipe atomicity, blocking and shared offsets.
    /// The map can change afterwards: only the kernel may use this pointer.
    pub fn io_len(base: u64, len: u64, into_guest: bool) -> Result<usize, i64> {
        let access = if into_guest {
            VM_PROT_WRITE
        } else {
            VM_PROT_READ
        };
        let len = len.min((i32::MAX as u64 + 1) - PAGE as u64);
        let mut done = 0;
        while done < len {
            let Some(addr) = base.checked_add(done) else {
                break;
            };
            let mut start = addr;
            let mut size = 0;
            let mut count = VM_REGION_BASIC_INFO_COUNT_64;
            let mut object = 0;
            // SAFETY: plain integer fields, filled by Mach.
            let mut info: vm_region_basic_info_64 = unsafe { std::mem::zeroed() };
            // SAFETY: all outputs are local and sized for the requested flavor.
            let kr = unsafe {
                mach_vm_region(
                    mach_task_self(),
                    &mut start,
                    &mut size,
                    VM_REGION_BASIC_INFO_64,
                    (&mut info as *mut vm_region_basic_info_64).cast(),
                    &mut count,
                    &mut object,
                )
            };
            if object != 0 {
                // SAFETY: release the send right returned by mach_vm_region.
                unsafe { mach2::mach_port::mach_port_deallocate(mach_task_self(), object) };
            }
            if kr != 0 || start > addr || info.protection & access == 0 {
                break;
            }
            let available = size.saturating_sub(addr - start);
            if available == 0 {
                break;
            }
            done += available.min(len - done);
        }
        if done == 0 && len != 0 {
            Err(EFAULT)
        } else {
            Ok(done as usize)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_across_unmapped_page() {
        let mut mapping = [0u8; 16];
        let source = *b"abcdefgh";
        let n = copy_pages(12, source.len(), 16, |addr, range| {
            let Some(dst) = mapping.get_mut(addr as usize..addr as usize + range.len()) else {
                return false;
            };
            dst.copy_from_slice(&source[range]);
            true
        });
        assert_eq!(n, 4);
        assert_eq!(&mapping[12..], b"abcd");
        assert_eq!(copy_pages(16, 1, 16, |_, _| false), 0);
    }

    #[test]
    fn no_wrap_or_empty_access() {
        assert_eq!(copy_pages(u64::MAX, 3, 16, |_, _| true), 1);
        assert_eq!(copy_pages(0, 0, 16, |_, _| panic!()), 0);
    }

    #[test]
    fn string_spans_pages_up_to_its_limit() {
        let mut mem = [0u8; 64];
        mem[..20].copy_from_slice(b"0123456789abcdefghij");
        let read = |a: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&mem[a as usize..a as usize + dst.len()]);
            true
        };
        let want = b"3456789abcdefghij".to_vec();
        assert_eq!(string_bytes(3, 18, 8, read), Ok(want));
        assert_eq!(string_bytes(3, 17, 8, read), Err(StringError::TooLong));
    }

    #[test]
    fn stop_at_nul_or_fault_or_limit() {
        let mut calls = 0;
        let mut read = |_: u64, dst: &mut [u8]| {
            calls += 1;
            dst.copy_from_slice(b"ab\0");
            true
        };
        assert_eq!(string_bytes(13, 4096, 16, &mut read), Ok(b"ab".to_vec()));
        assert_eq!(calls, 1);
        assert_eq!(
            string_bytes(15, 4096, 16, |a, dst| {
                dst.fill(1);
                a < 16
            }),
            Err(StringError::Fault)
        );
        assert_eq!(
            string_bytes(0, 4096, 16, |_, dst| {
                dst.fill(1);
                true
            }),
            Err(StringError::TooLong)
        );
    }
}
