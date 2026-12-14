// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest transfers stop at the first inaccessible page. No Rust reference
//! ever points into memory that another guest thread can unmap.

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
    fn stop_at_nul_or_fault_or_limit() {
        let mut calls = 0;
        let mut read = |_: u64, dst: &mut [u8]| {
            calls += 1;
            dst.copy_from_slice(b"ab\0");
            true
        };
        assert_eq!(path_bytes(13, 16, &mut read), Ok(b"ab".to_vec()));
        assert_eq!(calls, 1);
        assert_eq!(path_bytes(15, 16, |a, dst| {dst.fill(1); a < 16}), Err(PathError::Fault));
        assert_eq!(path_bytes(0, 16, |_, dst| {dst.fill(1); true}), Err(PathError::TooLong));
    }
}
