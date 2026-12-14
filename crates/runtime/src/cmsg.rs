// SPDX-License-Identifier: GPL-3.0-or-later

//! Control-message (`cmsghdr`) encoding and decoding for `AF_UNIX` `sendmsg` /
//! `recvmsg` (`SCM_RIGHTS` and `SCM_CREDENTIALS`).
//!
//! Layout follows Linux 64-bit (`aarch64` / LP64) `man 3 cmsg` macros using
//! [`anzu_abi::uapi::cmsghdr`] and [`anzu_abi::uapi::ucred`].

use core::mem::{align_of, size_of};

use anzu_abi::errno::EINVAL;
use anzu_abi::uapi::{SCM_CREDENTIALS, SCM_RIGHTS, SOL_SOCKET, cmsghdr, ucred};

/// Maximum number of file descriptors Linux permits in one `SCM_RIGHTS` send
/// (`SCM_MAX_FD` in `include/net/scm.h`).
pub const SCM_MAX_FD: usize = 253;

/// Alignment granularity of `cmsghdr` entries (pointer-sized, 8 bytes on 64-bit).
pub const CMSG_ALIGN_SIZE: usize = size_of::<usize>();

/// Rounds `len` up to a multiple of [`CMSG_ALIGN_SIZE`] (`CMSG_ALIGN`).
#[inline]
pub const fn cmsg_align(len: usize) -> usize {
    (len + CMSG_ALIGN_SIZE - 1) & !(CMSG_ALIGN_SIZE - 1)
}

/// Aligned size of `cmsghdr` (`CMSG_HDRLEN`, 16 bytes on 64-bit Linux).
pub const CMSG_HDRLEN: usize = cmsg_align(size_of::<cmsghdr>());

/// `CMSG_LEN(len)`: header length plus unpadded payload length.
#[inline]
pub const fn cmsg_len(payload_len: usize) -> usize {
    CMSG_HDRLEN + payload_len
}

/// `CMSG_SPACE(len)`: total buffer space including trailing alignment padding.
#[inline]
pub const fn cmsg_space(payload_len: usize) -> usize {
    CMSG_HDRLEN + cmsg_align(payload_len)
}

// Sanity checks against the generated UAPI structs.
const _: () = {
    assert!(size_of::<cmsghdr>() == 16);
    assert!(align_of::<cmsghdr>() == 8);
    assert!(size_of::<ucred>() == 12);
    assert!(align_of::<ucred>() == 4);
    assert!(CMSG_HDRLEN == 16);
};

/// Decoded `SOL_SOCKET` control messages from a `sendmsg` control buffer.
#[derive(Debug, Default)]
pub struct ParsedControl {
    /// Concatenated descriptor numbers from any `SCM_RIGHTS` control messages.
    pub fds: Vec<i32>,
    /// Explicit credentials from `SCM_CREDENTIALS`, if present.
    pub creds: Option<ucred>,
}

impl PartialEq for ParsedControl {
    fn eq(&self, other: &Self) -> bool {
        self.fds == other.fds
            && match (self.creds, other.creds) {
                (None, None) => true,
                (Some(a), Some(b)) => a.pid == b.pid && a.uid == b.uid && a.gid == b.gid,
                _ => false,
            }
    }
}

impl Eq for ParsedControl {}

/// Parses a Linux `msg_control` byte buffer into `SCM_RIGHTS` and
/// `SCM_CREDENTIALS` records.
pub fn parse_control(buf: &[u8]) -> Result<ParsedControl, i64> {
    let mut parsed = ParsedControl::default();
    let mut off = 0usize;

    while off < buf.len() {
        let rem = buf.len() - off;
        if rem < CMSG_HDRLEN {
            return Err(EINVAL);
        }
        let cmsg_len_val =
            usize::from_ne_bytes(buf[off..off + size_of::<usize>()].try_into().unwrap());
        let level_off = off + size_of::<usize>();
        let cmsg_level =
            i32::from_ne_bytes(buf[level_off..level_off + 4].try_into().unwrap()) as u32;
        let cmsg_type =
            i32::from_ne_bytes(buf[level_off + 4..level_off + 8].try_into().unwrap()) as u32;

        if cmsg_len_val < CMSG_HDRLEN || cmsg_len_val > rem {
            return Err(EINVAL);
        }

        let payload = &buf[off + CMSG_HDRLEN..off + cmsg_len_val];
        if cmsg_level != SOL_SOCKET {
            return Err(EINVAL);
        }
        match cmsg_type {
            SCM_RIGHTS => {
                if !payload.len().is_multiple_of(size_of::<i32>()) {
                    return Err(EINVAL);
                }
                let count = payload.len() / size_of::<i32>();
                if parsed.fds.len().saturating_add(count) > SCM_MAX_FD {
                    return Err(EINVAL);
                }
                for &chunk in payload.as_chunks::<4>().0 {
                    parsed.fds.push(i32::from_ne_bytes(chunk));
                }
            }
            SCM_CREDENTIALS => {
                if payload.len() != size_of::<ucred>() {
                    return Err(EINVAL);
                }
                let pid = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                let uid = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let gid = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                parsed.creds = Some(ucred { pid, uid, gid });
            }
            _ => return Err(EINVAL),
        }

        let step = cmsg_align(cmsg_len_val);
        if step >= rem {
            break;
        }
        off += step;
    }

    Ok(parsed)
}

/// Incremental writer for a `recvmsg` `msg_control` output buffer.
pub struct ControlWriter<'a> {
    buf: &'a mut [u8],
    offset: usize,
    truncated: bool,
}

impl<'a> ControlWriter<'a> {
    /// Creates a writer over the caller's control buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            offset: 0,
            truncated: false,
        }
    }

    /// Writes a `SOL_SOCKET` / `SCM_CREDENTIALS` control message.
    ///
    /// Sets the truncation flag if the remaining buffer cannot hold
    /// `CMSG_LEN(sizeof(ucred))`.
    pub fn push_credentials(&mut self, cred: ucred) {
        let payload_len = size_of::<ucred>();
        let needed = cmsg_len(payload_len);
        let rem = self.buf.len().saturating_sub(self.offset);
        if rem < needed {
            self.truncated = true;
            return;
        }
        let mut payload = [0u8; size_of::<ucred>()];
        payload[0..4].copy_from_slice(&cred.pid.to_ne_bytes());
        payload[4..8].copy_from_slice(&cred.uid.to_ne_bytes());
        payload[8..12].copy_from_slice(&cred.gid.to_ne_bytes());
        self.write_cmsg(SOL_SOCKET, SCM_CREDENTIALS, &payload);
    }

    /// Installs as many `files` as fit in the remaining control buffer and
    /// writes a `SOL_SOCKET` / `SCM_RIGHTS` control message.
    ///
    /// Any files that do not fit in the buffer (or for which `install_fd`
    /// returns an error) are dropped immediately and the truncation flag
    /// (`MSG_CTRUNC`) is set.
    pub fn push_rights<F, I>(&mut self, files: Vec<F>, mut install_fd: I)
    where
        I: FnMut(F) -> Result<i32, i64>,
    {
        if files.is_empty() {
            return;
        }
        let rem = self.buf.len().saturating_sub(self.offset);
        let max_fds = if rem >= cmsg_len(size_of::<i32>()) {
            (rem - CMSG_HDRLEN) / size_of::<i32>()
        } else {
            0
        };
        if max_fds == 0 {
            self.truncated = true;
            drop(files);
            return;
        }

        let total = files.len();
        let mut installed = Vec::with_capacity(total.min(max_fds));
        let mut iter = files.into_iter();
        for _ in 0..max_fds {
            let Some(f) = iter.next() else {
                break;
            };
            match install_fd(f) {
                Ok(fd) => installed.push(fd),
                Err(_) => {
                    self.truncated = true;
                    break;
                }
            }
        }
        if iter.next().is_some() {
            self.truncated = true;
            // Drop any remaining files so their references are released.
            drop(iter);
        }

        if installed.is_empty() {
            return;
        }
        let mut payload = Vec::with_capacity(installed.len() * size_of::<i32>());
        for fd in installed {
            payload.extend_from_slice(&fd.to_ne_bytes());
        }
        self.write_cmsg(SOL_SOCKET, SCM_RIGHTS, &payload);
    }

    fn write_cmsg(&mut self, level: u32, ctype: u32, payload: &[u8]) {
        let total_len = cmsg_len(payload.len());
        let space = cmsg_space(payload.len());
        let base = self.offset;
        let rem = self.buf.len() - base;
        debug_assert!(rem >= total_len);

        // Zero header + payload + any available alignment tail.
        let clear_len = space.min(rem);
        self.buf[base..base + clear_len].fill(0);

        self.buf[base..base + size_of::<usize>()].copy_from_slice(&total_len.to_ne_bytes());
        let lo = base + size_of::<usize>();
        self.buf[lo..lo + 4].copy_from_slice(&(level as i32).to_ne_bytes());
        self.buf[lo + 4..lo + 8].copy_from_slice(&(ctype as i32).to_ne_bytes());
        self.buf[base + CMSG_HDRLEN..base + total_len].copy_from_slice(payload);

        self.offset = base + clear_len;
    }

    /// Finishes writing and returns `(bytes_written, truncated)`.
    pub fn finish(self) -> (usize, bool) {
        (self.offset, self.truncated)
    }
}

/// Encodes a single `SOL_SOCKET` / `SCM_RIGHTS` control message into a fresh `Vec<u8>`.
pub fn encode_rights(fds: &[i32]) -> Vec<u8> {
    let mut buf = vec![0u8; cmsg_space(core::mem::size_of_val(fds))];
    let mut w = ControlWriter::new(&mut buf);
    let payload_len = core::mem::size_of_val(fds);
    let mut payload = Vec::with_capacity(payload_len);
    for &fd in fds {
        payload.extend_from_slice(&fd.to_ne_bytes());
    }
    w.write_cmsg(SOL_SOCKET, SCM_RIGHTS, &payload);
    let (n, _) = w.finish();
    buf.truncate(n);
    buf
}

/// Encodes a single `SOL_SOCKET` / `SCM_CREDENTIALS` control message into a fresh `Vec<u8>`.
pub fn encode_credentials(cred: ucred) -> Vec<u8> {
    let mut buf = vec![0u8; cmsg_space(size_of::<ucred>())];
    let mut w = ControlWriter::new(&mut buf);
    w.push_credentials(cred);
    let (n, _) = w.finish();
    buf.truncate(n);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_rights_and_credentials() {
        let cred = ucred {
            pid: 42,
            uid: 1000,
            gid: 1001,
        };
        let mut buf = encode_credentials(cred);
        buf.extend_from_slice(&encode_rights(&[3, 7, 11]));

        let parsed = parse_control(&buf).unwrap();
        assert_eq!(parsed.fds, vec![3, 7, 11]);
        let got = parsed.creds.unwrap();
        assert_eq!((got.pid, got.uid, got.gid), (42, 1000, 1001));
    }

    #[test]
    fn rejects_over_scm_max_fd_and_malformed_headers() {
        let too_many: Vec<i32> = (0..(SCM_MAX_FD as i32 + 1)).collect();
        let buf = encode_rights(&too_many);
        assert_eq!(parse_control(&buf), Err(EINVAL));

        // Truncated header.
        assert_eq!(parse_control(&[0u8; 8]), Err(EINVAL));
    }

    #[test]
    fn truncation_drops_overflow_files() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Tracked(Arc<AtomicUsize>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicUsize::new(0));
        let files = vec![
            Tracked(Arc::clone(&dropped)),
            Tracked(Arc::clone(&dropped)),
            Tracked(Arc::clone(&dropped)),
        ];

        // Space for only 1 fd: CMSG_HDRLEN (16) + 4 = 20 bytes.
        let mut buf = [0u8; 20];
        let mut kept = Vec::new();
        let mut w = ControlWriter::new(&mut buf);
        w.push_rights(files, |f| {
            let idx = kept.len() as i32 + 10;
            kept.push(f);
            Ok(idx)
        });
        let (written, truncated) = w.finish();
        assert!(truncated);
        assert_eq!(written, 20);
        assert_eq!(kept.len(), 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
        let parsed = parse_control(&buf[..written]).unwrap();
        assert_eq!(parsed.fds, vec![10]);
    }
}
