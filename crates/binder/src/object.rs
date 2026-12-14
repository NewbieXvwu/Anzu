// SPDX-License-Identifier: GPL-3.0-or-later
//! The objects inside a transaction's data, found through its offsets array,
//! and the driver's checks on them.
//!
//! The rules follow the Linux driver's behaviour (object alignment, bounds,
//! no overlap, scatter-gather capacity, and parents of `BINDER_TYPE_PTR` and
//! `BINDER_TYPE_FDA` that must sit on the chain of the last buffer). Starnix's
//! `binderfs` (BSD-3-Clause) was read as a second reference for the parent
//! chain; no code is taken from either.

use crate::Error;
use crate::uapi::*;

/// One object in a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// A local node (`BINDER_TYPE_BINDER`, or `WEAK_BINDER` when `weak`).
    Binder {
        weak: bool,
        flags: u32,
        ptr: u64,
        cookie: u64,
    },
    /// A reference (`BINDER_TYPE_HANDLE`, or `WEAK_HANDLE` when `weak`).
    Handle {
        weak: bool,
        flags: u32,
        handle: u32,
        cookie: u64,
    },
    /// A file descriptor (`BINDER_TYPE_FD`).
    Fd { fd: u32, cookie: u64 },
    /// An array of file descriptors inside a parent buffer (`BINDER_TYPE_FDA`).
    FdArray {
        num_fds: u64,
        parent: u64,
        parent_offset: u64,
    },
    /// A buffer copied alongside the data (`BINDER_TYPE_PTR`).
    Buffer {
        flags: u32,
        buffer: u64,
        length: u64,
        parent: u64,
        parent_offset: u64,
    },
}

impl Object {
    /// Decodes the object at the start of `b`. An unknown type or an object
    /// that does not fit in `b` is `Invalid`, as in the driver.
    pub fn decode(b: &[u8]) -> Result<Object, Error> {
        let ty = u32::from_le_bytes(b.get(..4).ok_or(Error::Invalid)?.try_into().unwrap());
        let obj = match ty {
            BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                let o = FlatBinderObject::read(b).ok_or(Error::Invalid)?;
                let weak = ty == BINDER_TYPE_WEAK_BINDER;
                Object::Binder {
                    weak,
                    flags: o.flags,
                    ptr: o.binder,
                    cookie: o.cookie,
                }
            }
            BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                let o = FlatBinderObject::read(b).ok_or(Error::Invalid)?;
                let weak = ty == BINDER_TYPE_WEAK_HANDLE;
                Object::Handle {
                    weak,
                    flags: o.flags,
                    handle: o.binder as u32,
                    cookie: o.cookie,
                }
            }
            BINDER_TYPE_FD => {
                let o = FdObject::read(b).ok_or(Error::Invalid)?;
                Object::Fd {
                    fd: o.fd as u32,
                    cookie: o.cookie,
                }
            }
            BINDER_TYPE_FDA => {
                let o = FdArrayObject::read(b).ok_or(Error::Invalid)?;
                Object::FdArray {
                    num_fds: o.num_fds,
                    parent: o.parent,
                    parent_offset: o.parent_offset,
                }
            }
            BINDER_TYPE_PTR => {
                let o = BufferObject::read(b).ok_or(Error::Invalid)?;
                Object::Buffer {
                    flags: o.flags,
                    buffer: o.buffer,
                    length: o.length,
                    parent: o.parent,
                    parent_offset: o.parent_offset,
                }
            }
            _ => return Err(Error::Invalid),
        };
        Ok(obj)
    }

    /// The object's size in the data.
    pub fn size(&self) -> usize {
        match self {
            Object::Binder { .. } | Object::Handle { .. } => FlatBinderObject::SIZE,
            Object::Fd { .. } => FdObject::SIZE,
            Object::FdArray { .. } => FdArrayObject::SIZE,
            Object::Buffer { .. } => BufferObject::SIZE,
        }
    }

    /// Writes the object to the start of `b`, which holds at least
    /// [`size`](Self::size) bytes. Translation rewrites objects in place
    /// this way.
    pub fn encode(&self, b: &mut [u8]) {
        match *self {
            Object::Binder {
                weak,
                flags,
                ptr,
                cookie,
            } => FlatBinderObject {
                hdr_type: if weak {
                    BINDER_TYPE_WEAK_BINDER
                } else {
                    BINDER_TYPE_BINDER
                },
                flags,
                binder: ptr,
                cookie,
            }
            .encode(b),
            Object::Handle {
                weak,
                flags,
                handle,
                cookie,
            } => FlatBinderObject {
                hdr_type: if weak {
                    BINDER_TYPE_WEAK_HANDLE
                } else {
                    BINDER_TYPE_HANDLE
                },
                flags,
                binder: handle as u64,
                cookie,
            }
            .encode(b),
            Object::Fd { fd, cookie } => FdObject {
                hdr_type: BINDER_TYPE_FD,
                pad_flags: 0,
                fd: fd as u64,
                cookie,
            }
            .encode(b),
            Object::FdArray {
                num_fds,
                parent,
                parent_offset,
            } => FdArrayObject {
                hdr_type: BINDER_TYPE_FDA,
                pad: 0,
                num_fds,
                parent,
                parent_offset,
            }
            .encode(b),
            Object::Buffer {
                flags,
                buffer,
                length,
                parent,
                parent_offset,
            } => BufferObject {
                hdr_type: BINDER_TYPE_PTR,
                flags,
                buffer,
                length,
                parent,
                parent_offset,
            }
            .encode(b),
        }
    }
}

/// An object found by [`walk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Located {
    /// Offset of the object in the transaction data.
    pub offset: usize,
    pub object: Object,
    /// For a buffer, where its contents go in the scatter-gather area that
    /// follows the data and offsets in the receiver's buffer.
    pub sg_offset: Option<usize>,
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap())
}

/// Finds and checks every object of a transaction. `data` is the
/// transaction data, `offsets` its offsets array as bytes, and
/// `buffers_size` the scatter-gather space a `BC_*_SG` command declared (0
/// otherwise). Every failure is `Invalid`, which the driver reports to the
/// sender as `BR_FAILED_REPLY`.
pub fn walk(data: &[u8], offsets: &[u8], buffers_size: u64) -> Result<Vec<Located>, Error> {
    if !offsets.len().is_multiple_of(8) || !buffers_size.is_multiple_of(8) {
        return Err(Error::Invalid);
    }
    let mut sg_left = buffers_size;
    let mut sg_offset = 0usize;
    let mut min_offset = 0usize;
    // The buffer just walked and its ancestors, innermost last, each with the
    // lowest offset inside it that a later fixup may still use.
    let mut chain: Vec<(usize, u64)> = Vec::new();
    let mut found: Vec<Located> = Vec::with_capacity(offsets.len() / 8);

    for idx in 0..offsets.len() / 8 {
        let offset = usize::try_from(u64_at(offsets, idx)).map_err(|_| Error::Invalid)?;
        if !offset.is_multiple_of(4) || offset < min_offset || offset >= data.len() {
            return Err(Error::Invalid);
        }
        let object = Object::decode(&data[offset..])?;
        min_offset = offset + object.size();
        let mut located = Located {
            offset,
            object,
            sg_offset: None,
        };

        match object {
            Object::Buffer {
                flags,
                length,
                parent,
                parent_offset,
                ..
            } => {
                let padded = length.checked_next_multiple_of(8).ok_or(Error::Invalid)?;
                if padded > sg_left {
                    return Err(Error::Invalid);
                }
                if flags & BINDER_BUFFER_FLAG_HAS_PARENT != 0 {
                    let parent_len = fixup(&mut chain, &found, idx, parent, parent_offset, 8)?;
                    if parent_len < 8 || parent_offset > parent_len - 8 {
                        return Err(Error::Invalid);
                    }
                } else {
                    chain.clear();
                }
                chain.push((idx, 0));
                located.sg_offset = Some(sg_offset);
                sg_offset += padded as usize;
                sg_left -= padded;
            }
            Object::FdArray {
                num_fds,
                parent,
                parent_offset,
            } => {
                let fd_bytes = num_fds.checked_mul(4).ok_or(Error::Invalid)?;
                let parent_len = fixup(&mut chain, &found, idx, parent, parent_offset, fd_bytes)?;
                if !parent_offset.is_multiple_of(4)
                    || fd_bytes > parent_len
                    || parent_offset > parent_len - fd_bytes
                {
                    return Err(Error::Invalid);
                }
            }
            _ => {}
        }
        found.push(located);
    }
    Ok(found)
}

/// Checks that a fixup of `size` bytes at `parent_offset` inside object
/// number `parent` is allowed: the parent comes earlier, is on the current
/// buffer chain, and the fixup lies after every earlier fixup in it. Returns
/// the parent buffer's length.
fn fixup(
    chain: &mut Vec<(usize, u64)>,
    found: &[Located],
    idx: usize,
    parent: u64,
    parent_offset: u64,
    size: u64,
) -> Result<u64, Error> {
    let parent = usize::try_from(parent).map_err(|_| Error::Invalid)?;
    if parent >= idx {
        return Err(Error::Invalid);
    }
    while chain.last().is_some_and(|&(i, _)| i != parent) {
        chain.pop();
    }
    let (_, min) = chain.last_mut().ok_or(Error::Invalid)?;
    if parent_offset < *min {
        return Err(Error::Invalid);
    }
    *min = parent_offset.checked_add(size).ok_or(Error::Invalid)?;
    match found[parent].object {
        Object::Buffer { length, .. } => Ok(length),
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lays objects out at the given offsets and returns (data, offsets).
    fn layout(objs: &[(usize, Object)], len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![0u8; len];
        let mut offs = Vec::new();
        for &(at, o) in objs {
            o.encode(&mut data[at..]);
            offs.extend((at as u64).to_le_bytes());
        }
        (data, offs)
    }

    fn buffer(length: u64) -> Object {
        Object::Buffer {
            flags: 0,
            buffer: 0x1000,
            length,
            parent: 0,
            parent_offset: 0,
        }
    }

    fn child(length: u64, parent: u64, parent_offset: u64) -> Object {
        Object::Buffer {
            flags: BINDER_BUFFER_FLAG_HAS_PARENT,
            buffer: 0x2000,
            length,
            parent,
            parent_offset,
        }
    }

    #[test]
    fn every_object_round_trips() {
        let objs = [
            Object::Binder {
                weak: false,
                flags: 0x17f,
                ptr: 0xa0,
                cookie: 0xa8,
            },
            Object::Binder {
                weak: true,
                flags: 0,
                ptr: 0xb0,
                cookie: 0xb8,
            },
            Object::Handle {
                weak: false,
                flags: 0x100,
                handle: 3,
                cookie: 0,
            },
            Object::Handle {
                weak: true,
                flags: 0,
                handle: 4,
                cookie: 0,
            },
            Object::Fd { fd: 9, cookie: 1 },
            Object::FdArray {
                num_fds: 2,
                parent: 1,
                parent_offset: 8,
            },
            buffer(16),
        ];
        for o in objs {
            let mut b = vec![0u8; o.size()];
            o.encode(&mut b);
            assert_eq!(Object::decode(&b), Ok(o));
            assert_eq!(Object::decode(&b[..b.len() - 1]), Err(Error::Invalid));
        }
        assert_eq!(
            Object::decode(&[1, 2, 3, 4, 0, 0, 0, 0]),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn walks_a_parcel_with_a_buffer_tree() {
        // A top buffer holding a pointer at 8 to a child, and the child
        // holding two fds at 4.
        let objs = [
            (
                0,
                Object::Handle {
                    weak: false,
                    flags: 0,
                    handle: 1,
                    cookie: 0,
                },
            ),
            (24, buffer(24)),
            (64, child(16, 1, 8)),
            (
                104,
                Object::FdArray {
                    num_fds: 2,
                    parent: 2,
                    parent_offset: 4,
                },
            ),
            (136, Object::Fd { fd: 3, cookie: 0 }),
        ];
        let (data, offs) = layout(&objs, 160);
        let got = walk(&data, &offs, 40).unwrap();
        assert_eq!(got.len(), 5);
        assert_eq!(got[1].sg_offset, Some(0));
        assert_eq!(got[2].sg_offset, Some(24));
        assert_eq!(got[4].object, Object::Fd { fd: 3, cookie: 0 });
    }

    #[test]
    fn rejects_misaligned_overlapping_and_out_of_bounds_objects() {
        let h = Object::Handle {
            weak: false,
            flags: 0,
            handle: 1,
            cookie: 0,
        };
        let (mut data, _) = layout(&[(4, h), (32, h)], 64);
        let at = |o: &[u64]| o.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        assert!(walk(&data, &at(&[4, 32]), 0).is_ok());
        h.encode(&mut data[2..]);
        assert_eq!(walk(&data, &at(&[2]), 0), Err(Error::Invalid)); // misaligned
        assert_eq!(walk(&data, &at(&[4, 20]), 0), Err(Error::Invalid)); // overlaps
        assert_eq!(walk(&data, &at(&[32, 4]), 0), Err(Error::Invalid)); // out of order
        assert_eq!(walk(&data, &at(&[48]), 0), Err(Error::Invalid)); // runs past the end
        assert_eq!(walk(&data, &at(&[64]), 0), Err(Error::Invalid)); // starts at the end
        assert_eq!(walk(&data, &at(&[!3]), 0), Err(Error::Invalid));
        assert_eq!(walk(&data, &[0; 7], 0), Err(Error::Invalid)); // offsets_size not aligned
        assert_eq!(walk(&data, &[], 4), Err(Error::Invalid)); // buffers_size not aligned
        assert_eq!(walk(&data, &[], 0), Ok(vec![]));
    }

    #[test]
    fn buffers_must_fit_the_scatter_gather_space() {
        let (data, offs) = layout(&[(0, buffer(17)), (40, buffer(8))], 80);
        assert!(walk(&data, &offs, 32).is_ok()); // 17 pads to 24
        assert_eq!(walk(&data, &offs, 24), Err(Error::Invalid));
        assert_eq!(walk(&data, &offs, 0), Err(Error::Invalid)); // not an _SG command
        let (data, offs) = layout(&[(0, buffer(u64::MAX))], 40);
        assert_eq!(walk(&data, &offs, 1 << 20), Err(Error::Invalid));
    }

    #[test]
    fn checks_parents() {
        let ok = [(0, buffer(16)), (40, child(8, 0, 8))];
        let (data, offs) = layout(&ok, 80);
        assert!(walk(&data, &offs, 64).is_ok());

        let bad: [&[(usize, Object)]; 7] = [
            // The parent is the object itself or comes later.
            &[(0, child(8, 0, 0))],
            &[(0, buffer(16)), (40, child(8, 1, 0))],
            // The parent is not a buffer.
            &[(0, Object::Fd { fd: 1, cookie: 0 }), (24, child(8, 0, 0))],
            // The pointer does not fit in the parent.
            &[(0, buffer(16)), (40, child(8, 0, 9))],
            &[(0, buffer(4)), (40, child(8, 0, 0))],
            // An fd array that runs past its parent, or is misaligned.
            &[
                (0, buffer(16)),
                (
                    40,
                    Object::FdArray {
                        num_fds: 3,
                        parent: 0,
                        parent_offset: 8,
                    },
                ),
            ],
            &[
                (0, buffer(16)),
                (
                    40,
                    Object::FdArray {
                        num_fds: 1,
                        parent: 0,
                        parent_offset: 2,
                    },
                ),
            ],
        ];
        for objs in bad {
            let (data, offs) = layout(objs, 96);
            assert_eq!(walk(&data, &offs, 64), Err(Error::Invalid), "{objs:?}");
        }
        let huge = [
            (0, buffer(16)),
            (
                40,
                Object::FdArray {
                    num_fds: u64::MAX,
                    parent: 0,
                    parent_offset: 0,
                },
            ),
        ];
        let (data, offs) = layout(&huge, 96);
        assert_eq!(walk(&data, &offs, 64), Err(Error::Invalid));
    }

    #[test]
    fn fixups_go_forward_along_the_buffer_chain() {
        // Two children of one parent, in order: allowed.
        let fwd = [(0, buffer(32)), (40, child(8, 0, 0)), (80, child(8, 0, 16))];
        let (data, offs) = layout(&fwd, 120);
        assert!(walk(&data, &offs, 64).is_ok());
        // A second fixup before the first in the same parent: rejected.
        let back = [(0, buffer(32)), (40, child(8, 0, 16)), (80, child(8, 0, 0))];
        let (data, offs) = layout(&back, 120);
        assert_eq!(walk(&data, &offs, 64), Err(Error::Invalid));
        // Overlapping fixups (8-byte pointers 4 apart): rejected.
        let overlap = [(0, buffer(32)), (40, child(8, 0, 8)), (80, child(8, 0, 12))];
        let (data, offs) = layout(&overlap, 120);
        assert_eq!(walk(&data, &offs, 64), Err(Error::Invalid));
        // A parent that left the chain when an unparented buffer came between.
        let off_chain = [(0, buffer(32)), (40, buffer(8)), (80, child(8, 0, 0))];
        let (data, offs) = layout(&off_chain, 120);
        assert_eq!(walk(&data, &offs, 64), Err(Error::Invalid));
        // Going back up to a grandparent after a grandchild is fine.
        let up = [
            (0, buffer(32)),
            (40, child(16, 0, 0)),
            (80, child(8, 1, 0)),
            (120, child(8, 0, 8)),
        ];
        let (data, offs) = layout(&up, 160);
        assert!(walk(&data, &offs, 64).is_ok());
    }
}
