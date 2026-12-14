// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder's user ABI on arm64 (64-bit `binder_size_t` and `binder_uintptr_t`).
//!
//! Written from bionic's `libc/kernel/uapi/linux/android/binder.h` at
//! `android17-release` (bionic 06356e41c5ed7b12220b24c05ba4fdb873b126a7),
//! which `main` matched when this was written. Structures are encoded and
//! decoded field by field in little-endian order, so their layout does not
//! depend on the host.

/// A structure with a fixed little-endian wire layout.
pub trait Wire: Sized + Copy {
    /// Size in bytes, as `sizeof` gives it on arm64.
    const SIZE: usize;
    /// Reads the structure from the start of `b`, which holds at least `SIZE` bytes.
    fn decode(b: &[u8]) -> Self;
    /// Writes the structure to the start of `b`, which holds at least `SIZE` bytes.
    fn encode(&self, b: &mut [u8]);

    /// Reads the structure from `b`, or `None` if `b` is too short.
    fn read(b: &[u8]) -> Option<Self> {
        (b.len() >= Self::SIZE).then(|| Self::decode(b))
    }

    /// The structure as a vector of bytes.
    fn to_vec(&self) -> Vec<u8> {
        let mut v = vec![0; Self::SIZE];
        self.encode(&mut v);
        v
    }
}

/// A field of a [`Wire`] structure.
pub trait Field: Copy {
    const WIDTH: usize;
    fn get(b: &[u8], at: &mut usize) -> Self;
    fn put(self, b: &mut [u8], at: &mut usize);
}

macro_rules! int_field {
    ($($t:ty),*) => {$(
        impl Field for $t {
            const WIDTH: usize = size_of::<$t>();
            fn get(b: &[u8], at: &mut usize) -> Self {
                let v = <$t>::from_le_bytes(b[*at..*at + Self::WIDTH].try_into().unwrap());
                *at += Self::WIDTH;
                v
            }
            fn put(self, b: &mut [u8], at: &mut usize) {
                b[*at..*at + Self::WIDTH].copy_from_slice(&self.to_le_bytes());
                *at += Self::WIDTH;
            }
        }
    )*};
}
int_field!(u32, i32, u64);

/// Defines a structure whose fields follow each other with no padding, which
/// holds for every binder structure used here (`binder_handle_cookie` is
/// packed; the others have no holes).
macro_rules! wire_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name { $($(#[$fm])* pub $f: $t),* }

        impl Wire for $name {
            const SIZE: usize = 0 $(+ <$t as Field>::WIDTH)*;
            fn decode(b: &[u8]) -> Self {
                let mut at = 0;
                $(let $f = <$t as Field>::get(b, &mut at);)*
                Self { $($f),* }
            }
            fn encode(&self, b: &mut [u8]) {
                let mut at = 0;
                $(Field::put(self.$f, b, &mut at);)*
            }
        }

        impl Field for $name {
            const WIDTH: usize = <$name as Wire>::SIZE;
            fn get(b: &[u8], at: &mut usize) -> Self {
                let v = <$name as Wire>::decode(&b[*at..]);
                *at += <Self as Field>::WIDTH;
                v
            }
            fn put(self, b: &mut [u8], at: &mut usize) {
                Wire::encode(&self, &mut b[*at..]);
                *at += <Self as Field>::WIDTH;
            }
        }
    };
}

wire_struct! {
    /// `struct binder_write_read`, the argument of `BINDER_WRITE_READ`.
    pub struct WriteRead {
        pub write_size: u64,
        pub write_consumed: u64,
        pub write_buffer: u64,
        pub read_size: u64,
        pub read_consumed: u64,
        pub read_buffer: u64,
    }
}

wire_struct! {
    /// `struct binder_version`.
    pub struct Version { pub protocol_version: i32 }
}

wire_struct! {
    /// `struct binder_node_debug_info`.
    pub struct NodeDebugInfo {
        pub ptr: u64,
        pub cookie: u64,
        pub has_strong_ref: u32,
        pub has_weak_ref: u32,
    }
}

wire_struct! {
    /// `struct binder_node_info_for_ref`.
    pub struct NodeInfoForRef {
        pub handle: u32,
        pub strong_count: u32,
        pub weak_count: u32,
        pub reserved1: u32,
        pub reserved2: u32,
        pub reserved3: u32,
    }
}

wire_struct! {
    /// `struct binder_freeze_info`.
    pub struct FreezeInfo { pub pid: u32, pub enable: u32, pub timeout_ms: u32 }
}

wire_struct! {
    /// `struct binder_frozen_status_info`.
    pub struct FrozenStatusInfo { pub pid: u32, pub sync_recv: u32, pub async_recv: u32 }
}

wire_struct! {
    /// `struct binder_frozen_state_info`.
    pub struct FrozenStateInfo { pub cookie: u64, pub is_frozen: u32, pub reserved: u32 }
}

wire_struct! {
    /// `struct binder_extended_error`.
    pub struct ExtendedError { pub id: u32, pub command: u32, pub param: i32 }
}

wire_struct! {
    /// `struct binder_transaction_data`. `target` holds the handle in its low
    /// 32 bits for an outgoing call, or the node's `ptr` for an incoming one;
    /// `buffer` and `offsets` are the two words of the `data` union.
    pub struct TransactionData {
        pub target: u64,
        pub cookie: u64,
        pub code: u32,
        pub flags: u32,
        pub sender_pid: i32,
        pub sender_euid: u32,
        pub data_size: u64,
        pub offsets_size: u64,
        pub buffer: u64,
        pub offsets: u64,
    }
}

impl TransactionData {
    /// The target as a handle, for commands the sender writes.
    pub fn handle(&self) -> u32 {
        self.target as u32
    }
}

wire_struct! {
    /// `struct binder_transaction_data_secctx`.
    pub struct TransactionDataSecctx { pub transaction_data: TransactionData, pub secctx: u64 }
}

wire_struct! {
    /// `struct binder_transaction_data_sg`.
    pub struct TransactionDataSg { pub transaction_data: TransactionData, pub buffers_size: u64 }
}

wire_struct! {
    /// `struct binder_ptr_cookie`.
    pub struct PtrCookie { pub ptr: u64, pub cookie: u64 }
}

wire_struct! {
    /// `struct binder_handle_cookie` (packed: 12 bytes).
    pub struct HandleCookie { pub handle: u32, pub cookie: u64 }
}

wire_struct! {
    /// `struct flat_binder_object`. `binder` is the node's address for
    /// `BINDER_TYPE_(WEAK_)BINDER`, or the handle in its low 32 bits for
    /// `BINDER_TYPE_(WEAK_)HANDLE`.
    pub struct FlatBinderObject { pub hdr_type: u32, pub flags: u32, pub binder: u64, pub cookie: u64 }
}

wire_struct! {
    /// `struct binder_fd_object`; the fd is the low 32 bits of `fd`.
    pub struct FdObject { pub hdr_type: u32, pub pad_flags: u32, pub fd: u64, pub cookie: u64 }
}

wire_struct! {
    /// `struct binder_buffer_object` (`BINDER_TYPE_PTR`).
    pub struct BufferObject {
        pub hdr_type: u32,
        pub flags: u32,
        pub buffer: u64,
        pub length: u64,
        pub parent: u64,
        pub parent_offset: u64,
    }
}

wire_struct! {
    /// `struct binder_fd_array_object` (`BINDER_TYPE_FDA`).
    pub struct FdArrayObject {
        pub hdr_type: u32,
        pub pad: u32,
        pub num_fds: u64,
        pub parent: u64,
        pub parent_offset: u64,
    }
}

const fn pack_chars(c1: u8, c2: u8, c3: u8, c4: u8) -> u32 {
    (c1 as u32) << 24 | (c2 as u32) << 16 | (c3 as u32) << 8 | c4 as u32
}
const B_TYPE_LARGE: u8 = 0x85;

pub const BINDER_TYPE_BINDER: u32 = pack_chars(b's', b'b', b'*', B_TYPE_LARGE);
pub const BINDER_TYPE_WEAK_BINDER: u32 = pack_chars(b'w', b'b', b'*', B_TYPE_LARGE);
pub const BINDER_TYPE_HANDLE: u32 = pack_chars(b's', b'h', b'*', B_TYPE_LARGE);
pub const BINDER_TYPE_WEAK_HANDLE: u32 = pack_chars(b'w', b'h', b'*', B_TYPE_LARGE);
pub const BINDER_TYPE_FD: u32 = pack_chars(b'f', b'd', b'*', B_TYPE_LARGE);
pub const BINDER_TYPE_FDA: u32 = pack_chars(b'f', b'd', b'a', B_TYPE_LARGE);
pub const BINDER_TYPE_PTR: u32 = pack_chars(b'p', b't', b'*', B_TYPE_LARGE);

pub const FLAT_BINDER_FLAG_PRIORITY_MASK: u32 = 0xff;
pub const FLAT_BINDER_FLAG_ACCEPTS_FDS: u32 = 0x100;
pub const FLAT_BINDER_FLAG_SCHED_POLICY_SHIFT: u32 = 9;
pub const FLAT_BINDER_FLAG_SCHED_POLICY_MASK: u32 = 3 << FLAT_BINDER_FLAG_SCHED_POLICY_SHIFT;
pub const FLAT_BINDER_FLAG_INHERIT_RT: u32 = 0x800;
pub const FLAT_BINDER_FLAG_TXN_SECURITY_CTX: u32 = 0x1000;

pub const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 0x01;

pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

pub const TF_ONE_WAY: u32 = 0x01;
pub const TF_ROOT_OBJECT: u32 = 0x04;
pub const TF_STATUS_CODE: u32 = 0x08;
pub const TF_ACCEPT_FDS: u32 = 0x10;
pub const TF_CLEAR_BUF: u32 = 0x20;
pub const TF_UPDATE_TXN: u32 = 0x40;

// asm-generic/ioctl.h, which arm64 uses.
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u32, size: usize) -> u32 {
    dir << 30 | (size as u32) << 16 | (ty as u32) << 8 | nr
}
const fn io(ty: u8, nr: u32) -> u32 {
    ioc(IOC_NONE, ty, nr, 0)
}
const fn iow(ty: u8, nr: u32, size: usize) -> u32 {
    ioc(IOC_WRITE, ty, nr, size)
}
const fn ior(ty: u8, nr: u32, size: usize) -> u32 {
    ioc(IOC_READ, ty, nr, size)
}
const fn iowr(ty: u8, nr: u32, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

/// The size field of an ioctl or command number (`_IOC_SIZE`).
pub const fn ioc_size(nr: u32) -> usize {
    ((nr >> 16) & 0x3fff) as usize
}

pub const BINDER_WRITE_READ: u32 = iowr(b'b', 1, WriteRead::SIZE);
pub const BINDER_SET_IDLE_TIMEOUT: u32 = iow(b'b', 3, 8);
pub const BINDER_SET_MAX_THREADS: u32 = iow(b'b', 5, 4);
pub const BINDER_SET_IDLE_PRIORITY: u32 = iow(b'b', 6, 4);
pub const BINDER_SET_CONTEXT_MGR: u32 = iow(b'b', 7, 4);
pub const BINDER_THREAD_EXIT: u32 = iow(b'b', 8, 4);
pub const BINDER_VERSION: u32 = iowr(b'b', 9, Version::SIZE);
pub const BINDER_GET_NODE_DEBUG_INFO: u32 = iowr(b'b', 11, NodeDebugInfo::SIZE);
pub const BINDER_GET_NODE_INFO_FOR_REF: u32 = iowr(b'b', 12, NodeInfoForRef::SIZE);
pub const BINDER_SET_CONTEXT_MGR_EXT: u32 = iow(b'b', 13, FlatBinderObject::SIZE);
pub const BINDER_FREEZE: u32 = iow(b'b', 14, FreezeInfo::SIZE);
pub const BINDER_GET_FROZEN_INFO: u32 = iowr(b'b', 15, FrozenStatusInfo::SIZE);
pub const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u32 = iow(b'b', 16, 4);
pub const BINDER_GET_EXTENDED_ERROR: u32 = iowr(b'b', 17, ExtendedError::SIZE);

pub const BR_ERROR: u32 = ior(b'r', 0, 4);
pub const BR_OK: u32 = io(b'r', 1);
pub const BR_TRANSACTION_SEC_CTX: u32 = ior(b'r', 2, TransactionDataSecctx::SIZE);
pub const BR_TRANSACTION: u32 = ior(b'r', 2, TransactionData::SIZE);
pub const BR_REPLY: u32 = ior(b'r', 3, TransactionData::SIZE);
pub const BR_ACQUIRE_RESULT: u32 = ior(b'r', 4, 4);
pub const BR_DEAD_REPLY: u32 = io(b'r', 5);
pub const BR_TRANSACTION_COMPLETE: u32 = io(b'r', 6);
pub const BR_INCREFS: u32 = ior(b'r', 7, PtrCookie::SIZE);
pub const BR_ACQUIRE: u32 = ior(b'r', 8, PtrCookie::SIZE);
pub const BR_RELEASE: u32 = ior(b'r', 9, PtrCookie::SIZE);
pub const BR_DECREFS: u32 = ior(b'r', 10, PtrCookie::SIZE);
pub const BR_ATTEMPT_ACQUIRE: u32 = ior(b'r', 11, 20);
pub const BR_NOOP: u32 = io(b'r', 12);
pub const BR_SPAWN_LOOPER: u32 = io(b'r', 13);
pub const BR_FINISHED: u32 = io(b'r', 14);
pub const BR_DEAD_BINDER: u32 = ior(b'r', 15, 8);
pub const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = ior(b'r', 16, 8);
pub const BR_FAILED_REPLY: u32 = io(b'r', 17);
pub const BR_FROZEN_REPLY: u32 = io(b'r', 18);
pub const BR_ONEWAY_SPAM_SUSPECT: u32 = io(b'r', 19);
pub const BR_TRANSACTION_PENDING_FROZEN: u32 = io(b'r', 20);
pub const BR_FROZEN_BINDER: u32 = ior(b'r', 21, FrozenStateInfo::SIZE);
pub const BR_CLEAR_FREEZE_NOTIFICATION_DONE: u32 = ior(b'r', 22, 8);

pub const BC_TRANSACTION: u32 = iow(b'c', 0, TransactionData::SIZE);
pub const BC_REPLY: u32 = iow(b'c', 1, TransactionData::SIZE);
pub const BC_ACQUIRE_RESULT: u32 = iow(b'c', 2, 4);
pub const BC_FREE_BUFFER: u32 = iow(b'c', 3, 8);
pub const BC_INCREFS: u32 = iow(b'c', 4, 4);
pub const BC_ACQUIRE: u32 = iow(b'c', 5, 4);
pub const BC_RELEASE: u32 = iow(b'c', 6, 4);
pub const BC_DECREFS: u32 = iow(b'c', 7, 4);
pub const BC_INCREFS_DONE: u32 = iow(b'c', 8, PtrCookie::SIZE);
pub const BC_ACQUIRE_DONE: u32 = iow(b'c', 9, PtrCookie::SIZE);
pub const BC_ATTEMPT_ACQUIRE: u32 = iow(b'c', 10, 8);
pub const BC_REGISTER_LOOPER: u32 = io(b'c', 11);
pub const BC_ENTER_LOOPER: u32 = io(b'c', 12);
pub const BC_EXIT_LOOPER: u32 = io(b'c', 13);
pub const BC_REQUEST_DEATH_NOTIFICATION: u32 = iow(b'c', 14, HandleCookie::SIZE);
pub const BC_CLEAR_DEATH_NOTIFICATION: u32 = iow(b'c', 15, HandleCookie::SIZE);
pub const BC_DEAD_BINDER_DONE: u32 = iow(b'c', 16, 8);
pub const BC_TRANSACTION_SG: u32 = iow(b'c', 17, TransactionDataSg::SIZE);
pub const BC_REPLY_SG: u32 = iow(b'c', 18, TransactionDataSg::SIZE);
pub const BC_REQUEST_FREEZE_NOTIFICATION: u32 = iow(b'c', 19, HandleCookie::SIZE);
pub const BC_CLEAR_FREEZE_NOTIFICATION: u32 = iow(b'c', 20, HandleCookie::SIZE);
pub const BC_FREEZE_NOTIFICATION_DONE: u32 = iow(b'c', 21, 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_arm64() {
        assert_eq!(WriteRead::SIZE, 48);
        assert_eq!(TransactionData::SIZE, 64);
        assert_eq!(TransactionDataSecctx::SIZE, 72);
        assert_eq!(TransactionDataSg::SIZE, 72);
        assert_eq!(HandleCookie::SIZE, 12);
        assert_eq!(FlatBinderObject::SIZE, 24);
        assert_eq!(FdObject::SIZE, 24);
        assert_eq!(BufferObject::SIZE, 40);
        assert_eq!(FdArrayObject::SIZE, 32);
        assert_eq!(NodeDebugInfo::SIZE, 24);
        assert_eq!(NodeInfoForRef::SIZE, 24);
        assert_eq!(ExtendedError::SIZE, 12);
        assert_eq!(FrozenStateInfo::SIZE, 16);
    }

    #[test]
    fn numbers_match_the_header() {
        assert_eq!(BINDER_WRITE_READ, 0xc030_6201);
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
        assert_eq!(BR_ERROR, 0x8004_7200);
        assert_eq!(BINDER_TYPE_BINDER, 0x7362_2a85);
        assert_eq!(BINDER_TYPE_PTR, 0x7074_2a85);
    }

    #[test]
    fn fields_are_little_endian_and_packed() {
        let hc = HandleCookie {
            handle: 0x0403_0201,
            cookie: 0x0c0b_0a09_0807_0605,
        };
        assert_eq!(hc.to_vec(), (1..=12).collect::<Vec<u8>>());
        assert_eq!(HandleCookie::read(&hc.to_vec()), Some(hc));
        assert_eq!(HandleCookie::read(&[0; 11]), None);
    }
}
