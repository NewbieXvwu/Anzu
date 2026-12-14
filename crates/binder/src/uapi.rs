// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder's user ABI on arm64 (64-bit `binder_size_t` and `binder_uintptr_t`).
//!
//! Structures follow bionic's `libc/kernel/uapi/linux/android/binder.h` and
//! are encoded and decoded field by field in little-endian order, so their
//! layout does not depend on the host. Their sizes, and every ioctl, command
//! and type number, are checked against or taken from the generated
//! `anzu_abi::uapi`.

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

// Every number below comes from `anzu_abi::uapi`, which `tools/gen-uapi.py`
// generates from bionic's header, so the codec cannot drift from it.
pub use anzu_abi::uapi::{
    BC_ACQUIRE, BC_ACQUIRE_DONE, BC_ACQUIRE_RESULT, BC_ATTEMPT_ACQUIRE,
    BC_CLEAR_DEATH_NOTIFICATION, BC_CLEAR_FREEZE_NOTIFICATION, BC_DEAD_BINDER_DONE, BC_DECREFS,
    BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_FREEZE_NOTIFICATION_DONE, BC_INCREFS,
    BC_INCREFS_DONE, BC_REGISTER_LOOPER, BC_RELEASE, BC_REPLY, BC_REPLY_SG,
    BC_REQUEST_DEATH_NOTIFICATION, BC_REQUEST_FREEZE_NOTIFICATION, BC_TRANSACTION,
    BC_TRANSACTION_SG, BINDER_BUFFER_FLAG_HAS_PARENT, BINDER_ENABLE_ONEWAY_SPAM_DETECTION,
    BINDER_FREEZE, BINDER_GET_EXTENDED_ERROR, BINDER_GET_FROZEN_INFO, BINDER_GET_NODE_DEBUG_INFO,
    BINDER_GET_NODE_INFO_FOR_REF, BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT,
    BINDER_SET_IDLE_PRIORITY, BINDER_SET_IDLE_TIMEOUT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_TYPE_BINDER, BINDER_TYPE_FD, BINDER_TYPE_FDA, BINDER_TYPE_HANDLE, BINDER_TYPE_PTR,
    BINDER_TYPE_WEAK_BINDER, BINDER_TYPE_WEAK_HANDLE, BINDER_VERSION, BINDER_WRITE_READ,
    BR_ACQUIRE, BR_ACQUIRE_RESULT, BR_ATTEMPT_ACQUIRE, BR_CLEAR_DEATH_NOTIFICATION_DONE,
    BR_CLEAR_FREEZE_NOTIFICATION_DONE, BR_DEAD_BINDER, BR_DEAD_REPLY, BR_DECREFS, BR_ERROR,
    BR_FAILED_REPLY, BR_FINISHED, BR_FROZEN_BINDER, BR_FROZEN_REPLY, BR_INCREFS, BR_NOOP, BR_OK,
    BR_ONEWAY_SPAM_SUSPECT, BR_RELEASE, BR_REPLY, BR_SPAWN_LOOPER, BR_TRANSACTION,
    BR_TRANSACTION_COMPLETE, BR_TRANSACTION_PENDING_FROZEN, BR_TRANSACTION_SEC_CTX,
    FLAT_BINDER_FLAG_ACCEPTS_FDS, FLAT_BINDER_FLAG_INHERIT_RT, FLAT_BINDER_FLAG_PRIORITY_MASK,
    FLAT_BINDER_FLAG_SCHED_POLICY_MASK, FLAT_BINDER_FLAG_SCHED_POLICY_SHIFT,
    FLAT_BINDER_FLAG_TXN_SECURITY_CTX, TF_ACCEPT_FDS, TF_CLEAR_BUF, TF_ONE_WAY, TF_ROOT_OBJECT,
    TF_STATUS_CODE, TF_UPDATE_TXN,
};

/// `BINDER_CURRENT_PROTOCOL_VERSION`, typed as `struct binder_version` holds it.
pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 =
    anzu_abi::uapi::BINDER_CURRENT_PROTOCOL_VERSION as i32;

/// The size field of an ioctl or command number (`_IOC_SIZE`).
pub const fn ioc_size(nr: u32) -> usize {
    ((nr >> 16) & 0x3fff) as usize
}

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
    fn sizes_match_the_generated_bindings() {
        use anzu_abi::uapi as g;
        use core::mem::size_of;
        assert_eq!(WriteRead::SIZE, size_of::<g::binder_write_read>());
        assert_eq!(Version::SIZE, size_of::<g::binder_version>());
        assert_eq!(NodeDebugInfo::SIZE, size_of::<g::binder_node_debug_info>());
        assert_eq!(
            NodeInfoForRef::SIZE,
            size_of::<g::binder_node_info_for_ref>()
        );
        assert_eq!(FreezeInfo::SIZE, size_of::<g::binder_freeze_info>());
        assert_eq!(
            FrozenStatusInfo::SIZE,
            size_of::<g::binder_frozen_status_info>()
        );
        assert_eq!(
            FrozenStateInfo::SIZE,
            size_of::<g::binder_frozen_state_info>()
        );
        assert_eq!(ExtendedError::SIZE, size_of::<g::binder_extended_error>());
        assert_eq!(
            TransactionData::SIZE,
            size_of::<g::binder_transaction_data>()
        );
        assert_eq!(
            TransactionDataSecctx::SIZE,
            size_of::<g::binder_transaction_data_secctx>()
        );
        assert_eq!(
            TransactionDataSg::SIZE,
            size_of::<g::binder_transaction_data_sg>()
        );
        assert_eq!(PtrCookie::SIZE, size_of::<g::binder_ptr_cookie>());
        assert_eq!(HandleCookie::SIZE, size_of::<g::binder_handle_cookie>());
        assert_eq!(FlatBinderObject::SIZE, size_of::<g::flat_binder_object>());
        assert_eq!(FdObject::SIZE, size_of::<g::binder_fd_object>());
        assert_eq!(BufferObject::SIZE, size_of::<g::binder_buffer_object>());
        assert_eq!(FdArrayObject::SIZE, size_of::<g::binder_fd_array_object>());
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
        // struct binder_pri_ptr_cookie is 24 bytes on arm64 (padding after
        // its __s32 priority).
        assert_eq!(BR_ATTEMPT_ACQUIRE, 0x8018_720b);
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
