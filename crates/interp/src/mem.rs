// SPDX-License-Identifier: GPL-3.0-or-later

//! Guest memory abstraction and direct host-memory backend.
//!
//! In Anzu, guest addresses are host addresses and interpreted threads share
//! memory with native translated threads running concurrently on other cores.
//! [`HostMemory`] therefore performs plain loads/stores directly at the guest
//! address and executes AArch64 exclusives (`LDXR`/`STXR`/`LDXP`/`STXP`),
//! ordered accesses (`LDAR`/`STLR`/`LDAPR`/`LDAPUR`/`STLUR`), LSE atomics
//! (`CAS`/`CASP`/`SWP`/`LD<op>`/`ST<op>`), and `DMB`/`DSB` barriers with real
//! host atomic operations and memory fences.

use std::sync::atomic::{
    AtomicI8, AtomicI16, AtomicI32, AtomicI64, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering,
    fence,
};

/// Width of an atomic memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicSize {
    U8,
    U16,
    U32,
    U64,
    U128,
}

impl AtomicSize {
    /// Size in bytes (1, 2, 4, 8 or 16).
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
            Self::U128 => 16,
        }
    }

    /// Size in bits (8, 16, 32, 64 or 128).
    #[must_use]
    pub const fn bits(self) -> u32 {
        (self.bytes() * 8) as u32
    }

    /// Bitmask covering the low `bits()` bits.
    #[must_use]
    pub const fn mask(self) -> u128 {
        match self {
            Self::U8 => 0xFF,
            Self::U16 => 0xFFFF,
            Self::U32 => 0xFFFF_FFFF,
            Self::U64 => 0xFFFF_FFFF_FFFF_FFFF,
            Self::U128 => u128::MAX,
        }
    }

    /// Converts a byte count (1, 2, 4, 8 or 16) to an [`AtomicSize`].
    #[must_use]
    pub const fn from_bytes(nbytes: usize) -> Option<Self> {
        match nbytes {
            1 => Some(Self::U8),
            2 => Some(Self::U16),
            4 => Some(Self::U32),
            8 => Some(Self::U64),
            16 => Some(Self::U128),
            _ => None,
        }
    }
}

/// Memory ordering for atomic operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemOrder {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

impl MemOrder {
    #[must_use]
    pub(crate) const fn from_acq_rel(acquire: bool, release: bool) -> Self {
        match (acquire, release) {
            (false, false) => Self::Relaxed,
            (true, false) => Self::Acquire,
            (false, true) => Self::Release,
            (true, true) => Self::AcqRel,
        }
    }

    const fn for_load(self) -> Ordering {
        match self {
            Self::Relaxed | Self::Release => Ordering::Relaxed,
            Self::Acquire | Self::AcqRel => Ordering::Acquire,
            Self::SeqCst => Ordering::SeqCst,
        }
    }

    const fn for_store(self) -> Ordering {
        match self {
            Self::Relaxed | Self::Acquire => Ordering::Relaxed,
            Self::Release | Self::AcqRel => Ordering::Release,
            Self::SeqCst => Ordering::SeqCst,
        }
    }

    const fn for_rmw(self) -> Ordering {
        match self {
            Self::Relaxed => Ordering::Relaxed,
            Self::Acquire => Ordering::Acquire,
            Self::Release => Ordering::Release,
            Self::AcqRel => Ordering::AcqRel,
            Self::SeqCst => Ordering::SeqCst,
        }
    }

    const fn for_cas_failure(self) -> Ordering {
        match self {
            Self::Relaxed | Self::Release => Ordering::Relaxed,
            Self::Acquire | Self::AcqRel => Ordering::Acquire,
            Self::SeqCst => Ordering::SeqCst,
        }
    }
}

/// Atomic read-modify-write operation (`SWP*` and `LD<op>*`/`ST<op>*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicRmwOp {
    Swap,
    Add,
    Clr,
    Eor,
    Set,
    Smax,
    Smin,
    Umax,
    Umin,
}

impl AtomicRmwOp {
    /// Applies the operation on values masked to `size`, returning the new
    /// value masked to `size`.
    #[must_use]
    pub fn apply(self, old: u128, operand: u128, size: AtomicSize) -> u128 {
        let mask = size.mask();
        let o = old & mask;
        let s = operand & mask;
        match self {
            Self::Swap => s,
            Self::Add => o.wrapping_add(s) & mask,
            Self::Clr => o & !s,
            Self::Eor => o ^ s,
            Self::Set => o | s,
            Self::Smax => {
                if sign_extend_u128(o, size.bits()) >= sign_extend_u128(s, size.bits()) {
                    o
                } else {
                    s
                }
            }
            Self::Smin => {
                if sign_extend_u128(o, size.bits()) <= sign_extend_u128(s, size.bits()) {
                    o
                } else {
                    s
                }
            }
            Self::Umax => o.max(s),
            Self::Umin => o.min(s),
        }
    }
}

#[inline]
fn sign_extend_u128(v: u128, bits: u32) -> i128 {
    let shift = 128 - bits;
    ((v << shift) as i128) >> shift
}

/// Guest memory interface used by the A64 interpreter.
///
/// Errors carry the faulting guest address.
pub trait Memory {
    /// Reads `buf.len()` bytes starting at `addr`.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64>;

    /// Writes `data` starting at `addr`.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), u64>;

    /// Fetches a little-endian 32-bit word (used for instruction fetch).
    fn read_u32(&self, addr: u64) -> Result<u32, u64> {
        let mut buf = [0u8; 4];
        self.read(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Atomically loads `size` bytes from `addr`, zero-extended to `u128`.
    fn atomic_load(&self, addr: u64, size: AtomicSize, _order: MemOrder) -> Result<u128, u64> {
        let mut buf = [0u8; 16];
        self.read(addr, &mut buf[..size.bytes()])?;
        Ok(u128::from_le_bytes(buf))
    }

    /// Atomically stores the low `size` bytes of `value` to `addr`.
    fn atomic_store(
        &mut self,
        addr: u64,
        size: AtomicSize,
        value: u128,
        _order: MemOrder,
    ) -> Result<(), u64> {
        self.write(addr, &value.to_le_bytes()[..size.bytes()])
    }

    /// Atomically compares the `size`-byte value at `addr` with `expected`
    /// (masked to `size`) and, if equal, stores `new` (masked to `size`).
    ///
    /// Always returns the previous value observed at `addr` (zero-extended).
    /// Callers determine success by checking `old == (expected & size.mask())`.
    fn atomic_compare_exchange(
        &mut self,
        addr: u64,
        size: AtomicSize,
        expected: u128,
        new: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        let mask = size.mask();
        let old = self.atomic_load(addr, size, order)?;
        if old == (expected & mask) {
            self.atomic_store(addr, size, new & mask, order)?;
        }
        Ok(old)
    }

    /// Atomically applies `op` with `operand` to the `size`-byte value at
    /// `addr`, returning the previous value (zero-extended).
    fn atomic_rmw(
        &mut self,
        addr: u64,
        size: AtomicSize,
        op: AtomicRmwOp,
        operand: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        let old = self.atomic_load(addr, size, order)?;
        let new = op.apply(old, operand, size);
        self.atomic_store(addr, size, new, order)?;
        Ok(old)
    }

    /// Full memory barrier (`DMB` / `DSB`).
    fn fence(&self) {}

    /// Host cache maintenance (`DC` / `IC`) for guest address `addr`.
    ///
    /// Default implementation is a no-op (suitable for synthetic test memory);
    /// [`HostMemory`] validates `addr` and issues the host maintenance
    /// instruction on AArch64.
    fn cache_op(&self, _addr: u64, _op: CacheOp) -> Result<(), u64> {
        Ok(())
    }
}

/// Cache-maintenance operation issued by EL0 `DC` / `IC` instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheOp {
    /// `DC CVAC`: clean data cache by VA to PoC.
    DataCleanPoc,
    /// `DC CVAU`: clean data cache by VA to PoU.
    DataCleanPou,
    /// `DC CIVAC`: clean and invalidate data cache by VA to PoC.
    DataCleanInvalidatePoc,
    /// `DC CVAP` (`FEAT_DPB`): clean data cache by VA to PoP.
    DataCleanPop,
    /// `DC CVADP` (`FEAT_DPB2`): clean data cache by VA to PoDP.
    DataCleanPodp,
    /// `IC IVAU`: invalidate instruction cache by VA to PoU.
    InsnInvalidatePou,
}

/// Direct host-memory implementation of [`Memory`].
///
/// Guest addresses are interpreted directly as host virtual addresses.
/// Naturally aligned 1/2/4/8-byte atomics use native host atomic instructions;
/// 16-byte atomics and unaligned accesses within a 16-byte granule (`FEAT_LSE2`)
/// use real 128-bit host atomic operations (`ldaxp`/`stlxp` on AArch64,
/// `lock cmpxchg16b` on x86-64).
#[derive(Clone, Copy, Debug)]
pub struct HostMemory {
    _private: (),
}

impl HostMemory {
    /// Creates a [`HostMemory`] handle that dereferences guest addresses
    /// directly in the host address space.
    ///
    /// # Safety
    /// Every non-zero guest address accessed through this handle must point to
    /// valid host memory for the requested access (read or write, plus the
    /// enclosing 16-byte-aligned granule for unaligned atomic accesses, which
    /// always holds inside page-aligned mappings).
    #[must_use]
    pub const unsafe fn new() -> Self {
        Self { _private: () }
    }
}

#[inline]
fn check_host_range(addr: u64, len: usize) -> Result<usize, u64> {
    if addr == 0 || addr.checked_add(len as u64).is_none() {
        return Err(addr);
    }
    usize::try_from(addr).map_err(|_| addr)
}

impl Memory for HostMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64> {
        if buf.is_empty() {
            return Ok(());
        }
        let ptr = check_host_range(addr, buf.len())? as *const u8;
        // SAFETY: caller upheld `HostMemory::new`'s contract for `[addr, addr + len)`.
        unsafe {
            std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), buf.len());
        }
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), u64> {
        if data.is_empty() {
            return Ok(());
        }
        let ptr = check_host_range(addr, data.len())? as *mut u8;
        // SAFETY: caller upheld `HostMemory::new`'s contract for `[addr, addr + len)`.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        Ok(())
    }

    fn atomic_load(&self, addr: u64, size: AtomicSize, order: MemOrder) -> Result<u128, u64> {
        let raw = check_host_range(addr, size.bytes())?;
        let ord = order.for_load();
        if raw.is_multiple_of(size.bytes()) {
            // SAFETY: `raw` is naturally aligned and valid per `HostMemory::new`.
            let v = unsafe {
                match size {
                    AtomicSize::U8 => u128::from(AtomicU8::from_ptr(raw as *mut u8).load(ord)),
                    AtomicSize::U16 => u128::from(AtomicU16::from_ptr(raw as *mut u16).load(ord)),
                    AtomicSize::U32 => u128::from(AtomicU32::from_ptr(raw as *mut u32).load(ord)),
                    AtomicSize::U64 => u128::from(AtomicU64::from_ptr(raw as *mut u64).load(ord)),
                    AtomicSize::U128 => host_load_u128(raw as *mut u128, order),
                }
            };
            return Ok(v);
        }
        // Unaligned within a 16-byte granule (FEAT_LSE2).
        let granule = (raw & !15) as *mut u128;
        let shift = ((raw & 15) * 8) as u32;
        // SAFETY: the containing 16-byte granule is valid and 16-byte aligned.
        let word = unsafe { host_load_u128(granule, order) };
        Ok((word >> shift) & size.mask())
    }

    fn atomic_store(
        &mut self,
        addr: u64,
        size: AtomicSize,
        value: u128,
        order: MemOrder,
    ) -> Result<(), u64> {
        let raw = check_host_range(addr, size.bytes())?;
        let ord = order.for_store();
        if raw.is_multiple_of(size.bytes()) {
            // SAFETY: `raw` is naturally aligned and writable per `HostMemory::new`.
            unsafe {
                match size {
                    AtomicSize::U8 => AtomicU8::from_ptr(raw as *mut u8).store(value as u8, ord),
                    AtomicSize::U16 => {
                        AtomicU16::from_ptr(raw as *mut u16).store(value as u16, ord);
                    }
                    AtomicSize::U32 => {
                        AtomicU32::from_ptr(raw as *mut u32).store(value as u32, ord);
                    }
                    AtomicSize::U64 => {
                        AtomicU64::from_ptr(raw as *mut u64).store(value as u64, ord);
                    }
                    AtomicSize::U128 => {
                        let ptr = raw as *mut u128;
                        let mut cur = host_load_u128(ptr, MemOrder::Relaxed);
                        loop {
                            let prev = host_cas_u128(ptr, cur, value, order);
                            if prev == cur {
                                break;
                            }
                            cur = prev;
                        }
                    }
                }
            }
            return Ok(());
        }
        // Unaligned within a 16-byte granule (FEAT_LSE2): atomic RMW on the granule.
        let granule = (raw & !15) as *mut u128;
        let shift = ((raw & 15) * 8) as u32;
        let field_mask = size.mask() << shift;
        let inserted = (value & size.mask()) << shift;
        // SAFETY: the containing 16-byte granule is valid, writable and 16-byte aligned.
        unsafe {
            let mut cur = host_load_u128(granule, MemOrder::Relaxed);
            loop {
                let next = (cur & !field_mask) | inserted;
                let prev = host_cas_u128(granule, cur, next, order);
                if prev == cur {
                    break;
                }
                cur = prev;
            }
        }
        Ok(())
    }

    fn atomic_compare_exchange(
        &mut self,
        addr: u64,
        size: AtomicSize,
        expected: u128,
        new: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        let raw = check_host_range(addr, size.bytes())?;
        let succ = order.for_rmw();
        let fail = order.for_cas_failure();
        if raw.is_multiple_of(size.bytes()) {
            // SAFETY: `raw` is naturally aligned and writable per `HostMemory::new`.
            let old = unsafe {
                match size {
                    AtomicSize::U8 => {
                        let r = AtomicU8::from_ptr(raw as *mut u8).compare_exchange(
                            expected as u8,
                            new as u8,
                            succ,
                            fail,
                        );
                        u128::from(r.unwrap_or_else(|v| v))
                    }
                    AtomicSize::U16 => {
                        let r = AtomicU16::from_ptr(raw as *mut u16).compare_exchange(
                            expected as u16,
                            new as u16,
                            succ,
                            fail,
                        );
                        u128::from(r.unwrap_or_else(|v| v))
                    }
                    AtomicSize::U32 => {
                        let r = AtomicU32::from_ptr(raw as *mut u32).compare_exchange(
                            expected as u32,
                            new as u32,
                            succ,
                            fail,
                        );
                        u128::from(r.unwrap_or_else(|v| v))
                    }
                    AtomicSize::U64 => {
                        let r = AtomicU64::from_ptr(raw as *mut u64).compare_exchange(
                            expected as u64,
                            new as u64,
                            succ,
                            fail,
                        );
                        u128::from(r.unwrap_or_else(|v| v))
                    }
                    AtomicSize::U128 => host_cas_u128(raw as *mut u128, expected, new, order),
                }
            };
            return Ok(old);
        }
        // Unaligned within a 16-byte granule (FEAT_LSE2).
        let granule = (raw & !15) as *mut u128;
        let shift = ((raw & 15) * 8) as u32;
        let mask = size.mask();
        let field_mask = mask << shift;
        let exp = expected & mask;
        let inserted = (new & mask) << shift;
        // SAFETY: the containing 16-byte granule is valid, writable and 16-byte aligned.
        let old = unsafe {
            let mut cur = host_load_u128(granule, order);
            loop {
                let field = (cur >> shift) & mask;
                if field != exp {
                    break field;
                }
                let next = (cur & !field_mask) | inserted;
                let prev = host_cas_u128(granule, cur, next, order);
                if prev == cur {
                    break field;
                }
                cur = prev;
            }
        };
        Ok(old)
    }

    fn atomic_rmw(
        &mut self,
        addr: u64,
        size: AtomicSize,
        op: AtomicRmwOp,
        operand: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        let raw = check_host_range(addr, size.bytes())?;
        let ord = order.for_rmw();
        if raw.is_multiple_of(size.bytes()) && size != AtomicSize::U128 {
            // SAFETY: `raw` is naturally aligned and writable per `HostMemory::new`.
            let old = unsafe {
                match size {
                    AtomicSize::U8 => {
                        let a = AtomicU8::from_ptr(raw as *mut u8);
                        let s = operand as u8;
                        let r = match op {
                            AtomicRmwOp::Swap => a.swap(s, ord),
                            AtomicRmwOp::Add => a.fetch_add(s, ord),
                            AtomicRmwOp::Clr => a.fetch_and(!s, ord),
                            AtomicRmwOp::Eor => a.fetch_xor(s, ord),
                            AtomicRmwOp::Set => a.fetch_or(s, ord),
                            AtomicRmwOp::Smax => {
                                AtomicI8::from_ptr(raw as *mut i8).fetch_max(s as i8, ord) as u8
                            }
                            AtomicRmwOp::Smin => {
                                AtomicI8::from_ptr(raw as *mut i8).fetch_min(s as i8, ord) as u8
                            }
                            AtomicRmwOp::Umax => a.fetch_max(s, ord),
                            AtomicRmwOp::Umin => a.fetch_min(s, ord),
                        };
                        u128::from(r)
                    }
                    AtomicSize::U16 => {
                        let a = AtomicU16::from_ptr(raw as *mut u16);
                        let s = operand as u16;
                        let r = match op {
                            AtomicRmwOp::Swap => a.swap(s, ord),
                            AtomicRmwOp::Add => a.fetch_add(s, ord),
                            AtomicRmwOp::Clr => a.fetch_and(!s, ord),
                            AtomicRmwOp::Eor => a.fetch_xor(s, ord),
                            AtomicRmwOp::Set => a.fetch_or(s, ord),
                            AtomicRmwOp::Smax => {
                                AtomicI16::from_ptr(raw as *mut i16).fetch_max(s as i16, ord) as u16
                            }
                            AtomicRmwOp::Smin => {
                                AtomicI16::from_ptr(raw as *mut i16).fetch_min(s as i16, ord) as u16
                            }
                            AtomicRmwOp::Umax => a.fetch_max(s, ord),
                            AtomicRmwOp::Umin => a.fetch_min(s, ord),
                        };
                        u128::from(r)
                    }
                    AtomicSize::U32 => {
                        let a = AtomicU32::from_ptr(raw as *mut u32);
                        let s = operand as u32;
                        let r = match op {
                            AtomicRmwOp::Swap => a.swap(s, ord),
                            AtomicRmwOp::Add => a.fetch_add(s, ord),
                            AtomicRmwOp::Clr => a.fetch_and(!s, ord),
                            AtomicRmwOp::Eor => a.fetch_xor(s, ord),
                            AtomicRmwOp::Set => a.fetch_or(s, ord),
                            AtomicRmwOp::Smax => {
                                AtomicI32::from_ptr(raw as *mut i32).fetch_max(s as i32, ord) as u32
                            }
                            AtomicRmwOp::Smin => {
                                AtomicI32::from_ptr(raw as *mut i32).fetch_min(s as i32, ord) as u32
                            }
                            AtomicRmwOp::Umax => a.fetch_max(s, ord),
                            AtomicRmwOp::Umin => a.fetch_min(s, ord),
                        };
                        u128::from(r)
                    }
                    AtomicSize::U64 => {
                        let a = AtomicU64::from_ptr(raw as *mut u64);
                        let s = operand as u64;
                        let r = match op {
                            AtomicRmwOp::Swap => a.swap(s, ord),
                            AtomicRmwOp::Add => a.fetch_add(s, ord),
                            AtomicRmwOp::Clr => a.fetch_and(!s, ord),
                            AtomicRmwOp::Eor => a.fetch_xor(s, ord),
                            AtomicRmwOp::Set => a.fetch_or(s, ord),
                            AtomicRmwOp::Smax => {
                                AtomicI64::from_ptr(raw as *mut i64).fetch_max(s as i64, ord) as u64
                            }
                            AtomicRmwOp::Smin => {
                                AtomicI64::from_ptr(raw as *mut i64).fetch_min(s as i64, ord) as u64
                            }
                            AtomicRmwOp::Umax => a.fetch_max(s, ord),
                            AtomicRmwOp::Umin => a.fetch_min(s, ord),
                        };
                        u128::from(r)
                    }
                    AtomicSize::U128 => unreachable!(),
                }
            };
            return Ok(old);
        }
        // Unaligned within a 16-byte granule (FEAT_LSE2) or 128-bit RMW.
        let granule = (raw & !15) as *mut u128;
        let shift = ((raw & 15) * 8) as u32;
        let mask = size.mask();
        let field_mask = mask << shift;
        // SAFETY: the containing 16-byte granule is valid, writable and 16-byte aligned.
        let old = unsafe {
            let mut cur = host_load_u128(granule, MemOrder::Relaxed);
            loop {
                let field = (cur >> shift) & mask;
                let updated = op.apply(field, operand, size);
                let next = (cur & !field_mask) | ((updated & mask) << shift);
                let prev = host_cas_u128(granule, cur, next, order);
                if prev == cur {
                    break field;
                }
                cur = prev;
            }
        };
        Ok(old)
    }

    fn fence(&self) {
        fence(Ordering::SeqCst);
    }

    fn cache_op(&self, addr: u64, op: CacheOp) -> Result<(), u64> {
        let ptr = check_host_range(addr, 1)?;
        #[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
        // SAFETY: `check_host_range` verified `addr != 0` and caller's
        // `HostMemory::new` contract covers valid mapped guest addresses.
        // Every Apple Silicon chip (A14/M1+) implements `FEAT_DPB` (`DC CVAP`)
        // and `FEAT_DPB2` (`DC CVADP`), encoded directly via `sys`.
        unsafe {
            match op {
                CacheOp::DataCleanPoc => {
                    core::arch::asm!("dc cvac, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanPou => {
                    core::arch::asm!("dc cvau, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanInvalidatePoc => {
                    core::arch::asm!("dc civac, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanPop => {
                    core::arch::asm!("sys #3, c7, c12, #1, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanPodp => {
                    core::arch::asm!("sys #3, c7, c13, #1, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::InsnInvalidatePou => {
                    core::arch::asm!("ic ivau, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", not(target_vendor = "apple")))]
        // SAFETY: `check_host_range` verified `addr != 0` and caller's
        // `HostMemory::new` contract covers valid mapped guest addresses;
        // `DC CVAP`/`DC CVADP` are skipped on non-Apple AArch64 hosts that may
        // not implement `FEAT_DPB`/`FEAT_DPB2`.
        unsafe {
            match op {
                CacheOp::DataCleanPoc => {
                    core::arch::asm!("dc cvac, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanPou => {
                    core::arch::asm!("dc cvau, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanInvalidatePoc => {
                    core::arch::asm!("dc civac, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::InsnInvalidatePou => {
                    core::arch::asm!("ic ivau, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
                }
                CacheOp::DataCleanPop | CacheOp::DataCleanPodp => {}
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (ptr, op);
        Ok(())
    }
}

/// 128-bit atomic compare-and-exchange on a 16-byte-aligned host pointer.
///
/// # Safety
/// `ptr` must be 16-byte aligned and valid for atomic read-modify-write.
#[cfg(target_arch = "aarch64")]
unsafe fn host_cas_u128(ptr: *mut u128, expected: u128, new: u128, _order: MemOrder) -> u128 {
    let exp_lo = expected as u64;
    let exp_hi = (expected >> 64) as u64;
    let new_lo = new as u64;
    let new_hi = (new >> 64) as u64;
    let cur_lo: u64;
    let cur_hi: u64;
    let status: u32;
    // SAFETY: caller guarantees `ptr` is valid, writable and 16-byte aligned.
    // `ldaxp`/`stlxp` is Armv8.0-A baseline and provides acquire+release
    // semantics. A pair-exclusive load alone may tear. On mismatch,
    // validate the observed halves with a same-value store-exclusive
    // before returning them, retrying if the reservation was lost.
    unsafe {
        core::arch::asm!(
            "2:",
            "ldaxp {cur_lo}, {cur_hi}, [{ptr}]",
            "cmp {cur_lo}, {exp_lo}",
            "ccmp {cur_hi}, {exp_hi}, #0, eq",
            "b.ne 3f",
            "stlxp {status:w}, {new_lo}, {new_hi}, [{ptr}]",
            "cbnz {status:w}, 2b",
            "b 4f",
            "3:",
            "stlxp {status:w}, {cur_lo}, {cur_hi}, [{ptr}]",
            "cbnz {status:w}, 2b",
            "4:",
            ptr = in(reg) ptr,
            exp_lo = in(reg) exp_lo,
            exp_hi = in(reg) exp_hi,
            new_lo = in(reg) new_lo,
            new_hi = in(reg) new_hi,
            cur_lo = out(reg) cur_lo,
            cur_hi = out(reg) cur_hi,
            status = out(reg) status,
            options(nostack),
        );
    }
    let _ = status;
    u128::from(cur_lo) | (u128::from(cur_hi) << 64)
}

/// 128-bit atomic load on a 16-byte-aligned host pointer.
///
/// # Safety
/// `ptr` must be 16-byte aligned and valid for reads.
#[cfg(target_arch = "aarch64")]
unsafe fn host_load_u128(ptr: *mut u128, _order: MemOrder) -> u128 {
    let lo: u64;
    let hi: u64;
    // SAFETY: caller guarantees `ptr` is valid and 16-byte aligned.
    // FEAT_LSE2 (Apple Silicon) guarantees a single-copy atomic aligned
    // LDP of two X registers. Unlike validating LDAXP with STXP, this
    // also works on read-only pages. Fence both sides so an earlier STLR
    // cannot pass this load when it stands in for an RCsc acquire.
    unsafe {
        core::arch::asm!(
            "dmb ish",
            "ldp {lo}, {hi}, [{ptr}]",
            "dmb ish",
            ptr = in(reg) ptr,
            lo = out(reg) lo,
            hi = out(reg) hi,
            options(nostack, preserves_flags),
        );
    }
    u128::from(lo) | (u128::from(hi) << 64)
}

/// 128-bit atomic compare-and-exchange on a 16-byte-aligned host pointer.
///
/// # Safety
/// `ptr` must be 16-byte aligned and valid for atomic read-modify-write.
#[cfg(target_arch = "x86_64")]
unsafe fn host_cas_u128(ptr: *mut u128, expected: u128, new: u128, _order: MemOrder) -> u128 {
    if std::arch::is_x86_feature_detected!("cmpxchg16b") {
        let mut lo = expected as u64;
        let mut hi = (expected >> 64) as u64;
        let new_lo = new as u64;
        let new_hi = (new >> 64) as u64;
        // SAFETY: `cmpxchg16b` was detected above; caller guarantees `ptr` is
        // valid, writable and 16-byte aligned. `rbx` is reserved by LLVM, so we
        // swap it with a scratch register around `lock cmpxchg16b`.
        unsafe {
            core::arch::asm!(
                "xchg {new_lo}, rbx",
                "lock cmpxchg16b [{ptr}]",
                "xchg {new_lo}, rbx",
                ptr = in(reg) ptr,
                new_lo = inout(reg) new_lo => _,
                in("rcx") new_hi,
                inout("rax") lo,
                inout("rdx") hi,
                options(nostack),
            );
        }
        return u128::from(lo) | (u128::from(hi) << 64);
    }
    // SAFETY: fallback lock protects the 16-byte-aligned pointer.
    unsafe { fallback_cas_u128(ptr, expected, new) }
}

/// 128-bit atomic load on a 16-byte-aligned host pointer.
///
/// # Safety
/// `ptr` must be 16-byte aligned and valid for atomic access.
#[cfg(target_arch = "x86_64")]
unsafe fn host_load_u128(ptr: *mut u128, order: MemOrder) -> u128 {
    if std::arch::is_x86_feature_detected!("cmpxchg16b") {
        // SAFETY: `lock cmpxchg16b` with expected==new==0 leaves memory
        // unchanged and returns the 128-bit value tear-free.
        return unsafe { host_cas_u128(ptr, 0, 0, order) };
    }
    // SAFETY: fallback lock protects the 16-byte-aligned pointer.
    unsafe { fallback_load_u128(ptr) }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn host_cas_u128(ptr: *mut u128, expected: u128, new: u128, _order: MemOrder) -> u128 {
    // SAFETY: fallback lock protects the 16-byte-aligned pointer.
    unsafe { fallback_cas_u128(ptr, expected, new) }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn host_load_u128(ptr: *mut u128, _order: MemOrder) -> u128 {
    // SAFETY: fallback lock protects the 16-byte-aligned pointer.
    unsafe { fallback_load_u128(ptr) }
}

#[cfg(not(target_arch = "aarch64"))]
static U128_FALLBACK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(not(target_arch = "aarch64"))]
unsafe fn fallback_cas_u128(ptr: *mut u128, expected: u128, new: u128) -> u128 {
    let _g = U128_FALLBACK_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: caller guarantees `ptr` is valid, writable and 16-byte aligned.
    unsafe {
        let cur = ptr.read_volatile();
        if cur == expected {
            ptr.write_volatile(new);
        }
        cur
    }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn fallback_load_u128(ptr: *mut u128) -> u128 {
    let _g = U128_FALLBACK_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: caller guarantees `ptr` is valid and 16-byte aligned.
    unsafe { ptr.read_volatile() }
}
