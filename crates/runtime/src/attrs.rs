// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral per-process and per-thread Linux attributes: resource limits
//! (`prlimit64`), `prctl`, scheduling policy/priority/affinity (`sched_*`,
//! `getpriority`/`setpriority`), and I/O priority (`ioprio_set`/`ioprio_get`).
//!
//! No host OS APIs beyond `std` are called. In particular:
//! - `PR_SET_SECCOMP` / `PR_GET_SECCOMP` records the seccomp mode and filter
//!   count so guest queries observe Linux's state transitions, but seccomp
//!   filtering is **not enforced** by this module.
//! - Scheduling priorities, nice values, CPU affinity masks, and I/O
//!   priorities are tracked as guest state without modifying host threads.

use anzu_abi::auxv::{HWCAP_PACA, HWCAP_PACG};
use anzu_abi::errno::{E2BIG, EACCES, EFAULT, EINVAL, EPERM, ESRCH};
use anzu_abi::uapi::{
    IOPRIO_CLASS_BE, IOPRIO_CLASS_IDLE, IOPRIO_CLASS_NONE, IOPRIO_CLASS_RT, IOPRIO_CLASS_SHIFT,
    IOPRIO_LEVEL_MASK, IOPRIO_NR_LEVELS, IOPRIO_PRIO_MASK, IOPRIO_WHO_PGRP, IOPRIO_WHO_PROCESS,
    IOPRIO_WHO_USER, PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_CHILD_SUBREAPER, PR_GET_DUMPABLE,
    PR_GET_KEEPCAPS, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_GET_PDEATHSIG, PR_GET_SECCOMP,
    PR_GET_TIMERSLACK, PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE, PR_SET_KEEPCAPS, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_SET_TIMERSLACK, PR_SET_VMA,
    PR_SET_VMA_ANON_NAME, RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE,
    RLIMIT_LOCKS, RLIMIT_MEMLOCK, RLIMIT_MSGQUEUE, RLIMIT_NICE, RLIMIT_NOFILE, RLIMIT_NPROC,
    RLIMIT_RSS, RLIMIT_RTPRIO, RLIMIT_RTTIME, RLIMIT_SIGPENDING, RLIMIT_STACK,
    SCHED_ATTR_SIZE_VER0, SCHED_ATTR_SIZE_VER1, SCHED_BATCH, SCHED_FIFO, SCHED_FLAG_ALL,
    SCHED_FLAG_KEEP_PARAMS, SCHED_FLAG_KEEP_POLICY, SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX, SCHED_FLAG_UTIL_CLAMP_MIN, SCHED_IDLE, SCHED_NORMAL,
    SCHED_RESET_ON_FORK, SCHED_RR, rlimit64, sched_attr,
};
use anzu_abi::uapi::{
    PR_PAC_APDAKEY, PR_PAC_APDBKEY, PR_PAC_APGAKEY, PR_PAC_APIAKEY, PR_PAC_APIBKEY,
    PR_PAC_GET_ENABLED_KEYS, PR_PAC_RESET_KEYS, PR_PAC_SET_ENABLED_KEYS, PR_SME_GET_VL,
    PR_SME_SET_VL, PR_SVE_GET_VL, PR_SVE_SET_VL,
};

use crate::cred::{CAP_LAST_CAP, Creds, SECBIT_KEEP_CAPS};
use crate::fdtable::DEFAULT_LIMIT as DEFAULT_NOFILE_LIMIT;

/// Linux `RLIM_INFINITY` (`u64::MAX` on 64-bit platforms).
pub const RLIM_INFINITY: u64 = u64::MAX;

/// Number of Linux `RLIMIT_*` resources (`0..16`).
pub const RLIM_NLIMITS: usize = 16;

/// Linux `TASK_COMM_LEN` (15 characters plus a trailing NUL byte).
pub const TASK_COMM_LEN: usize = 16;

/// Default Linux per-thread timer slack in nanoseconds (50 µs).
pub const DEFAULT_TIMERSLACK_NS: u64 = 50_000;

/// Linux `SUID_DUMP_DISABLE` (`0`).
pub const SUID_DUMP_DISABLE: u32 = 0;

/// Linux `SUID_DUMP_USER` (`1`).
pub const SUID_DUMP_USER: u32 = 1;

/// Linux `SECCOMP_MODE_DISABLED` (`0`).
pub const SECCOMP_MODE_DISABLED: u32 = 0;

/// Linux `SECCOMP_MODE_STRICT` (`1`).
pub const SECCOMP_MODE_STRICT: u32 = 1;

/// Linux `SECCOMP_MODE_FILTER` (`2`).
pub const SECCOMP_MODE_FILTER: u32 = 2;

/// Alias for `SCHED_NORMAL` (`0`), matching POSIX / `sched.h`.
pub const SCHED_OTHER: u32 = SCHED_NORMAL;

/// Highest valid Linux real-time signal number (signals `1..=64`).
const MAX_SIGNAL: u64 = 64;

/// Linux `PRIO_PROCESS` (`0`).
pub const PRIO_PROCESS: u32 = 0;

/// Linux `PRIO_PGRP` (`1`).
pub const PRIO_PGRP: u32 = 1;

/// Linux `PRIO_USER` (`2`).
pub const PRIO_USER: u32 = 2;

/// Minimum Linux nice value (highest priority).
pub const MIN_NICE: i32 = -20;

/// Maximum Linux nice value (lowest priority).
pub const MAX_NICE: i32 = 19;

/// Maximum `sched_util_min` / `sched_util_max` value (`SCHED_CAPACITY_SCALE`).
pub const SCHED_CAPACITY_SCALE: u32 = 1024;

/// Linux real-time priority range (`1..=99`).
pub const RT_PRIO_MIN: i32 = 1;
pub const RT_PRIO_MAX: i32 = 99;

/// `linux/capability.h` capability bit numbers used by callers of this module.
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;

// ---------------------------------------------------------------------------
// Resource limits (prlimit64)
// ---------------------------------------------------------------------------

/// A soft/hard resource limit pair.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RLimit {
    pub cur: u64,
    pub max: u64,
}

impl RLimit {
    pub const fn new(cur: u64, max: u64) -> Self {
        Self { cur, max }
    }

    pub const fn to_uapi(self) -> rlimit64 {
        rlimit64 {
            rlim_cur: self.cur,
            rlim_max: self.max,
        }
    }

    pub const fn from_uapi(raw: rlimit64) -> Self {
        Self {
            cur: raw.rlim_cur,
            max: raw.rlim_max,
        }
    }
}

/// Per-process table of Linux `RLIMIT_*` limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rlimits {
    limits: [RLimit; RLIM_NLIMITS],
}

impl Default for Rlimits {
    fn default() -> Self {
        Self::android_defaults()
    }
}

impl Rlimits {
    /// Returns resource limits matching a typical 64-bit Android process.
    ///
    /// - `RLIMIT_NOFILE` is `32768` (matching [`crate::fdtable::DEFAULT_LIMIT`]).
    /// - `RLIMIT_STACK` is `8 MiB` soft / `RLIM_INFINITY` hard.
    /// - `RLIMIT_CORE` is `0` soft / `RLIM_INFINITY` hard.
    /// - `RLIMIT_MEMLOCK` is `64 KiB`, `RLIMIT_MSGQUEUE` is `819200`,
    ///   `RLIMIT_NPROC` and `RLIMIT_SIGPENDING` are `16384`.
    pub fn android_defaults() -> Self {
        let mut limits = [RLimit::new(RLIM_INFINITY, RLIM_INFINITY); RLIM_NLIMITS];
        limits[RLIMIT_CPU as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_FSIZE as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_DATA as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_STACK as usize] = RLimit::new(8 * 1024 * 1024, RLIM_INFINITY);
        limits[RLIMIT_CORE as usize] = RLimit::new(0, RLIM_INFINITY);
        limits[RLIMIT_RSS as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_NPROC as usize] = RLimit::new(16384, 16384);
        limits[RLIMIT_NOFILE as usize] =
            RLimit::new(DEFAULT_NOFILE_LIMIT as u64, DEFAULT_NOFILE_LIMIT as u64);
        limits[RLIMIT_MEMLOCK as usize] = RLimit::new(64 * 1024, 64 * 1024);
        limits[RLIMIT_AS as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_LOCKS as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        limits[RLIMIT_SIGPENDING as usize] = RLimit::new(16384, 16384);
        limits[RLIMIT_MSGQUEUE as usize] = RLimit::new(819_200, 819_200);
        limits[RLIMIT_NICE as usize] = RLimit::new(0, 0);
        limits[RLIMIT_RTPRIO as usize] = RLimit::new(0, 0);
        limits[RLIMIT_RTTIME as usize] = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        Self { limits }
    }

    /// Reads the current `rlimit64` for `resource`, or `EINVAL` if out of range.
    pub fn get(&self, resource: u32) -> Result<rlimit64, i64> {
        let idx = resource as usize;
        if idx >= RLIM_NLIMITS {
            return Err(EINVAL);
        }
        Ok(self.limits[idx].to_uapi())
    }

    /// Implements Linux `prlimit64(2)` get-and-set semantics.
    ///
    /// Returns the previous limit on success. When `new_limit` is `Some`:
    /// - Rejects `rlim_cur > rlim_max` with `EINVAL`.
    /// - Rejects raising `rlim_max` above the current hard limit with `EPERM`
    ///   unless `cap_sys_resource` is true.
    pub fn prlimit64(
        &mut self,
        resource: u32,
        new_limit: Option<rlimit64>,
        cap_sys_resource: bool,
    ) -> Result<rlimit64, i64> {
        let idx = resource as usize;
        if idx >= RLIM_NLIMITS {
            return Err(EINVAL);
        }
        let old = self.limits[idx];
        if let Some(raw_new) = new_limit {
            let new = RLimit::from_uapi(raw_new);
            if new.cur > new.max {
                return Err(EINVAL);
            }
            if new.max > old.max && !cap_sys_resource {
                return Err(EPERM);
            }
            self.limits[idx] = new;
        }
        Ok(old.to_uapi())
    }

    /// Clones the resource limits table for a child process created by `fork(2)`.
    pub fn fork_clone(&self) -> Self {
        self.clone()
    }
}

// ---------------------------------------------------------------------------
// Process and thread attributes + prctl(2)
// ---------------------------------------------------------------------------

/// Typed `PR_SET_VMA` sub-request passed through to mapping records.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SetVmaRequest {
    /// `PR_SET_VMA_ANON_NAME`: name (or clear name when `name_ptr == 0`) for
    /// anonymous mappings in `[start, start + len)`.
    AnonName { start: u64, len: u64, name_ptr: u64 },
}

/// Decoded `prctl(2)` request produced from the six raw syscall arguments.
///
/// The caller applies a [`PrctlRequest::Cpu`] arm64 CPU option (SVE, SME,
/// PAuth) with [`apply_cpu_prctl`] and the process's CPU model.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrctlRequest {
    SetName { name_ptr: u64 },
    GetName { buf_ptr: u64 },
    SetDumpable(u64),
    GetDumpable,
    SetNoNewPrivs,
    GetNoNewPrivs,
    SetPdeathsig(u64),
    GetPdeathsig { out_ptr: u64 },
    SetTimerslack(u64),
    GetTimerslack,
    SetKeepcaps(u64),
    GetKeepcaps,
    CapbsetRead(u64),
    CapbsetDrop(u64),
    SetChildSubreaper(u64),
    GetChildSubreaper { out_ptr: u64 },
    GetSeccomp,
    SetSeccomp { mode: u64, filter_ptr: u64 },
    SetVma(SetVmaRequest),
    Cpu(CpuPrctl),
}

/// Decodes raw 6-argument `prctl(option, arg2, arg3, arg4, arg5, _)` syscall
/// registers into a typed [`PrctlRequest`].
///
/// Linux `kernel/sys.c` declares `option` as `int` and `arg2`..`arg5` as
/// `unsigned long`, so only the low 32 bits of `option` select it and the
/// trailing arguments keep all 64 bits.
///
/// Unknown options return `EINVAL` as on Linux (never `0`).
pub fn decode_prctl(args: [u64; 6]) -> Result<PrctlRequest, i64> {
    let option = args[0] as u32;
    let arg2 = args[1];
    let arg3 = args[2];
    let arg4 = args[3];
    let arg5 = args[4];

    if let Some(cpu) = decode_cpu_prctl(args) {
        return cpu.map(PrctlRequest::Cpu);
    }
    match option {
        PR_SET_NAME => Ok(PrctlRequest::SetName { name_ptr: arg2 }),
        PR_GET_NAME => Ok(PrctlRequest::GetName { buf_ptr: arg2 }),
        PR_SET_DUMPABLE => Ok(PrctlRequest::SetDumpable(arg2)),
        PR_GET_DUMPABLE => Ok(PrctlRequest::GetDumpable),
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(EINVAL);
            }
            Ok(PrctlRequest::SetNoNewPrivs)
        }
        PR_GET_NO_NEW_PRIVS => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(EINVAL);
            }
            Ok(PrctlRequest::GetNoNewPrivs)
        }
        PR_SET_PDEATHSIG => Ok(PrctlRequest::SetPdeathsig(arg2)),
        PR_GET_PDEATHSIG => Ok(PrctlRequest::GetPdeathsig { out_ptr: arg2 }),
        PR_SET_TIMERSLACK => Ok(PrctlRequest::SetTimerslack(arg2)),
        PR_GET_TIMERSLACK => Ok(PrctlRequest::GetTimerslack),
        PR_SET_KEEPCAPS => Ok(PrctlRequest::SetKeepcaps(arg2)),
        PR_GET_KEEPCAPS => Ok(PrctlRequest::GetKeepcaps),
        PR_CAPBSET_READ => Ok(PrctlRequest::CapbsetRead(arg2)),
        PR_CAPBSET_DROP => Ok(PrctlRequest::CapbsetDrop(arg2)),
        PR_SET_CHILD_SUBREAPER => Ok(PrctlRequest::SetChildSubreaper(arg2)),
        PR_GET_CHILD_SUBREAPER => Ok(PrctlRequest::GetChildSubreaper { out_ptr: arg2 }),
        PR_GET_SECCOMP => Ok(PrctlRequest::GetSeccomp),
        PR_SET_SECCOMP => Ok(PrctlRequest::SetSeccomp {
            mode: arg2,
            filter_ptr: arg3,
        }),
        PR_SET_VMA => {
            if arg2 != u64::from(PR_SET_VMA_ANON_NAME) {
                return Err(EINVAL);
            }
            Ok(PrctlRequest::SetVma(SetVmaRequest::AnonName {
                start: arg3,
                len: arg4,
                name_ptr: arg5,
            }))
        }
        _ => Err(EINVAL),
    }
}

/// Host-neutral `prctl` operation with guest pointers already resolved by the
/// caller (such as `PR_SET_NAME` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrctlOp<'a> {
    SetName(&'a [u8]),
    GetName,
    SetDumpable(u64),
    GetDumpable,
    SetNoNewPrivs,
    GetNoNewPrivs,
    SetPdeathsig(u64),
    GetPdeathsig,
    SetTimerslack(u64),
    GetTimerslack,
    SetKeepcaps(u64),
    GetKeepcaps,
    CapbsetRead(u64),
    CapbsetDrop(u64),
    SetChildSubreaper(u64),
    GetChildSubreaper,
    GetSeccomp,
    SetSeccomp { mode: u64, filter_ptr: u64 },
    SetVma(SetVmaRequest),
}

/// Result produced by [`apply_prctl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrctlReply {
    /// Scalar syscall return value (0 on setters, or the queried integer).
    Value(i64),
    /// NUL-terminated 16-byte thread name for `PR_GET_NAME`.
    Name([u8; TASK_COMM_LEN]),
    /// Signal number (`0` if unset) to write out for `PR_GET_PDEATHSIG`.
    Pdeathsig(i32),
    /// `0` or `1` to write out for `PR_GET_CHILD_SUBREAPER`.
    ChildSubreaper(i32),
    /// Pass-through `PR_SET_VMA` request for the caller's mapping table.
    SetVma(SetVmaRequest),
}

/// Per-process attributes shared by all threads in a thread group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessAttrs {
    pub rlimits: Rlimits,
    pub dumpable: u32,
    pub child_subreaper: bool,
}

impl Default for ProcessAttrs {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessAttrs {
    pub fn new() -> Self {
        Self {
            rlimits: Rlimits::android_defaults(),
            dumpable: SUID_DUMP_USER,
            child_subreaper: false,
        }
    }

    /// Creates a child process's [`ProcessAttrs`] on `fork(2)`.
    ///
    /// `rlimits` and `dumpable` are inherited; `child_subreaper` is cleared in
    /// the child per `prctl(2)`.
    pub fn fork_clone(&self) -> Self {
        Self {
            rlimits: self.rlimits.fork_clone(),
            dumpable: self.dumpable,
            child_subreaper: false,
        }
    }
}

/// Per-thread attributes (`comm`, `no_new_privs`, `pdeathsig`, timer slack,
/// seccomp state, scheduling, CPU affinity, and I/O priority).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadAttrs {
    comm: [u8; TASK_COMM_LEN],
    pub no_new_privs: bool,
    pub pdeathsig: i32,
    pub timerslack_ns: u64,
    pub default_timerslack_ns: u64,
    /// Recorded seccomp mode (`SECCOMP_MODE_*`). Accepted and stored for
    /// `PR_GET_SECCOMP`, but **not enforced**.
    pub seccomp_mode: u32,
    /// Number of seccomp BPF filters installed via `PR_SET_SECCOMP`
    /// (`SECCOMP_MODE_FILTER`). Recorded only, not enforced.
    pub seccomp_filter_count: usize,
    pub sched: SchedAttrs,
}

impl ThreadAttrs {
    /// Creates default per-thread attributes with `cpu_count` online CPUs.
    pub fn new(cpu_count: usize) -> Result<Self, i64> {
        Ok(Self {
            comm: [0u8; TASK_COMM_LEN],
            no_new_privs: false,
            pdeathsig: 0,
            timerslack_ns: DEFAULT_TIMERSLACK_NS,
            default_timerslack_ns: DEFAULT_TIMERSLACK_NS,
            seccomp_mode: SECCOMP_MODE_DISABLED,
            seccomp_filter_count: 0,
            sched: SchedAttrs::new(cpu_count)?,
        })
    }

    /// Sets the thread name (`PR_SET_NAME`), truncating at 15 bytes or the
    /// first NUL byte and always terminating with NUL.
    pub fn set_name(&mut self, bytes: &[u8]) {
        self.comm = [0u8; TASK_COMM_LEN];
        let raw_len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let copy_len = raw_len.min(TASK_COMM_LEN - 1);
        self.comm[..copy_len].copy_from_slice(&bytes[..copy_len]);
    }

    /// Returns the raw 16-byte NUL-terminated buffer (`PR_GET_NAME`).
    pub fn name_buf(&self) -> [u8; TASK_COMM_LEN] {
        self.comm
    }

    /// Returns the thread name bytes up to the first NUL (suitable for
    /// `/proc/<pid>/task/<tid>/comm`).
    pub fn name_bytes(&self) -> &[u8] {
        let len = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(TASK_COMM_LEN);
        &self.comm[..len]
    }

    /// Creates a child thread's [`ThreadAttrs`] on `fork(2)`:
    /// - Inherits `comm`, `no_new_privs`, `seccomp_mode`, `seccomp_filter_count`.
    /// - Clears `pdeathsig` to `0` (`prctl(2)`).
    /// - Sets child's `timerslack_ns` and `default_timerslack_ns` to parent's
    ///   current `timerslack_ns` (`prctl(2)`).
    /// - Clones scheduling state, applying `SCHED_RESET_ON_FORK` when set.
    pub fn fork_clone(&self) -> Self {
        Self {
            comm: self.comm,
            no_new_privs: self.no_new_privs,
            pdeathsig: 0,
            timerslack_ns: self.timerslack_ns,
            default_timerslack_ns: self.timerslack_ns,
            seccomp_mode: self.seccomp_mode,
            seccomp_filter_count: self.seccomp_filter_count,
            sched: self.sched.fork_clone(),
        }
    }
}

/// Applies a resolved [`PrctlOp`] to process, thread, and credential state.
///
/// `cap_sys_admin` is passed by the caller for `PR_SET_SECCOMP`
/// (`SECCOMP_MODE_FILTER`) when `no_new_privs` is not yet set.
pub fn apply_prctl(
    proc_attrs: &mut ProcessAttrs,
    thread_attrs: &mut ThreadAttrs,
    creds: &mut Creds,
    cap_sys_admin: bool,
    op: PrctlOp<'_>,
) -> Result<PrctlReply, i64> {
    match op {
        PrctlOp::SetName(bytes) => {
            thread_attrs.set_name(bytes);
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetName => Ok(PrctlReply::Name(thread_attrs.name_buf())),
        PrctlOp::SetDumpable(val) => {
            if val != u64::from(SUID_DUMP_DISABLE) && val != u64::from(SUID_DUMP_USER) {
                return Err(EINVAL);
            }
            proc_attrs.dumpable = val as u32;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetDumpable => Ok(PrctlReply::Value(i64::from(proc_attrs.dumpable))),
        PrctlOp::SetNoNewPrivs => {
            thread_attrs.no_new_privs = true;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetNoNewPrivs => Ok(PrctlReply::Value(i64::from(thread_attrs.no_new_privs))),
        PrctlOp::SetPdeathsig(sig) => {
            if sig > MAX_SIGNAL {
                return Err(EINVAL);
            }
            thread_attrs.pdeathsig = sig as i32;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetPdeathsig => Ok(PrctlReply::Pdeathsig(thread_attrs.pdeathsig)),
        PrctlOp::SetTimerslack(ns) => {
            if ns == 0 {
                thread_attrs.timerslack_ns = thread_attrs.default_timerslack_ns;
            } else {
                thread_attrs.timerslack_ns = ns;
            }
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetTimerslack => Ok(PrctlReply::Value(thread_attrs.timerslack_ns as i64)),
        PrctlOp::SetKeepcaps(val) => {
            if val > 1 {
                return Err(EINVAL);
            }
            creds.set_keepcaps(val == 1)?;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetKeepcaps => {
            let on = creds.securebits & SECBIT_KEEP_CAPS != 0;
            Ok(PrctlReply::Value(i64::from(on)))
        }
        PrctlOp::CapbsetRead(cap) => {
            let cap = u32::try_from(cap).map_err(|_| EINVAL)?;
            if cap > CAP_LAST_CAP {
                return Err(EINVAL);
            }
            let set = (creds.bounding & (1u64 << cap)) != 0;
            Ok(PrctlReply::Value(i64::from(set)))
        }
        PrctlOp::CapbsetDrop(cap) => {
            let cap = u32::try_from(cap).map_err(|_| EINVAL)?;
            creds.drop_bounding(cap)?;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::SetChildSubreaper(val) => {
            proc_attrs.child_subreaper = val != 0;
            Ok(PrctlReply::Value(0))
        }
        PrctlOp::GetChildSubreaper => Ok(PrctlReply::ChildSubreaper(i32::from(
            proc_attrs.child_subreaper,
        ))),
        PrctlOp::GetSeccomp => Ok(PrctlReply::Value(i64::from(thread_attrs.seccomp_mode))),
        PrctlOp::SetSeccomp { mode, filter_ptr } => {
            // Accepted and recorded for PR_GET_SECCOMP, not enforced.
            let mode = u32::try_from(mode).map_err(|_| EINVAL)?;
            match mode {
                SECCOMP_MODE_STRICT => {
                    if thread_attrs.seccomp_mode != SECCOMP_MODE_DISABLED {
                        return Err(EINVAL);
                    }
                    thread_attrs.seccomp_mode = SECCOMP_MODE_STRICT;
                    Ok(PrctlReply::Value(0))
                }
                SECCOMP_MODE_FILTER => {
                    if !thread_attrs.no_new_privs && !cap_sys_admin {
                        return Err(EACCES);
                    }
                    if filter_ptr == 0 {
                        return Err(EFAULT);
                    }
                    if thread_attrs.seccomp_mode == SECCOMP_MODE_STRICT {
                        return Err(EINVAL);
                    }
                    thread_attrs.seccomp_mode = SECCOMP_MODE_FILTER;
                    thread_attrs.seccomp_filter_count += 1;
                    Ok(PrctlReply::Value(0))
                }
                _ => Err(EINVAL),
            }
        }
        PrctlOp::SetVma(req) => Ok(PrctlReply::SetVma(req)),
    }
}

// ---------------------------------------------------------------------------
// arm64 CPU options of prctl(2): SVE, SME and pointer authentication
// ---------------------------------------------------------------------------

/// The PAuth keys `PR_PAC_SET_ENABLED_KEYS` and `PR_PAC_GET_ENABLED_KEYS` name
/// (`IA`, `IB`, `DA`, `DB`); `GA` cannot be disabled (Linux
/// `arch/arm64/kernel/pointer_auth.c`, `PR_PAC_ENABLED_KEYS_MASK`).
pub const PAC_ENABLED_KEYS_MASK: u64 =
    (PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY) as u64;

/// Every key `PR_PAC_RESET_KEYS` accepts: the address keys and `GA`.
const PAC_KEYS_MASK: u64 = PAC_ENABLED_KEYS_MASK | PR_PAC_APGAKEY as u64;

/// The address keys that are on in a guest process.
///
/// Translated code runs as a plain `arm64` Darwin process, where the host
/// keeps the `IA`/`IB`/`DA`/`DB` keys disabled, and the interpreter runs
/// `PAC*`/`AUT*` as with those keys disabled (`crates/interp/src/lib.rs`), so
/// no key is on. The host owns the keys: a guest cannot turn one on or off.
pub const GUEST_PAC_ENABLED_KEYS: u64 = 0;

/// Decoded arm64 CPU option of `prctl(2)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpuPrctl {
    /// `PR_SVE_SET_VL` with its `arg2` (length and flags).
    SveSetVl(u64),
    /// `PR_SVE_GET_VL`.
    SveGetVl,
    /// `PR_SME_SET_VL` with its `arg2` (length and flags).
    SmeSetVl(u64),
    /// `PR_SME_GET_VL`.
    SmeGetVl,
    /// `PR_PAC_RESET_KEYS` with the keys to reset (`0`: all).
    PacResetKeys(u64),
    /// `PR_PAC_SET_ENABLED_KEYS`: turn `keys` on where set in `enabled`, off
    /// elsewhere.
    PacSetEnabledKeys { keys: u64, enabled: u64 },
    /// `PR_PAC_GET_ENABLED_KEYS`.
    PacGetEnabledKeys,
}

/// Decodes the arm64 CPU options of `prctl(2)`; `None` for any other option.
///
/// Linux `kernel/sys.c` declares `option` as `int`, so only its low 32 bits
/// select the option; `arg2`..`arg5` keep all 64 bits. Rejects non-zero unused
/// arguments with `EINVAL` before anything else, as Linux does for the PAuth
/// options. The SVE and SME options have no unused-argument check there.
pub fn decode_cpu_prctl(args: [u64; 6]) -> Option<Result<CpuPrctl, i64>> {
    let [option, arg2, arg3, arg4, arg5, _] = args;
    let option = option as u32;
    let unused = |rest: &[u64], req| {
        if rest.iter().any(|&a| a != 0) {
            Err(EINVAL)
        } else {
            Ok(req)
        }
    };
    Some(match option {
        PR_SVE_SET_VL => Ok(CpuPrctl::SveSetVl(arg2)),
        PR_SVE_GET_VL => Ok(CpuPrctl::SveGetVl),
        PR_SME_SET_VL => Ok(CpuPrctl::SmeSetVl(arg2)),
        PR_SME_GET_VL => Ok(CpuPrctl::SmeGetVl),
        PR_PAC_RESET_KEYS => unused(&[arg3, arg4, arg5], CpuPrctl::PacResetKeys(arg2)),
        PR_PAC_SET_ENABLED_KEYS => unused(
            &[arg4, arg5],
            CpuPrctl::PacSetEnabledKeys {
                keys: arg2,
                enabled: arg3,
            },
        ),
        PR_PAC_GET_ENABLED_KEYS => unused(&[arg2, arg3, arg4, arg5], CpuPrctl::PacGetEnabledKeys),
        _ => return None,
    })
}

/// Applies an arm64 CPU option for a process whose CPU model advertises
/// `hwcap` (`AT_HWCAP`) and whose address keys `enabled_keys` are on
/// ([`GUEST_PAC_ENABLED_KEYS`]). Returns the `prctl` result.
///
/// Follows Linux `Documentation/arch/arm64/sve.rst`, `sme.rst`,
/// `pointer-authentication.rst` and `arch/arm64/kernel/fpsimd.c`,
/// `pointer_auth.c`, with one departure: a request that would change a key
/// (resetting one, or turning one on or off) gets `EINVAL`, where Linux
/// carries it out. The host owns the keys of the process the guest runs in,
/// and the guest cannot reach them.
pub fn apply_cpu_prctl(hwcap: u64, enabled_keys: u64, req: CpuPrctl) -> Result<i64, i64> {
    let address_auth = hwcap & HWCAP_PACA != 0;
    let generic_auth = hwcap & HWCAP_PACG != 0;
    match req {
        // Anzu never advertises SVE or SME (`cpu::NEVER_ADVERTISED_HWCAP`,
        // `NEVER_ADVERTISED_HWCAP2`), and Linux returns EINVAL for these on
        // a CPU without them.
        CpuPrctl::SveSetVl(_) | CpuPrctl::SveGetVl | CpuPrctl::SmeSetVl(_) | CpuPrctl::SmeGetVl => {
            Err(EINVAL)
        }
        CpuPrctl::PacResetKeys(keys) => {
            if !address_auth && !generic_auth {
                return Err(EINVAL);
            }
            if keys & !PAC_KEYS_MASK != 0
                || (keys & PAC_ENABLED_KEYS_MASK != 0 && !address_auth)
                || (keys & PR_PAC_APGAKEY as u64 != 0 && !generic_auth)
            {
                return Err(EINVAL);
            }
            // Departure: Linux gives the keys new random values and returns
            // 0. The host owns the keys, so they cannot be reset.
            Err(EINVAL)
        }
        CpuPrctl::PacSetEnabledKeys { keys, enabled } => {
            if !address_auth || keys & !PAC_ENABLED_KEYS_MASK != 0 || enabled & !keys != 0 {
                return Err(EINVAL);
            }
            // Departure: Linux turns the keys on or off and returns 0. The
            // host owns the keys, so only a request that keeps every key as
            // it is succeeds.
            if (enabled_keys & !keys) | enabled != enabled_keys {
                return Err(EINVAL);
            }
            Ok(0)
        }
        CpuPrctl::PacGetEnabledKeys => {
            if !address_auth {
                return Err(EINVAL);
            }
            Ok((enabled_keys & PAC_ENABLED_KEYS_MASK) as i64)
        }
    }
}

// ---------------------------------------------------------------------------
// CPU affinity mask
// ---------------------------------------------------------------------------

/// Per-thread CPU affinity mask sized to a caller-supplied CPU count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuMask {
    cpu_count: usize,
    words: Vec<u64>,
}

impl CpuMask {
    /// Creates an affinity mask with all `cpu_count` CPUs (`0..cpu_count`) set.
    pub fn all(cpu_count: usize) -> Result<Self, i64> {
        if cpu_count == 0 {
            return Err(EINVAL);
        }
        let word_count = cpu_count.div_ceil(64);
        let mut words = vec![u64::MAX; word_count];
        let rem = cpu_count % 64;
        if rem != 0 {
            words[word_count - 1] = (1u64 << rem) - 1;
        }
        Ok(Self { cpu_count, words })
    }

    /// Returns the number of online CPUs configured for this mask.
    pub fn cpu_count(&self) -> usize {
        self.cpu_count
    }

    /// Returns the kernel cpumask byte size (a multiple of 8 bytes on arm64).
    pub fn byte_len(&self) -> usize {
        self.words.len() * 8
    }

    /// Tests whether `cpu` is set in this affinity mask.
    pub fn is_set(&self, cpu: usize) -> bool {
        if cpu >= self.cpu_count {
            return false;
        }
        (self.words[cpu / 64] & (1u64 << (cpu % 64))) != 0
    }

    /// Writes the affinity mask into `buf` as in `sched_getaffinity(2)`.
    ///
    /// Returns the number of bytes written (`self.byte_len()`), or `EINVAL` if
    /// `buf` is smaller than the mask size or not a multiple of `sizeof(u64)`.
    pub fn get_bytes(&self, buf: &mut [u8]) -> Result<usize, i64> {
        let needed = self.byte_len();
        if buf.len() < needed || !buf.len().is_multiple_of(8) {
            return Err(EINVAL);
        }
        for (i, &w) in self.words.iter().enumerate() {
            buf[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        Ok(needed)
    }

    /// Updates the affinity mask from `mask` as in `sched_setaffinity(2)`.
    ///
    /// Intersects `mask` with the online CPUs `0..self.cpu_count`; returns
    /// `EINVAL` if no online CPU would remain selected.
    pub fn set_bytes(&mut self, mask: &[u8]) -> Result<(), i64> {
        if mask.is_empty() {
            return Err(EINVAL);
        }
        let mut next = vec![0u64; self.words.len()];
        let copy_bytes = mask.len().min(self.byte_len());
        for (byte_idx, &b) in mask[..copy_bytes].iter().enumerate() {
            let word_idx = byte_idx / 8;
            let shift = (byte_idx % 8) * 8;
            next[word_idx] |= u64::from(b) << shift;
        }
        let rem = self.cpu_count % 64;
        if rem != 0 {
            let last = next.len() - 1;
            next[last] &= (1u64 << rem) - 1;
        }
        if next.iter().all(|&w| w == 0) {
            return Err(EINVAL);
        }
        self.words = next;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Scheduling policy, priority, sched_attr, nice, and I/O priority
// ---------------------------------------------------------------------------

/// Returns Linux's `sched_get_priority_min(policy)`.
pub fn sched_get_priority_min(policy: u32) -> Result<i32, i64> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        SCHED_FIFO | SCHED_RR => Ok(RT_PRIO_MIN),
        _ => Err(EINVAL),
    }
}

/// Returns Linux's `sched_get_priority_max(policy)`.
pub fn sched_get_priority_max(policy: u32) -> Result<i32, i64> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        SCHED_FIFO | SCHED_RR => Ok(RT_PRIO_MAX),
        _ => Err(EINVAL),
    }
}

fn validate_policy_and_prio(policy: u32, priority: i32) -> Result<(), i64> {
    let min = sched_get_priority_min(policy)?;
    let max = sched_get_priority_max(policy)?;
    if !(min..=max).contains(&priority) {
        return Err(EINVAL);
    }
    Ok(())
}

fn is_rt_policy(policy: u32) -> bool {
    matches!(policy, SCHED_FIFO | SCHED_RR)
}

/// Encodes `(class, data)` into a Linux `ioprio` value (`IOPRIO_PRIO_VALUE`).
pub const fn ioprio_value(class: u32, data: u32) -> u32 {
    (class << IOPRIO_CLASS_SHIFT) | (data & IOPRIO_PRIO_MASK)
}

/// Extracts the `IOPRIO_CLASS_*` field from an `ioprio` value.
pub const fn ioprio_class(ioprio: u32) -> u32 {
    ioprio >> IOPRIO_CLASS_SHIFT
}

/// Extracts the 13-bit data field (`IOPRIO_PRIO_DATA`) from an `ioprio` value.
pub const fn ioprio_data(ioprio: u32) -> u32 {
    ioprio & IOPRIO_PRIO_MASK
}

/// Extracts the 3-bit priority level (`0..=7`) from an `ioprio` value.
pub const fn ioprio_level(ioprio: u32) -> u32 {
    ioprio & IOPRIO_LEVEL_MASK
}

/// Derives the default Linux I/O priority from a thread's scheduling policy and
/// nice value (`task_nice_ioclass` / `task_nice_ioprio`).
pub fn default_ioprio_for(policy: u32, nice: i32) -> u32 {
    let clamped = nice.clamp(MIN_NICE, MAX_NICE);
    let level = ((clamped + 20) / 5) as u32;
    match policy {
        SCHED_FIFO | SCHED_RR => ioprio_value(IOPRIO_CLASS_RT, level),
        SCHED_IDLE => ioprio_value(IOPRIO_CLASS_IDLE, 0),
        _ => ioprio_value(IOPRIO_CLASS_BE, level),
    }
}

/// Returns the higher-priority of two effective I/O priorities (matching
/// Linux's `ioprio_best` ordering: lower class number wins, and within a class
/// lower level wins).
pub fn ioprio_best(a: u32, b: u32) -> u32 {
    let ca = ioprio_class(a);
    let cb = ioprio_class(b);
    if ca == IOPRIO_CLASS_NONE {
        return b;
    }
    if cb == IOPRIO_CLASS_NONE {
        return a;
    }
    if ca != cb {
        if ca < cb { a } else { b }
    } else if ioprio_level(a) <= ioprio_level(b) {
        a
    } else {
        b
    }
}

/// Per-thread scheduling, nice, CPU affinity, and I/O priority state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedAttrs {
    pub policy: u32,
    pub priority: i32,
    pub nice: i32,
    pub reset_on_fork: bool,
    pub util_min: u32,
    pub util_max: u32,
    pub affinity: CpuMask,
    /// Explicitly configured `ioprio` value (`0` = `IOPRIO_CLASS_NONE`,
    /// meaning derive from `policy`/`nice` via [`default_ioprio_for`]).
    raw_ioprio: u32,
}

impl SchedAttrs {
    /// Creates default scheduling attributes (`SCHED_OTHER`, priority 0, nice 0,
    /// all `cpu_count` CPUs allowed, default I/O priority derived from nice).
    pub fn new(cpu_count: usize) -> Result<Self, i64> {
        Ok(Self {
            policy: SCHED_OTHER,
            priority: 0,
            nice: 0,
            reset_on_fork: false,
            util_min: 0,
            util_max: SCHED_CAPACITY_SCALE,
            affinity: CpuMask::all(cpu_count)?,
            raw_ioprio: 0,
        })
    }

    /// Returns the scheduling policy with `SCHED_RESET_ON_FORK` ORed in if set,
    /// matching `sched_getscheduler(2)`.
    pub fn get_scheduler(&self) -> u32 {
        if self.reset_on_fork {
            self.policy | SCHED_RESET_ON_FORK
        } else {
            self.policy
        }
    }

    /// Implements `sched_setscheduler(2)`.
    ///
    /// Returns the previous scheduling policy (including `SCHED_RESET_ON_FORK`
    /// if it was set).
    pub fn set_scheduler(
        &mut self,
        policy_with_flags: u32,
        priority: i32,
        cap_sys_nice: bool,
    ) -> Result<u32, i64> {
        let reset_on_fork = policy_with_flags & SCHED_RESET_ON_FORK != 0;
        let policy = policy_with_flags & !SCHED_RESET_ON_FORK;
        validate_policy_and_prio(policy, priority)?;

        if !cap_sys_nice {
            if is_rt_policy(policy) && !(is_rt_policy(self.policy) && priority <= self.priority) {
                return Err(EPERM);
            }
            if self.reset_on_fork && !reset_on_fork {
                return Err(EPERM);
            }
        }

        let prev = self.get_scheduler();
        self.policy = policy;
        self.priority = priority;
        self.reset_on_fork = reset_on_fork;
        Ok(prev)
    }

    /// Implements `sched_setparam(2)` for the current policy.
    pub fn set_param(&mut self, priority: i32, cap_sys_nice: bool) -> Result<(), i64> {
        validate_policy_and_prio(self.policy, priority)?;
        if !cap_sys_nice && is_rt_policy(self.policy) && priority > self.priority {
            return Err(EPERM);
        }
        self.priority = priority;
        Ok(())
    }

    /// Returns the thread's current `sched_priority` (`sched_getparam(2)`).
    pub fn get_param(&self) -> i32 {
        self.priority
    }

    /// Implements `sched_setattr(2)` with Linux `sched_attr` size negotiation.
    ///
    /// - `flags` must be `0` (`EINVAL` otherwise).
    /// - `raw` must begin with the `u32` `size` field (`0` is treated as
    ///   `SCHED_ATTR_SIZE_VER0` = 48).
    /// - `size < 48` or `raw.len() < size` returns `EINVAL`.
    /// - `size > 56` (`SCHED_ATTR_SIZE_VER1`) returns `E2BIG` if any trailing
    ///   byte beyond byte 56 is non-zero; if all trailing bytes are zero, the
    ///   call succeeds as on Linux.
    pub fn set_attr(&mut self, raw: &[u8], flags: u32, cap_sys_nice: bool) -> Result<(), i64> {
        if flags != 0 || raw.len() < 4 {
            return Err(EINVAL);
        }
        let raw_size = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let size = if raw_size == 0 {
            SCHED_ATTR_SIZE_VER0
        } else {
            raw_size
        };
        if size < SCHED_ATTR_SIZE_VER0 || raw.len() < size as usize {
            return Err(EINVAL);
        }
        if size > SCHED_ATTR_SIZE_VER1 {
            // Linux accepts oversized structs only if unknown trailing bytes are zero.
            if raw[SCHED_ATTR_SIZE_VER1 as usize..size as usize]
                .iter()
                .any(|&b| b != 0)
            {
                return Err(E2BIG);
            }
        }

        let attr = decode_sched_attr(raw, size);

        if attr.sched_flags & !u64::from(SCHED_FLAG_ALL) != 0 {
            return Err(EINVAL);
        }
        let keep_policy = attr.sched_flags & u64::from(SCHED_FLAG_KEEP_POLICY) != 0;
        let keep_params = attr.sched_flags & u64::from(SCHED_FLAG_KEEP_PARAMS) != 0;
        let reset_on_fork = attr.sched_flags & u64::from(SCHED_FLAG_RESET_ON_FORK) != 0;
        let set_util_min = attr.sched_flags & u64::from(SCHED_FLAG_UTIL_CLAMP_MIN) != 0;
        let set_util_max = attr.sched_flags & u64::from(SCHED_FLAG_UTIL_CLAMP_MAX) != 0;

        let new_policy = if keep_policy {
            self.policy
        } else {
            attr.sched_policy
        };

        let new_priority = if keep_params {
            self.priority
        } else {
            i32::try_from(attr.sched_priority).map_err(|_| EINVAL)?
        };

        let new_nice = if keep_params {
            self.nice
        } else if matches!(new_policy, SCHED_OTHER | SCHED_BATCH) {
            if !(MIN_NICE..=MAX_NICE).contains(&attr.sched_nice) {
                return Err(EINVAL);
            }
            attr.sched_nice
        } else {
            self.nice
        };

        validate_policy_and_prio(new_policy, new_priority)?;

        let new_util_min = if set_util_min {
            if attr.sched_util_min > SCHED_CAPACITY_SCALE {
                return Err(EINVAL);
            }
            attr.sched_util_min
        } else {
            self.util_min
        };
        let new_util_max = if set_util_max {
            if attr.sched_util_max > SCHED_CAPACITY_SCALE {
                return Err(EINVAL);
            }
            attr.sched_util_max
        } else {
            self.util_max
        };
        if new_util_min > new_util_max {
            return Err(EINVAL);
        }

        if !cap_sys_nice {
            if is_rt_policy(new_policy)
                && !(is_rt_policy(self.policy) && new_priority <= self.priority)
            {
                return Err(EPERM);
            }
            if matches!(new_policy, SCHED_OTHER | SCHED_BATCH) && new_nice < self.nice {
                return Err(EPERM);
            }
            if self.reset_on_fork && !reset_on_fork {
                return Err(EPERM);
            }
        }

        self.policy = new_policy;
        self.priority = new_priority;
        self.nice = new_nice;
        self.reset_on_fork = reset_on_fork;
        self.util_min = new_util_min;
        self.util_max = new_util_max;
        Ok(())
    }

    /// Implements `sched_getattr(2)` with Linux `sched_attr` size negotiation.
    ///
    /// - `flags` must be `0`, `size >= SCHED_ATTR_SIZE_VER0` (48), and
    ///   `buf.len() >= size` (`EINVAL` otherwise).
    /// - If `size < SCHED_ATTR_SIZE_VER1` (56) and non-default `util_min` /
    ///   `util_max` clamps require version 1, writes `SCHED_ATTR_SIZE_VER1`
    ///   into `buf[0..4]` and returns `Err(E2BIG)`.
    /// - Otherwise writes the serialized `sched_attr` into `buf` (zero-padding
    ///   any extra bytes beyond `SCHED_ATTR_SIZE_VER1`) and returns the number
    ///   of bytes written (`48` or `56`).
    pub fn get_attr(&self, buf: &mut [u8], size: u32, flags: u32) -> Result<usize, i64> {
        if flags != 0 || size < SCHED_ATTR_SIZE_VER0 || buf.len() < size as usize {
            return Err(EINVAL);
        }

        let has_uclamp = self.util_min != 0 || self.util_max != SCHED_CAPACITY_SCALE;
        if size < SCHED_ATTR_SIZE_VER1 && has_uclamp {
            buf[0..4].copy_from_slice(&SCHED_ATTR_SIZE_VER1.to_le_bytes());
            return Err(E2BIG);
        }

        let written_size = if size >= SCHED_ATTR_SIZE_VER1 {
            SCHED_ATTR_SIZE_VER1
        } else {
            SCHED_ATTR_SIZE_VER0
        };

        let mut sched_flags = 0u64;
        if self.reset_on_fork {
            sched_flags |= u64::from(SCHED_FLAG_RESET_ON_FORK);
        }

        let attr = sched_attr {
            size: written_size,
            sched_policy: self.policy,
            sched_flags,
            sched_nice: self.nice,
            sched_priority: self.priority as u32,
            sched_runtime: 0,
            sched_deadline: 0,
            sched_period: 0,
            sched_util_min: self.util_min,
            sched_util_max: self.util_max,
        };

        buf[..size as usize].fill(0);
        encode_sched_attr(&attr, &mut buf[..written_size as usize]);
        Ok(written_size as usize)
    }

    /// Sets this thread's nice value (clamped to `-20..=19`).
    ///
    /// Lowering the nice value (raising priority) requires `cap_sys_nice`,
    /// otherwise returns `EACCES` per `setpriority(2)`.
    pub fn set_nice(&mut self, nice: i32, cap_sys_nice: bool) -> Result<(), i64> {
        let clamped = nice.clamp(MIN_NICE, MAX_NICE);
        if clamped < self.nice && !cap_sys_nice {
            return Err(EACCES);
        }
        self.nice = clamped;
        Ok(())
    }

    /// Returns Linux's raw `getpriority(2)` return value: `20 - nice` (`1..=40`).
    pub fn raw_priority(&self) -> i32 {
        20 - self.nice
    }

    /// Sets this thread's I/O priority (`ioprio_set(2)`).
    pub fn set_ioprio(&mut self, ioprio: u32, cap_sys_admin: bool) -> Result<(), i64> {
        let class = ioprio_class(ioprio);
        let data = ioprio_data(ioprio);
        match class {
            IOPRIO_CLASS_NONE => {
                if data != 0 {
                    return Err(EINVAL);
                }
                self.raw_ioprio = 0;
            }
            IOPRIO_CLASS_RT => {
                if !cap_sys_admin {
                    return Err(EPERM);
                }
                if data >= IOPRIO_NR_LEVELS {
                    return Err(EINVAL);
                }
                self.raw_ioprio = ioprio_value(IOPRIO_CLASS_RT, data);
            }
            IOPRIO_CLASS_BE => {
                if data >= IOPRIO_NR_LEVELS {
                    return Err(EINVAL);
                }
                self.raw_ioprio = ioprio_value(IOPRIO_CLASS_BE, data);
            }
            IOPRIO_CLASS_IDLE => {
                if data != 0 {
                    return Err(EINVAL);
                }
                self.raw_ioprio = ioprio_value(IOPRIO_CLASS_IDLE, 0);
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    /// Returns the raw stored `ioprio` (`0` when unset / `IOPRIO_CLASS_NONE`).
    pub fn raw_ioprio(&self) -> u32 {
        self.raw_ioprio
    }

    /// Returns the effective I/O priority, defaulting from `policy`/`nice`
    /// when no explicit I/O priority has been set (`IOPRIO_CLASS_NONE`).
    pub fn effective_ioprio(&self) -> u32 {
        if ioprio_class(self.raw_ioprio) == IOPRIO_CLASS_NONE {
            default_ioprio_for(self.policy, self.nice)
        } else {
            self.raw_ioprio
        }
    }

    /// Clones scheduling state for a child created by `fork(2)`, applying
    /// `SCHED_RESET_ON_FORK` when set:
    /// - `SCHED_FIFO`/`SCHED_RR` resets to `SCHED_OTHER` with priority `0`.
    /// - Negative nice values reset to `0`.
    /// - `reset_on_fork` itself is cleared in the child.
    pub fn fork_clone(&self) -> Self {
        let mut child = self.clone();
        if self.reset_on_fork {
            if is_rt_policy(child.policy) {
                child.policy = SCHED_OTHER;
                child.priority = 0;
            }
            if child.nice < 0 {
                child.nice = 0;
            }
            child.reset_on_fork = false;
        }
        child
    }
}

/// Implements Linux `getpriority(which, who)` across all threads resolved by
/// `lookup`.
///
/// Returns the highest priority (lowest nice value, hence largest `20 - nice`
/// value in `1..=40`) among matching threads, `EINVAL` for an invalid `which`,
/// or `ESRCH` if `lookup` yields no threads.
pub fn getpriority<'a, F>(which: u32, who: u32, lookup: F) -> Result<i32, i64>
where
    F: FnOnce(u32, u32) -> Vec<&'a SchedAttrs>,
{
    if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
        return Err(EINVAL);
    }
    let targets = lookup(which, who);
    if targets.is_empty() {
        return Err(ESRCH);
    }
    // Highest priority = lowest nice = largest (20 - nice).
    Ok(targets
        .into_iter()
        .map(SchedAttrs::raw_priority)
        .max()
        .unwrap())
}

/// Resolves the thread named by `sched_getscheduler(2)` and friends: `pid` is
/// a thread id, `0` the caller.
///
/// Follows Linux's `find_process_by_pid` users in `kernel/sched/syscalls.c`:
/// a negative `pid` is `EINVAL`, and a thread `lookup` does not find is
/// `ESRCH`.
pub fn sched_target<'a, F>(pid: i32, lookup: F) -> Result<&'a SchedAttrs, i64>
where
    F: FnOnce(i32) -> Option<&'a SchedAttrs>,
{
    if pid < 0 {
        return Err(EINVAL);
    }
    lookup(pid).ok_or(ESRCH)
}

/// Implements Linux `sched_getparam(pid, param)`, returning the
/// `sched_priority` to store in `*param`: `0` for `SCHED_OTHER`.
///
/// As in `kernel/sched/syscalls.c`, a null `param` or a negative `pid` is
/// `EINVAL` before the thread is looked up, and a missing thread is `ESRCH`.
pub fn sched_getparam<'a, F>(pid: i32, param_is_null: bool, lookup: F) -> Result<i32, i64>
where
    F: FnOnce(i32) -> Option<&'a SchedAttrs>,
{
    if param_is_null {
        return Err(EINVAL);
    }
    Ok(sched_target(pid, lookup)?.get_param())
}

/// Implements Linux `setpriority(which, who, nice)` across all threads resolved
/// by `lookup`.
///
/// Clamps `nice` to `-20..=19`. Returns `EINVAL` for an invalid `which`,
/// `ESRCH` if `lookup` yields no threads, or `EACCES` if any target would have
/// its nice lowered without `cap_sys_nice`.
pub fn setpriority<'a, F>(
    which: u32,
    who: u32,
    nice: i32,
    cap_sys_nice: bool,
    lookup: F,
) -> Result<(), i64>
where
    F: FnOnce(u32, u32) -> Vec<&'a mut SchedAttrs>,
{
    if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
        return Err(EINVAL);
    }
    let mut targets = lookup(which, who);
    if targets.is_empty() {
        return Err(ESRCH);
    }
    let clamped = nice.clamp(MIN_NICE, MAX_NICE);
    if !cap_sys_nice && targets.iter().any(|t| clamped < t.nice) {
        return Err(EACCES);
    }
    for t in &mut targets {
        t.nice = clamped;
    }
    Ok(())
}

/// Implements Linux `ioprio_get(which, who)` across all threads resolved by
/// `lookup`.
///
/// Returns the highest effective I/O priority among matching threads (with
/// unset threads deriving their default from `policy`/`nice`), `EINVAL` for an
/// invalid `which`, or `ESRCH` if `lookup` yields no threads.
pub fn ioprio_get<'a, F>(which: u32, who: u32, lookup: F) -> Result<u32, i64>
where
    F: FnOnce(u32, u32) -> Vec<&'a SchedAttrs>,
{
    if !matches!(
        which,
        IOPRIO_WHO_PROCESS | IOPRIO_WHO_PGRP | IOPRIO_WHO_USER
    ) {
        return Err(EINVAL);
    }
    let targets = lookup(which, who);
    if targets.is_empty() {
        return Err(ESRCH);
    }
    let mut best = targets[0].effective_ioprio();
    for t in &targets[1..] {
        best = ioprio_best(best, t.effective_ioprio());
    }
    Ok(best)
}

/// Implements Linux `ioprio_set(which, who, ioprio)` across all threads
/// resolved by `lookup`.
pub fn ioprio_set<'a, F>(
    which: u32,
    who: u32,
    ioprio: u32,
    cap_sys_admin: bool,
    lookup: F,
) -> Result<(), i64>
where
    F: FnOnce(u32, u32) -> Vec<&'a mut SchedAttrs>,
{
    if !matches!(
        which,
        IOPRIO_WHO_PROCESS | IOPRIO_WHO_PGRP | IOPRIO_WHO_USER
    ) {
        return Err(EINVAL);
    }
    let mut targets = lookup(which, who);
    if targets.is_empty() {
        return Err(ESRCH);
    }
    // Validate on a scratch check before mutating so failures are atomic.
    let mut probe = targets[0].clone();
    probe.set_ioprio(ioprio, cap_sys_admin)?;
    for t in &mut targets {
        t.set_ioprio(ioprio, cap_sys_admin)?;
    }
    Ok(())
}

fn decode_sched_attr(raw: &[u8], size: u32) -> sched_attr {
    let sched_policy = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let sched_flags = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let sched_nice = i32::from_le_bytes(raw[16..20].try_into().unwrap());
    let sched_priority = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let sched_runtime = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let sched_deadline = u64::from_le_bytes(raw[32..40].try_into().unwrap());
    let sched_period = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    let (sched_util_min, sched_util_max) = if size >= SCHED_ATTR_SIZE_VER1 {
        (
            u32::from_le_bytes(raw[48..52].try_into().unwrap()),
            u32::from_le_bytes(raw[52..56].try_into().unwrap()),
        )
    } else {
        (0, 0)
    };
    sched_attr {
        size,
        sched_policy,
        sched_flags,
        sched_nice,
        sched_priority,
        sched_runtime,
        sched_deadline,
        sched_period,
        sched_util_min,
        sched_util_max,
    }
}

fn encode_sched_attr(attr: &sched_attr, dst: &mut [u8]) {
    dst[0..4].copy_from_slice(&attr.size.to_le_bytes());
    dst[4..8].copy_from_slice(&attr.sched_policy.to_le_bytes());
    dst[8..16].copy_from_slice(&attr.sched_flags.to_le_bytes());
    dst[16..20].copy_from_slice(&attr.sched_nice.to_le_bytes());
    dst[20..24].copy_from_slice(&attr.sched_priority.to_le_bytes());
    dst[24..32].copy_from_slice(&attr.sched_runtime.to_le_bytes());
    dst[32..40].copy_from_slice(&attr.sched_deadline.to_le_bytes());
    dst[40..48].copy_from_slice(&attr.sched_period.to_le_bytes());
    if dst.len() >= SCHED_ATTR_SIZE_VER1 as usize {
        dst[48..52].copy_from_slice(&attr.sched_util_min.to_le_bytes());
        dst[52..56].copy_from_slice(&attr.sched_util_max.to_le_bytes());
    }
}

/// Helper for callers and tests to serialize a [`sched_attr`] into a 56-byte
/// buffer.
pub fn sched_attr_to_bytes(attr: &sched_attr) -> [u8; SCHED_ATTR_SIZE_VER1 as usize] {
    let mut buf = [0u8; SCHED_ATTR_SIZE_VER1 as usize];
    encode_sched_attr(attr, &mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cred::CAP_MKNOD;
    use anzu_abi::uapi::IOPRIO_BE_NORM;

    #[test]
    fn rlimits_defaults_rules_and_fork_clone() {
        let mut r = Rlimits::android_defaults();

        // Android defaults: NOFILE = 32768 (fdtable::DEFAULT_LIMIT), STACK = 8 MiB.
        let nofile = r.get(RLIMIT_NOFILE).unwrap();
        assert_eq!(nofile.rlim_cur, DEFAULT_NOFILE_LIMIT as u64);
        assert_eq!(nofile.rlim_max, DEFAULT_NOFILE_LIMIT as u64);
        let stack = r.get(RLIMIT_STACK).unwrap();
        assert_eq!(stack.rlim_cur, 8 * 1024 * 1024);
        assert_eq!(stack.rlim_max, RLIM_INFINITY);

        // Out-of-range resource -> EINVAL.
        assert_eq!(r.get(RLIM_NLIMITS as u32).unwrap_err(), EINVAL);
        assert_eq!(
            r.prlimit64(RLIM_NLIMITS as u32, None, true).unwrap_err(),
            EINVAL
        );

        // soft > hard -> EINVAL.
        assert_eq!(
            r.prlimit64(
                RLIMIT_NOFILE,
                Some(rlimit64 {
                    rlim_cur: 4096,
                    rlim_max: 2048,
                }),
                true,
            )
            .unwrap_err(),
            EINVAL
        );

        // Unprivileged lowering soft & hard succeeds and returns previous values.
        let prev = r
            .prlimit64(
                RLIMIT_NOFILE,
                Some(rlimit64 {
                    rlim_cur: 1024,
                    rlim_max: 4096,
                }),
                false,
            )
            .unwrap();
        assert_eq!(prev.rlim_cur, 32768);
        assert_eq!(prev.rlim_max, 32768);

        // Raising soft up to hard without CAP_SYS_RESOURCE succeeds.
        let prev2 = r
            .prlimit64(
                RLIMIT_NOFILE,
                Some(rlimit64 {
                    rlim_cur: 4096,
                    rlim_max: 4096,
                }),
                false,
            )
            .unwrap();
        assert_eq!(prev2.rlim_cur, 1024);

        // Raising hard without CAP_SYS_RESOURCE -> EPERM.
        assert_eq!(
            r.prlimit64(
                RLIMIT_NOFILE,
                Some(rlimit64 {
                    rlim_cur: 4096,
                    rlim_max: 8192,
                }),
                false,
            )
            .unwrap_err(),
            EPERM
        );

        // Raising hard WITH CAP_SYS_RESOURCE succeeds (including RLIM_INFINITY).
        r.prlimit64(
            RLIMIT_NOFILE,
            Some(rlimit64 {
                rlim_cur: 8192,
                rlim_max: RLIM_INFINITY,
            }),
            true,
        )
        .unwrap();
        let cur = r.get(RLIMIT_NOFILE).unwrap();
        assert_eq!(cur.rlim_cur, 8192);
        assert_eq!(cur.rlim_max, RLIM_INFINITY);

        // Fork clones independently.
        let mut child = r.fork_clone();
        child
            .prlimit64(
                RLIMIT_NOFILE,
                Some(rlimit64 {
                    rlim_cur: 512,
                    rlim_max: 512,
                }),
                false,
            )
            .unwrap();
        assert_eq!(child.get(RLIMIT_NOFILE).unwrap().rlim_cur, 512);
        assert_eq!(r.get(RLIMIT_NOFILE).unwrap().rlim_cur, 8192);
    }

    #[test]
    fn prctl_decoder_and_every_option_including_truncation_and_unknown_einval() {
        // Unknown options return EINVAL, never 0. Only the low 32 bits of the
        // option select it, as with Linux's int option; the trailing
        // arguments keep all 64 bits.
        assert_eq!(decode_prctl([0xdead, 0, 0, 0, 0, 0]), Err(EINVAL));
        assert_eq!(decode_prctl([u64::MAX, 0, 0, 0, 0, 0]), Err(EINVAL));
        assert_eq!(
            decode_prctl([(1 << 32) | 0xdead, 0, 0, 0, 0, 0]),
            Err(EINVAL)
        );

        // Decode known options and argument validation.
        assert_eq!(
            decode_prctl([u64::from(PR_SET_NAME), 0x1000, 0, 0, 0, 0]),
            Ok(PrctlRequest::SetName { name_ptr: 0x1000 })
        );
        assert_eq!(
            decode_prctl([(1 << 32) | u64::from(PR_SET_NAME), 0x1000, 0, 0, 0, 0]),
            Ok(PrctlRequest::SetName { name_ptr: 0x1000 })
        );
        assert_eq!(
            decode_prctl([u64::from(PR_SET_NO_NEW_PRIVS), 0, 0, 0, 0, 0]),
            Err(EINVAL)
        );
        assert_eq!(
            decode_prctl([u64::from(PR_SET_NO_NEW_PRIVS), 1, 1, 0, 0, 0]),
            Err(EINVAL)
        );
        assert_eq!(
            decode_prctl([u64::from(PR_SET_NO_NEW_PRIVS), 1, 0, 0, 0, 0]),
            Ok(PrctlRequest::SetNoNewPrivs)
        );
        assert_eq!(
            decode_prctl([u64::from(PR_GET_NO_NEW_PRIVS), 1, 0, 0, 0, 0]),
            Err(EINVAL)
        );
        assert_eq!(
            decode_prctl([
                u64::from(PR_SET_VMA),
                u64::from(PR_SET_VMA_ANON_NAME),
                0x20000,
                0x4000,
                0x30000,
                0,
            ]),
            Ok(PrctlRequest::SetVma(SetVmaRequest::AnonName {
                start: 0x20000,
                len: 0x4000,
                name_ptr: 0x30000,
            }))
        );
        assert_eq!(
            decode_prctl([u64::from(PR_SET_VMA), 99, 0, 0, 0, 0]),
            Err(EINVAL)
        );

        let mut proc_attrs = ProcessAttrs::new();
        let mut thread_attrs = ThreadAttrs::new(4).unwrap();
        let mut creds = Creds::new(0, 0);

        // PR_SET_NAME / PR_GET_NAME: truncates to 15 bytes + NUL.
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetName(b"very-long-android-thread-name"),
        )
        .unwrap();
        let PrctlReply::Name(buf) = apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::GetName,
        )
        .unwrap() else {
            panic!("expected Name");
        };
        assert_eq!(&buf[..15], b"very-long-andro");
        assert_eq!(buf[15], 0);
        assert_eq!(thread_attrs.name_bytes(), b"very-long-andro");

        // PR_SET_DUMPABLE / PR_GET_DUMPABLE.
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetDumpable,
            ),
            Ok(PrctlReply::Value(1))
        );
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::SetDumpable(2),
            ),
            Err(EINVAL)
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetDumpable(0),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetDumpable,
            ),
            Ok(PrctlReply::Value(0))
        );

        // PR_SET_PDEATHSIG / PR_GET_PDEATHSIG.
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::SetPdeathsig(65),
            ),
            Err(EINVAL)
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetPdeathsig(9),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetPdeathsig,
            ),
            Ok(PrctlReply::Pdeathsig(9))
        );

        // PR_SET_TIMERSLACK / PR_GET_TIMERSLACK (0 resets to default).
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetTimerslack,
            ),
            Ok(PrctlReply::Value(DEFAULT_TIMERSLACK_NS as i64))
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetTimerslack(123_456),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetTimerslack,
            ),
            Ok(PrctlReply::Value(123_456))
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetTimerslack(0),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetTimerslack,
            ),
            Ok(PrctlReply::Value(DEFAULT_TIMERSLACK_NS as i64))
        );

        // PR_SET_KEEPCAPS / PR_GET_KEEPCAPS.
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::SetKeepcaps(2),
            ),
            Err(EINVAL)
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetKeepcaps(1),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetKeepcaps,
            ),
            Ok(PrctlReply::Value(1))
        );

        // PR_CAPBSET_READ / PR_CAPBSET_DROP.
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::CapbsetRead(u64::from(CAP_MKNOD)),
            ),
            Ok(PrctlReply::Value(1))
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::CapbsetDrop(u64::from(CAP_MKNOD)),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::CapbsetRead(u64::from(CAP_MKNOD)),
            ),
            Ok(PrctlReply::Value(0))
        );
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::CapbsetRead(u64::from(CAP_LAST_CAP + 1)),
            ),
            Err(EINVAL)
        );

        // PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER.
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            true,
            PrctlOp::SetChildSubreaper(7),
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                true,
                PrctlOp::GetChildSubreaper,
            ),
            Ok(PrctlReply::ChildSubreaper(1))
        );

        // PR_GET_SECCOMP / PR_SET_SECCOMP (requires no_new_privs or CAP_SYS_ADMIN for filter).
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                false,
                PrctlOp::GetSeccomp,
            ),
            Ok(PrctlReply::Value(0))
        );
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                false,
                PrctlOp::SetSeccomp {
                    mode: u64::from(SECCOMP_MODE_FILTER),
                    filter_ptr: 0x4000,
                },
            ),
            Err(EACCES)
        );
        // Set one-way no_new_privs, then SECCOMP_MODE_FILTER succeeds without CAP_SYS_ADMIN.
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            false,
            PrctlOp::SetNoNewPrivs,
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                false,
                PrctlOp::GetNoNewPrivs,
            ),
            Ok(PrctlReply::Value(1))
        );
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            false,
            PrctlOp::SetSeccomp {
                mode: u64::from(SECCOMP_MODE_FILTER),
                filter_ptr: 0x4000,
            },
        )
        .unwrap();
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                false,
                PrctlOp::GetSeccomp,
            ),
            Ok(PrctlReply::Value(i64::from(SECCOMP_MODE_FILTER)))
        );
        assert_eq!(thread_attrs.seccomp_filter_count, 1);

        // PR_SET_VMA passes through as a typed request.
        let vma_req = SetVmaRequest::AnonName {
            start: 0x10000,
            len: 0x4000,
            name_ptr: 0x50000,
        };
        assert_eq!(
            apply_prctl(
                &mut proc_attrs,
                &mut thread_attrs,
                &mut creds,
                false,
                PrctlOp::SetVma(vma_req),
            ),
            Ok(PrctlReply::SetVma(vma_req))
        );

        // Fork inheritance rules: pdeathsig and child_subreaper clear; no_new_privs,
        // seccomp, comm, and timerslack (becoming child's default) carry over.
        apply_prctl(
            &mut proc_attrs,
            &mut thread_attrs,
            &mut creds,
            false,
            PrctlOp::SetTimerslack(77_777),
        )
        .unwrap();
        let child_proc = proc_attrs.fork_clone();
        let child_thread = thread_attrs.fork_clone();
        assert!(!child_proc.child_subreaper);
        assert_eq!(child_proc.dumpable, 0);
        assert_eq!(child_thread.pdeathsig, 0);
        assert!(child_thread.no_new_privs);
        assert_eq!(child_thread.seccomp_mode, SECCOMP_MODE_FILTER);
        assert_eq!(child_thread.name_bytes(), b"very-long-andro");
        assert_eq!(child_thread.timerslack_ns, 77_777);
        assert_eq!(child_thread.default_timerslack_ns, 77_777);
    }

    fn cpu_prctl(hwcap: u64, enabled: u64, args: [u64; 6]) -> Result<i64, i64> {
        let req = decode_cpu_prctl(args).expect("an arm64 CPU option")?;
        assert_eq!(decode_prctl(args), Ok(PrctlRequest::Cpu(req)));
        apply_cpu_prctl(hwcap, enabled, req)
    }

    const NO_PAUTH: u64 = 0;
    const PAUTH: u64 = HWCAP_PACA | HWCAP_PACG;
    const ALL_KEYS: u64 = PAC_ENABLED_KEYS_MASK;

    #[test]
    fn cpu_prctl_decodes_only_arm64_cpu_options() {
        assert_eq!(
            decode_cpu_prctl([u64::from(PR_SET_NAME), 0, 0, 0, 0, 0]),
            None
        );
        // Linux's prctl takes the option as int: upper bits are ignored,
        // while the trailing arguments keep all 64 bits.
        assert_eq!(
            decode_cpu_prctl([(1 << 32) | u64::from(PR_SVE_GET_VL), 0, 0, 0, 0, 0]),
            Some(Ok(CpuPrctl::SveGetVl))
        );
        assert_eq!(
            decode_cpu_prctl([
                (1 << 32) | u64::from(PR_PAC_GET_ENABLED_KEYS),
                0,
                0,
                0,
                0,
                0
            ]),
            Some(Ok(CpuPrctl::PacGetEnabledKeys))
        );
        assert_eq!(
            decode_cpu_prctl([
                (1 << 32) | u64::from(PR_PAC_GET_ENABLED_KEYS),
                1 << 32,
                0,
                0,
                0,
                0
            ]),
            Some(Err(EINVAL))
        );
        assert_eq!(
            decode_cpu_prctl([u64::from(PR_SVE_SET_VL), 16, 1, 1, 1, 1]),
            Some(Ok(CpuPrctl::SveSetVl(16)))
        );
        assert_eq!(
            decode_cpu_prctl([u64::from(PR_PAC_SET_ENABLED_KEYS), 3, 1, 0, 0, 7]),
            Some(Ok(CpuPrctl::PacSetEnabledKeys {
                keys: 3,
                enabled: 1
            }))
        );
    }

    #[test]
    fn cpu_prctl_sve_and_sme_are_einval_with_or_without_pauth() {
        // The CPU model never advertises them.
        assert_ne!(
            crate::cpu::NEVER_ADVERTISED_HWCAP & anzu_abi::auxv::HWCAP_SVE,
            0
        );
        assert_ne!(
            crate::cpu::NEVER_ADVERTISED_HWCAP2 & anzu_abi::auxv::HWCAP2_SME,
            0
        );
        for hwcap in [NO_PAUTH, PAUTH] {
            for args in [
                [u64::from(PR_SVE_SET_VL), 16, 0, 0, 0, 0],
                [u64::from(PR_SVE_GET_VL), 0, 0, 0, 0, 0],
                [u64::from(PR_SME_SET_VL), 16, 0, 0, 0, 0],
                [u64::from(PR_SME_GET_VL), 0, 0, 0, 0, 0],
            ] {
                assert_eq!(cpu_prctl(hwcap, ALL_KEYS, args), Err(EINVAL), "{args:?}");
            }
        }
    }

    #[test]
    fn cpu_prctl_pauth_options_are_einval_without_pauth() {
        for args in [
            [u64::from(PR_PAC_RESET_KEYS), 0, 0, 0, 0, 0],
            [u64::from(PR_PAC_RESET_KEYS), 1, 0, 0, 0, 0],
            [u64::from(PR_PAC_SET_ENABLED_KEYS), 0, 0, 0, 0, 0],
            [
                u64::from(PR_PAC_SET_ENABLED_KEYS),
                ALL_KEYS,
                ALL_KEYS,
                0,
                0,
                0,
            ],
            [u64::from(PR_PAC_GET_ENABLED_KEYS), 0, 0, 0, 0, 0],
        ] {
            assert_eq!(cpu_prctl(NO_PAUTH, 0, args), Err(EINVAL), "{args:?}");
        }
    }

    #[test]
    fn cpu_prctl_pauth_get_enabled_keys_reports_the_keys_that_are_on() {
        let get = [u64::from(PR_PAC_GET_ENABLED_KEYS), 0, 0, 0, 0, 0];
        assert_eq!(cpu_prctl(PAUTH, GUEST_PAC_ENABLED_KEYS, get), Ok(0));
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, get), Ok(15));
        assert_eq!(cpu_prctl(HWCAP_PACA, 5, get), Ok(5));
        // Generic authentication alone does not provide the address keys.
        assert_eq!(cpu_prctl(HWCAP_PACG, ALL_KEYS, get), Err(EINVAL));
        // Each unused argument must be zero.
        for i in 1..5 {
            let mut args = get;
            args[i] = 1;
            assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, args), Err(EINVAL), "{args:?}");
        }
    }

    #[test]
    fn cpu_prctl_pac_get_enabled_keys_ignores_option_upper_bits() {
        let plain = [u64::from(PR_PAC_GET_ENABLED_KEYS), 0, 0, 0, 0, 0];
        let high = [
            (1 << 32) | u64::from(PR_PAC_GET_ENABLED_KEYS),
            0,
            0,
            0,
            0,
            0,
        ];
        let top = [
            (1 << 63) | u64::from(PR_PAC_GET_ENABLED_KEYS),
            0,
            0,
            0,
            0,
            0,
        ];
        // On a PACA model, a raw syscall with upper option bits set returns
        // the same enabled-key mask as the plain option: Linux's prctl takes
        // option as int, so the kernel keeps the low 32 bits.
        for (enabled, mask) in [(GUEST_PAC_ENABLED_KEYS, 0), (ALL_KEYS, 15), (5, 5)] {
            assert_eq!(cpu_prctl(HWCAP_PACA, enabled, plain), Ok(mask));
            assert_eq!(cpu_prctl(HWCAP_PACA, enabled, high), Ok(mask));
            assert_eq!(cpu_prctl(HWCAP_PACA, enabled, top), Ok(mask));
        }
        // Without PACA every form is EINVAL.
        assert_eq!(cpu_prctl(NO_PAUTH, 0, high), Err(EINVAL));
        // Trailing arguments keep all 64 bits: a high bit in arg2 is nonzero.
        assert_eq!(
            cpu_prctl(
                HWCAP_PACA,
                ALL_KEYS,
                [
                    (1 << 32) | u64::from(PR_PAC_GET_ENABLED_KEYS),
                    1 << 32,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            Err(EINVAL)
        );
        // The set path masks the option before matching too.
        assert_eq!(
            cpu_prctl(
                HWCAP_PACA,
                ALL_KEYS,
                [
                    (1 << 32) | u64::from(PR_PAC_SET_ENABLED_KEYS),
                    0,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            Ok(0)
        );
    }

    #[test]
    fn cpu_prctl_pauth_set_enabled_keys_only_keeps_keys_as_they_are() {
        let set =
            |keys: u64, enabled: u64| [u64::from(PR_PAC_SET_ENABLED_KEYS), keys, enabled, 0, 0, 0];
        // Requests that change nothing succeed.
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(0, 0)), Ok(0));
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(ALL_KEYS, ALL_KEYS)), Ok(0));
        assert_eq!(cpu_prctl(PAUTH, 0, set(ALL_KEYS, 0)), Ok(0));
        assert_eq!(cpu_prctl(HWCAP_PACA, 3, set(6, 2)), Ok(0));
        // Departure: turning a key off or on is the host's, so EINVAL.
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(1, 0)), Err(EINVAL));
        assert_eq!(cpu_prctl(PAUTH, 0, set(1, 1)), Err(EINVAL));
        // Invalid arguments: the GA key or an unknown key, enabled keys
        // outside keys, and non-zero unused arguments.
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(16, 0)), Err(EINVAL));
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(1 << 5, 0)), Err(EINVAL));
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, set(1, 3)), Err(EINVAL));
        let mut args = set(0, 0);
        args[3] = 1;
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, args), Err(EINVAL));
        args = set(0, 0);
        args[4] = 1;
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, args), Err(EINVAL));
        // The sixth argument is not checked, as on Linux.
        args = set(0, 0);
        args[5] = 1;
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, args), Ok(0));
        // Address authentication is required, generic alone is not enough.
        assert_eq!(cpu_prctl(HWCAP_PACG, ALL_KEYS, set(0, 0)), Err(EINVAL));
    }

    #[test]
    fn cpu_prctl_pauth_reset_keys_is_einval() {
        let reset = |keys: u64| [u64::from(PR_PAC_RESET_KEYS), keys, 0, 0, 0, 0];
        // Departure: Linux resets valid keys and returns 0, but the host
        // owns them.
        for keys in [0, 1, ALL_KEYS, PAC_KEYS_MASK] {
            assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, reset(keys)), Err(EINVAL));
        }
        // Invalid on Linux too: unknown key bits, keys the CPU lacks, and
        // non-zero unused arguments.
        assert_eq!(cpu_prctl(PAUTH, ALL_KEYS, reset(1 << 5)), Err(EINVAL));
        assert_eq!(cpu_prctl(HWCAP_PACA, ALL_KEYS, reset(16)), Err(EINVAL));
        assert_eq!(cpu_prctl(HWCAP_PACG, ALL_KEYS, reset(1)), Err(EINVAL));
        for i in 2..5 {
            let mut args = reset(1);
            args[i] = 1;
            assert_eq!(decode_cpu_prctl(args), Some(Err(EINVAL)), "{args:?}");
        }
    }

    #[test]
    fn scheduling_range_checks_sched_attr_sizes_and_affinity() {
        assert_eq!(sched_get_priority_min(SCHED_OTHER), Ok(0));
        assert_eq!(sched_get_priority_max(SCHED_OTHER), Ok(0));
        assert_eq!(sched_get_priority_min(SCHED_FIFO), Ok(1));
        assert_eq!(sched_get_priority_max(SCHED_RR), Ok(99));
        assert_eq!(sched_get_priority_min(999), Err(EINVAL));

        let mut s = SchedAttrs::new(8).unwrap();

        // Priority range checks.
        assert_eq!(s.set_scheduler(SCHED_OTHER, 1, true), Err(EINVAL));
        assert_eq!(s.set_scheduler(SCHED_BATCH, -1, true), Err(EINVAL));
        assert_eq!(s.set_scheduler(SCHED_IDLE, 1, true), Err(EINVAL));
        assert_eq!(s.set_scheduler(SCHED_FIFO, 0, true), Err(EINVAL));
        assert_eq!(s.set_scheduler(SCHED_RR, 100, true), Err(EINVAL));

        // Unprivileged RT rejected with EPERM; privileged succeeds.
        assert_eq!(s.set_scheduler(SCHED_FIFO, 50, false), Err(EPERM));
        let prev = s
            .set_scheduler(SCHED_RR | SCHED_RESET_ON_FORK, 42, true)
            .unwrap();
        assert_eq!(prev, SCHED_OTHER);
        assert_eq!(s.get_scheduler(), SCHED_RR | SCHED_RESET_ON_FORK);
        assert_eq!(s.get_param(), 42);

        // sched_getattr with size < VER0 -> EINVAL; VER0 (48) and VER1 (56) succeed.
        let mut small = [0u8; 32];
        assert_eq!(s.get_attr(&mut small, 32, 0), Err(EINVAL));
        let mut v0 = [0u8; 48];
        assert_eq!(s.get_attr(&mut v0, 48, 0), Ok(48));
        assert_eq!(u32::from_le_bytes(v0[0..4].try_into().unwrap()), 48);
        assert_eq!(u32::from_le_bytes(v0[4..8].try_into().unwrap()), SCHED_RR);
        assert_eq!(u32::from_le_bytes(v0[20..24].try_into().unwrap()), 42);

        // sched_setattr with oversized struct having non-zero trailing byte -> E2BIG.
        let mut big = [0u8; 64];
        big[0..4].copy_from_slice(&64u32.to_le_bytes());
        big[4..8].copy_from_slice(&SCHED_OTHER.to_le_bytes());
        big[60] = 1;
        assert_eq!(s.set_attr(&big, 0, true), Err(E2BIG));
        // Zeroing trailing bytes lets Linux accept oversized structs.
        big[60] = 0;
        s.set_attr(&big, 0, true).unwrap();
        assert_eq!(s.policy, SCHED_OTHER);

        // Setting uclamp fields (VER1) makes a VER0 (48-byte) sched_getattr return E2BIG
        // with VER1 (56) written into buf[0..4].
        let uclamp_attr = sched_attr {
            size: SCHED_ATTR_SIZE_VER1,
            sched_policy: SCHED_OTHER,
            sched_flags: u64::from(SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX),
            sched_nice: 5,
            sched_priority: 0,
            sched_runtime: 0,
            sched_deadline: 0,
            sched_period: 0,
            sched_util_min: 128,
            sched_util_max: 512,
        };
        let bytes = sched_attr_to_bytes(&uclamp_attr);
        s.set_attr(&bytes, 0, true).unwrap();
        assert_eq!(s.get_attr(&mut v0, 48, 0), Err(E2BIG));
        assert_eq!(
            u32::from_le_bytes(v0[0..4].try_into().unwrap()),
            SCHED_ATTR_SIZE_VER1
        );
        let mut v1 = [0u8; 56];
        assert_eq!(s.get_attr(&mut v1, 56, 0), Ok(56));
        assert_eq!(u32::from_le_bytes(v1[48..52].try_into().unwrap()), 128);
        assert_eq!(u32::from_le_bytes(v1[52..56].try_into().unwrap()), 512);

        // CPU affinity for 8 CPUs (and >64 CPUs multi-word check).
        let mut mask_buf = [0u8; 8];
        assert_eq!(s.affinity.get_bytes(&mut mask_buf), Ok(8));
        assert_eq!(u64::from_le_bytes(mask_buf), 0xff);
        // Selecting only offline CPUs (>= 8) -> EINVAL.
        assert_eq!(s.affinity.set_bytes(&0x0100u64.to_le_bytes()), Err(EINVAL));
        // Selecting CPU 2 and 5 succeeds; bits above cpu_count are masked out.
        s.affinity.set_bytes(&0x0124u64.to_le_bytes()).unwrap();
        assert!(s.affinity.is_set(2));
        assert!(s.affinity.is_set(5));
        assert!(!s.affinity.is_set(0));
        assert!(!s.affinity.is_set(8));

        let big_mask = CpuMask::all(70).unwrap();
        assert_eq!(big_mask.byte_len(), 16);
        assert!(big_mask.is_set(69));
        assert!(!big_mask.is_set(70));
    }

    #[test]
    fn scheduling_queries_of_an_ordinary_thread() {
        // A live SCHED_OTHER thread at nice 0, thread id 7.
        let t = SchedAttrs::new(4).unwrap();
        let find = |tid: i32| (tid == 0 || tid == 7).then_some(&t);

        // getpriority(2): the raw system call returns 20 - nice.
        let threads = |_: u32, who: u32| find(who as i32).into_iter().collect::<Vec<_>>();
        assert_eq!(getpriority(PRIO_PROCESS, 0, threads), Ok(20));
        assert_eq!(getpriority(PRIO_PROCESS, 7, threads), Ok(20));
        assert_eq!(getpriority(PRIO_PROCESS, 8, threads), Err(ESRCH));

        // sched_getparam(2): succeeds with priority 0 for SCHED_OTHER.
        assert_eq!(sched_getparam(0, false, find), Ok(0));
        assert_eq!(sched_getparam(7, false, find), Ok(0));
        assert_eq!(sched_getparam(8, false, find), Err(ESRCH));
        assert_eq!(sched_getparam(-1, false, find), Err(EINVAL));
        // A null param is EINVAL even for a missing thread.
        assert_eq!(sched_getparam(8, true, find), Err(EINVAL));

        // sched_getscheduler(2) resolves its thread the same way.
        assert_eq!(
            sched_target(7, find).map(SchedAttrs::get_scheduler),
            Ok(SCHED_OTHER)
        );
        assert_eq!(sched_target(8, find), Err(ESRCH));
        assert_eq!(sched_target(-1, find), Err(EINVAL));
    }

    #[test]
    fn nice_ioprio_defaults_and_sched_reset_on_fork() {
        let mut t1 = SchedAttrs::new(4).unwrap();
        let mut t2 = SchedAttrs::new(4).unwrap();

        // Default nice = 0 -> raw getpriority = 20, default ioprio = BE/4 (IOPRIO_BE_NORM).
        assert_eq!(t1.raw_priority(), 20);
        assert_eq!(
            t1.effective_ioprio(),
            ioprio_value(IOPRIO_CLASS_BE, IOPRIO_BE_NORM)
        );

        // setpriority clamps to -20..=19 and checks cap_sys_nice when lowering nice.
        assert_eq!(
            setpriority(PRIO_PROCESS, 1, -5, false, |_, _| vec![&mut t1]),
            Err(EACCES)
        );
        setpriority(PRIO_PROCESS, 1, -50, true, |_, _| vec![&mut t1]).unwrap();
        assert_eq!(t1.nice, MIN_NICE);
        assert_eq!(
            getpriority(PRIO_PROCESS, 1, |_, _| vec![&t1]),
            Ok(40) // 20 - (-20)
        );
        // Default ioprio tracks nice: nice -20 -> BE/0, nice 19 -> BE/7.
        assert_eq!(t1.effective_ioprio(), ioprio_value(IOPRIO_CLASS_BE, 0));

        setpriority(PRIO_PGRP, 10, 99, false, |_, _| vec![&mut t2]).unwrap();
        assert_eq!(t2.nice, MAX_NICE);
        assert_eq!(t2.effective_ioprio(), ioprio_value(IOPRIO_CLASS_BE, 7));

        // getpriority across a group returns highest priority (largest 20 - nice).
        assert_eq!(getpriority(PRIO_PGRP, 10, |_, _| vec![&t1, &t2]), Ok(40));
        assert_eq!(getpriority(PRIO_USER, 1000, |_, _| Vec::new()), Err(ESRCH));
        assert_eq!(getpriority(99, 0, |_, _| vec![&t1]), Err(EINVAL));

        // ioprio_set / ioprio_get validation and multi-target best.
        assert_eq!(
            ioprio_set(
                IOPRIO_WHO_PROCESS,
                1,
                ioprio_value(IOPRIO_CLASS_RT, 1),
                false,
                |_, _| vec![&mut t2],
            ),
            Err(EPERM)
        );
        assert_eq!(
            ioprio_set(
                IOPRIO_WHO_PROCESS,
                1,
                ioprio_value(IOPRIO_CLASS_BE, 8),
                true,
                |_, _| vec![&mut t2],
            ),
            Err(EINVAL)
        );
        ioprio_set(
            IOPRIO_WHO_PROCESS,
            1,
            ioprio_value(IOPRIO_CLASS_RT, 2),
            true,
            |_, _| vec![&mut t2],
        )
        .unwrap();
        // RT/2 beats BE/0 in ioprio_get across PGRP.
        assert_eq!(
            ioprio_get(IOPRIO_WHO_PGRP, 10, |_, _| vec![&t1, &t2]),
            Ok(ioprio_value(IOPRIO_CLASS_RT, 2))
        );
        // Resetting t2 to IOPRIO_CLASS_NONE restores nice-derived default (BE/7).
        ioprio_set(
            IOPRIO_WHO_PROCESS,
            1,
            ioprio_value(IOPRIO_CLASS_NONE, 0),
            false,
            |_, _| vec![&mut t2],
        )
        .unwrap();
        assert_eq!(t2.effective_ioprio(), ioprio_value(IOPRIO_CLASS_BE, 7));

        // SCHED_IDLE defaults to IOPRIO_CLASS_IDLE/0.
        t2.set_scheduler(SCHED_IDLE, 0, true).unwrap();
        assert_eq!(t2.effective_ioprio(), ioprio_value(IOPRIO_CLASS_IDLE, 0));

        // Fork WITHOUT SCHED_RESET_ON_FORK preserves RT policy and negative nice.
        let mut parent = SchedAttrs::new(4).unwrap();
        parent.set_nice(-10, true).unwrap();
        parent.set_scheduler(SCHED_FIFO, 30, true).unwrap();
        let child_keep = parent.fork_clone();
        assert_eq!(child_keep.policy, SCHED_FIFO);
        assert_eq!(child_keep.priority, 30);
        assert_eq!(child_keep.nice, -10);

        // Fork WITH SCHED_RESET_ON_FORK resets RT -> SCHED_OTHER/0, negative nice -> 0,
        // and clears SCHED_RESET_ON_FORK in the child.
        parent
            .set_scheduler(SCHED_FIFO | SCHED_RESET_ON_FORK, 30, true)
            .unwrap();
        let child_reset = parent.fork_clone();
        assert_eq!(child_reset.policy, SCHED_OTHER);
        assert_eq!(child_reset.priority, 0);
        assert_eq!(child_reset.nice, 0);
        assert!(!child_reset.reset_on_fork);
        // Parent keeps its own settings.
        assert_eq!(parent.policy, SCHED_FIFO);
        assert_eq!(parent.priority, 30);
        assert_eq!(parent.nice, -10);
        assert!(parent.reset_on_fork);
    }
}
