// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral `membarrier(2)` command constants, argument validation, and
//! per-process registration state.
//!
//! Linux tracks `membarrier` registrations on `mm->membarrier_state`, which
//! is shared across `CLONE_VM` threads, copied across `fork(2)` (`dup_mm` in
//! `kernel/fork.c`), and reset to zero on `execve(2)` (`membarrier_exec_mmap`
//! in `kernel/sched/membarrier.c`). This module models that state machine independently of the host
//! barrier mechanism so the protocol can be tested on any host while
//! [`crate::darwin`] supplies the Darwin barrier primitive.
//!
//! Reference: `man 2 membarrier`, Linux UAPI `<linux/membarrier.h>`.

use std::sync::atomic::{AtomicU32, Ordering};

use anzu_abi::errno::{EINVAL, EPERM};

/// Query the bitmask of supported `membarrier(2)` commands.
pub const MEMBARRIER_CMD_QUERY: i32 = 0;
/// Execute a memory barrier across all running threads on the system (unsupported).
pub const MEMBARRIER_CMD_GLOBAL: i32 = 1 << 0;
/// Expedited barrier across registered processes (unsupported).
pub const MEMBARRIER_CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
/// Register for `MEMBARRIER_CMD_GLOBAL_EXPEDITED` (unsupported).
pub const MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
/// Execute an expedited memory barrier across sibling threads of this process.
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED: i32 = 1 << 3;
/// Register this process for `MEMBARRIER_CMD_PRIVATE_EXPEDITED`.
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
/// Execute an expedited memory + core-serializing barrier across sibling threads.
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
/// Register this process for `MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE`.
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
/// Expedited restartable-sequence barrier (unsupported).
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 7;
/// Register for `MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ` (unsupported).
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 8;

/// Optional flag for `MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ` (unsupported).
pub const MEMBARRIER_CMD_FLAG_CPU: u32 = 1 << 0;

/// Bitmask of commands advertised by `MEMBARRIER_CMD_QUERY`.
pub const SUPPORTED_CMDS: i32 = MEMBARRIER_CMD_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;

const REG_PRIVATE_EXPEDITED: u32 = 1 << 0;
const REG_PRIVATE_EXPEDITED_SYNC_CORE: u32 = 1 << 1;

/// Per-process `membarrier(2)` registration state.
///
/// Mirrors Linux's `mm->membarrier_state`: shared among threads in the same
/// process, inherited across `fork(2)` via [`Self::inherit`], and cleared on
/// `execve(2)` via [`Self::reset`].
#[derive(Debug, Default)]
pub struct MembarrierState {
    registered: AtomicU32,
}

impl MembarrierState {
    /// Creates an unregistered state for a fresh process.
    pub const fn new() -> Self {
        Self {
            registered: AtomicU32::new(0),
        }
    }

    /// Copies registration bits from `parent` on `fork(2)` (`dup_mm`).
    pub fn inherit(&self, parent: &Self) {
        self.registered
            .store(parent.registered.load(Ordering::Acquire), Ordering::Release);
    }

    /// Clears all registrations, as Linux does when `execve(2)` replaces the `mm`.
    pub fn reset(&self) {
        self.registered.store(0, Ordering::Release);
    }

    /// Returns whether `MEMBARRIER_CMD_PRIVATE_EXPEDITED` is registered.
    pub fn is_private_expedited_registered(&self) -> bool {
        (self.registered.load(Ordering::Acquire) & REG_PRIVATE_EXPEDITED) != 0
    }

    /// Returns whether `MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE` is registered.
    pub fn is_sync_core_registered(&self) -> bool {
        (self.registered.load(Ordering::Acquire) & REG_PRIVATE_EXPEDITED_SYNC_CORE) != 0
    }

    /// Dispatches `membarrier(cmd, flags, cpu_id)`.
    ///
    /// On barrier execution commands (`PRIVATE_EXPEDITED` and
    /// `PRIVATE_EXPEDITED_SYNC_CORE`), calls `flush` to force all threads of
    /// the process through a memory barrier. Returns a non-negative Linux
    /// return value on success, or a positive Linux errno on failure.
    pub fn call(
        &self,
        cmd: i32,
        flags: u32,
        _cpu_id: i32,
        flush: impl FnOnce() -> Result<(), i64>,
    ) -> Result<i64, i64> {
        // Every supported command (and every unsupported command except
        // unsupported RSEQ, which also returns EINVAL) requires flags == 0.
        if flags != 0 {
            return Err(EINVAL);
        }

        match cmd {
            MEMBARRIER_CMD_QUERY => Ok(i64::from(SUPPORTED_CMDS)),
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED => {
                self.registered
                    .fetch_or(REG_PRIVATE_EXPEDITED, Ordering::AcqRel);
                Ok(0)
            }
            MEMBARRIER_CMD_PRIVATE_EXPEDITED => {
                if !self.is_private_expedited_registered() {
                    return Err(EPERM);
                }
                flush()?;
                Ok(0)
            }
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
                self.registered
                    .fetch_or(REG_PRIVATE_EXPEDITED_SYNC_CORE, Ordering::AcqRel);
                Ok(0)
            }
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE => {
                if !self.is_sync_core_registered() {
                    return Err(EPERM);
                }
                flush()?;
                Ok(0)
            }
            // Unsupported (GLOBAL*, RSEQ*) or unknown/multi-bit commands.
            _ => Err(EINVAL),
        }
    }
}

/// Outcome of forcing one sibling thread off-core during a barrier flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadQuery {
    /// The register query succeeded and serialized the sibling thread.
    Ok,
    /// The sibling thread had already exited before the query ran.
    Exited,
    /// The query failed unexpectedly with a positive Linux errno.
    Failed(i64),
}

/// Queries every thread in `threads` other than `self_thread`, always releases
/// every thread handle via `release_port` and the backing list via
/// `release_array`, and returns the first unexpected failure (exempting only
/// confirmed [`ThreadQuery::Exited`] threads).
pub fn flush_threads<T: Copy + Eq>(
    threads: &[T],
    self_thread: T,
    mut query: impl FnMut(T) -> ThreadQuery,
    mut release_port: impl FnMut(T),
    release_array: impl FnOnce(),
) -> Result<(), i64> {
    let mut err = None;
    for &thread in threads {
        if thread != self_thread && err.is_none() {
            match query(thread) {
                ThreadQuery::Ok | ThreadQuery::Exited => {}
                ThreadQuery::Failed(e) => err = Some(e),
            }
        }
        release_port(thread);
    }
    release_array();
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn query_lists_supported_commands_and_rejects_nonzero_flags() {
        let state = MembarrierState::new();
        let mask = state.call(MEMBARRIER_CMD_QUERY, 0, 0, || Ok(())).unwrap();
        assert_eq!(mask, i64::from(SUPPORTED_CMDS));
        assert_ne!(mask & i64::from(MEMBARRIER_CMD_PRIVATE_EXPEDITED), 0);
        assert_ne!(
            mask & i64::from(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED),
            0
        );
        assert_ne!(
            mask & i64::from(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE),
            0
        );
        assert_ne!(
            mask & i64::from(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE),
            0
        );
        assert_eq!(mask & i64::from(MEMBARRIER_CMD_GLOBAL), 0);
        assert_eq!(mask & i64::from(MEMBARRIER_CMD_GLOBAL_EXPEDITED), 0);
        assert_eq!(
            mask & i64::from(MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED),
            0
        );

        assert_eq!(
            state.call(MEMBARRIER_CMD_QUERY, 1, 0, || Ok(())),
            Err(EINVAL)
        );
        assert_eq!(
            state.call(MEMBARRIER_CMD_QUERY, MEMBARRIER_CMD_FLAG_CPU, 0, || Ok(())),
            Err(EINVAL)
        );
    }

    #[test]
    fn private_expedited_requires_registration_and_runs_flush() {
        let state = MembarrierState::new();
        let flushes = AtomicUsize::new(0);

        // Before registration: EPERM, flush is not called.
        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            Err(EPERM)
        );
        assert_eq!(flushes.load(Ordering::SeqCst), 0);

        // Register (idempotent).
        assert_eq!(
            state.call(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, || Ok(())),
            Ok(0)
        );
        assert_eq!(
            state.call(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, || Ok(())),
            Ok(0)
        );
        assert!(state.is_private_expedited_registered());
        assert!(!state.is_sync_core_registered());

        // After registration: 0, flush runs.
        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            Ok(0)
        );
        assert_eq!(flushes.load(Ordering::SeqCst), 1);

        // SYNC_CORE still requires its own registration.
        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            Err(EPERM)
        );
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn sync_core_registers_independently_and_resets_on_exec() {
        let state = MembarrierState::new();
        let flushes = AtomicUsize::new(0);

        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, || Ok(())),
            Err(EPERM)
        );
        assert_eq!(
            state.call(
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                0,
                0,
                || Ok(())
            ),
            Ok(0)
        );
        assert!(state.is_sync_core_registered());
        assert!(!state.is_private_expedited_registered());

        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, || Ok(())),
            Err(EPERM)
        );
        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            Ok(0)
        );
        assert_eq!(flushes.load(Ordering::SeqCst), 1);

        // Fork inherits registrations; execve resets them.
        let child = MembarrierState::new();
        child.inherit(&state);
        assert!(child.is_sync_core_registered());
        assert!(!child.is_private_expedited_registered());
        assert_eq!(
            child.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, || Ok(())),
            Ok(0)
        );

        state.reset();
        assert!(!state.is_private_expedited_registered());
        assert!(!state.is_sync_core_registered());
        assert_eq!(
            state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, || Ok(())),
            Err(EPERM)
        );
    }

    #[test]
    fn unsupported_and_invalid_commands_and_flags_return_einval() {
        let state = MembarrierState::new();
        for cmd in [
            MEMBARRIER_CMD_GLOBAL,
            MEMBARRIER_CMD_GLOBAL_EXPEDITED,
            MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
            -1,
            1 << 30,
        ] {
            assert_eq!(state.call(cmd, 0, 0, || Ok(())), Err(EINVAL), "cmd={cmd}");
        }

        // Non-zero flags return EINVAL even before registration (matches Linux).
        for cmd in [
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
        ] {
            assert_eq!(state.call(cmd, 1, 0, || Ok(())), Err(EINVAL), "cmd={cmd}");
        }
    }

    #[test]
    fn registration_is_visible_across_threads() {
        let state = Arc::new(MembarrierState::new());
        state
            .call(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, || Ok(()))
            .unwrap();

        let flushes = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&state);
            let f = Arc::clone(&flushes);
            handles.push(std::thread::spawn(move || {
                for _ in 0..16 {
                    assert_eq!(
                        s.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, || {
                            f.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        }),
                        Ok(0)
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(flushes.load(Ordering::SeqCst), 64);
    }

    #[test]
    fn flush_threads_exempts_confirmed_exits_and_releases_all_resources() {
        let mut queried = Vec::new();
        let mut released = Vec::new();
        let mut array_freed = false;
        let res = flush_threads(
            &[10u32, 20, 30, 40],
            20,
            |t| {
                queried.push(t);
                if t == 30 {
                    ThreadQuery::Exited
                } else {
                    ThreadQuery::Ok
                }
            },
            |t| released.push(t),
            || array_freed = true,
        );
        assert_eq!(res, Ok(()));
        assert_eq!(queried, [10, 30, 40]);
        assert_eq!(released, [10, 20, 30, 40]);
        assert!(array_freed);
    }

    #[test]
    fn flush_threads_propagates_unexpected_failure_after_releasing_all_resources() {
        use anzu_abi::errno::{EIO, ENOMEM};

        let state = MembarrierState::new();
        state
            .call(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, || Ok(()))
            .unwrap();

        let mut released = Vec::new();
        let mut array_freed = false;
        let err = state.call(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, || {
            flush_threads(
                &[1u32, 2, 3, 4],
                1,
                |t| {
                    if t == 3 {
                        ThreadQuery::Failed(EIO)
                    } else {
                        ThreadQuery::Ok
                    }
                },
                |t| released.push(t),
                || array_freed = true,
            )
        });
        assert_eq!(err, Err(EIO));
        assert_eq!(released, [1, 2, 3, 4]);
        assert!(array_freed);

        let mut released2 = Vec::new();
        let mut array_freed2 = false;
        let err2 = flush_threads(
            &[7u32, 8, 9],
            7,
            |t| {
                if t == 8 {
                    ThreadQuery::Failed(ENOMEM)
                } else {
                    ThreadQuery::Ok
                }
            },
            |t| released2.push(t),
            || array_freed2 = true,
        );
        assert_eq!(err2, Err(ENOMEM));
        assert_eq!(released2, [7, 8, 9]);
        assert!(array_freed2);
    }
}
