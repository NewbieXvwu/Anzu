// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral Linux `pidfd` (`pidfd_open`, `pidfd_send_signal`, `pidfd_getfd`)
//! and `waitid` selection logic.
//!
//! All guest processes in Anzu live inside a single host process, so a `pidfd`
//! references a runtime-owned [`ProcessRecord`] rather than a host kernel
//! handle. The backend creates and updates [`ProcessRecord`] instances as
//! processes stop, continue, exit, and are reaped; this module provides the
//! `pidfd` descriptor, [`Pollable`] readiness, signal/fd-duplication checks,
//! and `waitid(2)` child selection and `siginfo_t` formatting.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{EBADF, ECHILD, EINVAL, EPERM, ESRCH};
use anzu_abi::uapi::{
    EPOLLHUP, EPOLLIN, EPOLLRDNORM, P_ALL, P_PGID, P_PID, P_PIDFD, PIDFD_NONBLOCK, PIDFD_THREAD,
    WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED,
};

use crate::signal::{self, NSIG, SI_USER, SigInfo};
use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue};

/// Linux `wait`/`waitid` thread/clone filter flags (`include/uapi/linux/wait.h`).
pub const __WNOTHREAD: u32 = 0x2000_0000;
pub const __WALL: u32 = 0x4000_0000;
pub const __WCLONE: u32 = 0x8000_0000;

/// Linux `SIGCHLD` `si_code` values (`include/uapi/asm-generic/siginfo.h`).
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_TRAPPED: i32 = 4;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// Linux `SIGCONT` signal number (arm64 / asm-generic).
const SIGCONT: u32 = 18;

/// Valid `waitid(2)` option bits.
const WAITID_VALID_OPTIONS: u32 =
    WEXITED | WSTOPPED | WCONTINUED | WNOHANG | WNOWAIT | __WNOTHREAD | __WALL | __WCLONE;

/// At least one of these event selectors must be present in `waitid(2)` options.
const WAITID_EVENT_MASK: u32 = WEXITED | WSTOPPED | WCONTINUED;

/// Recorded exit information for a terminated process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitInfo {
    /// Exit code (`0..=255` for `CLD_EXITED`) or terminating Linux signal
    /// number (`1..=64` for `CLD_KILLED` / `CLD_DUMPED`).
    pub status: i32,
    /// `CLD_EXITED`, `CLD_KILLED`, or `CLD_DUMPED`.
    pub si_code: i32,
    /// Effective/real UID of the process at the time of exit (for `si_uid`).
    pub uid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifecycle {
    Running,
    Stopped { sig: u32, reportable: bool },
    Continued { reportable: bool },
    Exited(ExitInfo),
    Reaped(ExitInfo),
}

struct ProcessState {
    pgid: u32,
    uid: u32,
    lifecycle: Lifecycle,
}

/// Per-process lifecycle and exit record shared between the process backend
/// and any [`Pidfd`] descriptors referring to the process.
pub struct ProcessRecord {
    pid: u32,
    parent_tid: u32,
    clone_child: bool,
    state: Mutex<ProcessState>,
    waitq: WaitQueue,
}

impl ProcessRecord {
    /// Creates a live process record for `pid` in process group `pgid` owned by
    /// `uid`.
    pub fn new(pid: u32, pgid: u32, uid: u32) -> Arc<Self> {
        Self::with_parent(pid, pgid, uid, 0, false)
    }

    /// Creates a live process record with explicit parent thread ID (used for
    /// `__WNOTHREAD`) and clone-child classification (used for `__WCLONE` /
    /// `__WALL`, i.e. a child whose exit signal is not `SIGCHLD`).
    pub fn with_parent(
        pid: u32,
        pgid: u32,
        uid: u32,
        parent_tid: u32,
        clone_child: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            pid,
            parent_tid,
            clone_child,
            state: Mutex::new(ProcessState {
                pgid,
                uid,
                lifecycle: Lifecycle::Running,
            }),
            waitq: WaitQueue::new(),
        })
    }

    /// Process ID of this record.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Thread ID of the parent thread that created this child (0 if unset).
    pub fn parent_tid(&self) -> u32 {
        self.parent_tid
    }

    /// Whether this child was created with a non-`SIGCHLD` exit signal
    /// (`__WCLONE` semantics).
    pub fn is_clone_child(&self) -> bool {
        self.clone_child
    }

    /// Current process group ID.
    pub fn pgid(&self) -> u32 {
        self.state.lock().unwrap().pgid
    }

    /// Updates the process group ID (e.g. on `setpgid`).
    pub fn set_pgid(&self, pgid: u32) {
        self.state.lock().unwrap().pgid = pgid;
    }

    /// Current real UID of the process.
    pub fn uid(&self) -> u32 {
        self.state.lock().unwrap().uid
    }

    /// Updates the UID of the process (e.g. on `setuid`).
    pub fn set_uid(&self, uid: u32) {
        self.state.lock().unwrap().uid = uid;
    }

    /// Returns `true` if the process has exited (whether or not it has been
    /// reaped yet).
    pub fn is_exited(&self) -> bool {
        matches!(
            self.state.lock().unwrap().lifecycle,
            Lifecycle::Exited(_) | Lifecycle::Reaped(_)
        )
    }

    /// Returns `true` if the process has been reaped.
    pub fn is_reaped(&self) -> bool {
        matches!(self.state.lock().unwrap().lifecycle, Lifecycle::Reaped(_))
    }

    /// Returns the exit information if the process has exited or been reaped.
    pub fn exit_info(&self) -> Option<ExitInfo> {
        match self.state.lock().unwrap().lifecycle {
            Lifecycle::Exited(info) | Lifecycle::Reaped(info) => Some(info),
            _ => None,
        }
    }

    /// Records a normal exit with status `code & 0xff` (`CLD_EXITED`) and wakes
    /// any waiters on this record.
    pub fn mark_exited(&self, code: i32) {
        self.finish(code & 0xff, CLD_EXITED);
    }

    /// Records termination by Linux signal `sig` (`CLD_KILLED`, or `CLD_DUMPED`
    /// if `dumped` is true) and wakes any waiters.
    pub fn mark_killed(&self, sig: u32, dumped: bool) {
        let code = if dumped { CLD_DUMPED } else { CLD_KILLED };
        self.finish(sig as i32, code);
    }

    /// Records exit with explicit `ExitInfo` and wakes any waiters.
    pub fn mark_exited_with(&self, info: ExitInfo) {
        let notify = {
            let mut st = self.state.lock().unwrap();
            if matches!(st.lifecycle, Lifecycle::Exited(_) | Lifecycle::Reaped(_)) {
                false
            } else {
                st.lifecycle = Lifecycle::Exited(info);
                true
            }
        };
        if notify {
            self.waitq.notify(EPOLLIN | EPOLLRDNORM);
        }
    }

    fn finish(&self, status: i32, si_code: i32) {
        let uid = self.uid();
        self.mark_exited_with(ExitInfo {
            status,
            si_code,
            uid,
        });
    }

    /// Records that the process stopped due to Linux signal `sig`
    /// (`CLD_STOPPED`), making it selectable by `waitid(..., WSTOPPED)`.
    pub fn mark_stopped(&self, sig: u32) {
        let mut st = self.state.lock().unwrap();
        if !matches!(st.lifecycle, Lifecycle::Exited(_) | Lifecycle::Reaped(_)) {
            st.lifecycle = Lifecycle::Stopped {
                sig,
                reportable: true,
            };
        }
    }

    /// Records that a stopped process continued (`CLD_CONTINUED`), making it
    /// selectable by `waitid(..., WCONTINUED)`.
    pub fn mark_continued(&self) {
        let mut st = self.state.lock().unwrap();
        if !matches!(st.lifecycle, Lifecycle::Exited(_) | Lifecycle::Reaped(_)) {
            st.lifecycle = Lifecycle::Continued { reportable: true };
        }
    }

    /// Marks an exited process as reaped and notifies waiters with `EPOLLHUP`.
    /// No-op if the process has not exited yet or is already reaped.
    pub fn mark_reaped(&self) {
        let notify = {
            let mut st = self.state.lock().unwrap();
            match st.lifecycle {
                Lifecycle::Exited(info) => {
                    st.lifecycle = Lifecycle::Reaped(info);
                    true
                }
                _ => false,
            }
        };
        if notify {
            self.waitq.notify(EPOLLIN | EPOLLRDNORM | EPOLLHUP);
        }
    }

    /// Current poll readiness events for a `pidfd` watching this process:
    /// `0` while alive, `EPOLLIN | EPOLLRDNORM` once exited, and
    /// `EPOLLIN | EPOLLRDNORM | EPOLLHUP` once reaped.
    pub fn poll_events(&self) -> u32 {
        match self.state.lock().unwrap().lifecycle {
            Lifecycle::Running | Lifecycle::Stopped { .. } | Lifecycle::Continued { .. } => 0,
            Lifecycle::Exited(_) => EPOLLIN | EPOLLRDNORM,
            Lifecycle::Reaped(_) => EPOLLIN | EPOLLRDNORM | EPOLLHUP,
        }
    }

    /// Builds a `SIGCHLD` `siginfo_t` for the exited process, if it has exited.
    pub fn exit_siginfo(&self) -> Option<SigInfo> {
        let info = self.exit_info()?;
        Some(signal::siginfo_child(
            info.si_code,
            self.pid,
            info.uid,
            info.status,
        ))
    }

    /// Wait queue notified when the process exits or is reaped.
    pub fn wait_queue(&self) -> &WaitQueue {
        &self.waitq
    }
}

/// Validates a `pid` argument passed to `pidfd_open(2)`.
pub fn validate_open_pid(pid: i32) -> Result<u32, i64> {
    if pid <= 0 {
        return Err(EINVAL);
    }
    Ok(pid as u32)
}

/// Validates `flags` passed to `pidfd_open(2)` and returns whether
/// `PIDFD_NONBLOCK` is set.
///
/// `PIDFD_THREAD` and any unknown bits are rejected with `EINVAL`.
pub fn validate_open_flags(flags: u32) -> Result<bool, i64> {
    if flags & PIDFD_THREAD != 0 || flags & !PIDFD_NONBLOCK != 0 {
        return Err(EINVAL);
    }
    Ok(flags & PIDFD_NONBLOCK != 0)
}

/// `PTRACE_MODE_ATTACH_REALCREDS`-style permission check used by `pidfd_getfd`:
/// succeeds when the caller is root (`uid == 0`) or has the same UID as the
/// target process.
pub fn can_attach_realcreds(caller_uid: u32, target_uid: u32) -> bool {
    caller_uid == 0 || caller_uid == target_uid
}

/// A Linux process file descriptor (`pidfd_open(2)`).
pub struct Pidfd {
    poll_id: PollableId,
    record: Arc<ProcessRecord>,
    nonblock: AtomicBool,
}

impl Pidfd {
    /// Opens a `pidfd` referring to `record` with `pidfd_open(2)` `flags`.
    pub fn open(record: Arc<ProcessRecord>, flags: u32) -> Result<Self, i64> {
        let nonblock = validate_open_flags(flags)?;
        Ok(Self {
            poll_id: PollableId::next(),
            record,
            nonblock: AtomicBool::new(nonblock),
        })
    }

    /// Target process ID.
    pub fn pid(&self) -> u32 {
        self.record.pid()
    }

    /// Underlying process record.
    pub fn record(&self) -> &Arc<ProcessRecord> {
        &self.record
    }

    /// Returns `true` if `PIDFD_NONBLOCK` / `O_NONBLOCK` is set.
    pub fn is_nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Updates the non-blocking flag (e.g. via `fcntl(F_SETFL)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Validates `pidfd_send_signal(2)` arguments and invokes `deliver` if the
    /// signal should be sent.
    ///
    /// Rules enforced:
    /// - `flags` must be `0`, else `EINVAL`.
    /// - `sig` must be in `0..=NSIG`, else `EINVAL`.
    /// - If `info` is `None`, a `SI_USER` `siginfo_t` populated with
    ///   `caller_pid` and `caller_uid` is synthesized.
    /// - If `info` is `Some(si)` and the target is not the caller's own process,
    ///   only a plain `SI_USER` (`si_code == 0`, with zeroed or matching
    ///   `si_pid`/`si_uid`) is permitted; any other `siginfo` returns `EPERM`.
    /// - If the target process has already exited, returns `ESRCH`.
    /// - Signal `0` validates existence and permissions without invoking
    ///   `deliver`.
    pub fn send_signal<F>(
        &self,
        sig: i32,
        info: Option<&SigInfo>,
        flags: u32,
        caller_pid: u32,
        caller_uid: u32,
        deliver: F,
    ) -> Result<(), i64>
    where
        F: FnOnce(u32, u32, SigInfo) -> Result<(), i64>,
    {
        if flags != 0 {
            return Err(EINVAL);
        }
        if sig < 0 || sig > NSIG as i32 {
            return Err(EINVAL);
        }

        let target_pid = self.record.pid();
        let mut prepared = match info {
            None => signal::siginfo_sent(sig as u32, SI_USER, caller_pid, caller_uid),
            Some(si) => {
                if target_pid != caller_pid {
                    let code = i32::from_le_bytes(si[8..12].try_into().unwrap());
                    let si_pid = u32::from_le_bytes(si[16..20].try_into().unwrap());
                    let si_uid = u32::from_le_bytes(si[20..24].try_into().unwrap());
                    if code != SI_USER {
                        return Err(EPERM);
                    }
                    if (si_pid != 0 && si_pid != caller_pid)
                        || (si_uid != 0 && si_uid != caller_uid)
                    {
                        return Err(EPERM);
                    }
                    // Reject non-zero trailing payload for cross-process SI_USER.
                    if si[24..].iter().any(|&b| b != 0) {
                        return Err(EPERM);
                    }
                }
                let mut copy = *si;
                copy[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
                if target_pid != caller_pid {
                    // Fill caller credentials if omitted in a plain SI_USER struct.
                    copy[16..20].copy_from_slice(&caller_pid.to_le_bytes());
                    copy[20..24].copy_from_slice(&caller_uid.to_le_bytes());
                }
                copy
            }
        };

        if self.record.is_exited() {
            return Err(ESRCH);
        }

        if sig == 0 {
            return Ok(());
        }

        // Guarantee si_signo matches `sig` (as Linux does).
        prepared[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
        deliver(target_pid, sig as u32, prepared)
    }

    /// Validates `pidfd_getfd(2)` arguments, checks permissions via
    /// `can_attach(target_uid)` (for example [`can_attach_realcreds`]), and
    /// calls `fetch(target_pid, target_fd)` to duplicate the target's open
    /// file.
    pub fn getfd<T, P, F>(
        &self,
        target_fd: i32,
        flags: u32,
        can_attach: P,
        fetch: F,
    ) -> Result<T, i64>
    where
        P: FnOnce(u32) -> bool,
        F: FnOnce(u32, i32) -> Result<T, i64>,
    {
        if flags != 0 {
            return Err(EINVAL);
        }
        if target_fd < 0 {
            return Err(EBADF);
        }
        if self.record.is_exited() {
            return Err(ESRCH);
        }
        if !can_attach(self.record.uid()) {
            return Err(EPERM);
        }
        fetch(self.record.pid(), target_fd)
    }
}

impl Pollable for Pidfd {
    fn poll_id(&self) -> PollableId {
        self.poll_id
    }

    fn poll_events(&self) -> u32 {
        self.record.poll_events()
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.record.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.record.waitq.unregister(key);
    }
}

/// Target selector for [`waitid`].
#[derive(Clone, Copy)]
pub enum WaitIdTarget<'a> {
    /// `P_ALL`: any child process.
    All,
    /// `P_PID`: child with the given PID.
    Pid(u32),
    /// `P_PGID`: any child in the given process group (`0` selects the caller's
    /// own process group `caller_pgid`).
    Pgid(u32),
    /// `P_PIDFD`: the specific child referenced by this `pidfd`.
    Pidfd(&'a Pidfd),
}

impl<'a> WaitIdTarget<'a> {
    /// Decodes raw Linux `waitid(2)` `idtype` and `id` values into a
    /// [`WaitIdTarget`], resolving `P_PIDFD` through `lookup_pidfd`.
    pub fn from_raw<F>(idtype: u32, id: u32, lookup_pidfd: F) -> Result<Self, i64>
    where
        F: FnOnce(i32) -> Result<&'a Pidfd, i64>,
    {
        match idtype {
            P_ALL => Ok(Self::All),
            P_PID => Ok(Self::Pid(id)),
            P_PGID => Ok(Self::Pgid(id)),
            P_PIDFD => Ok(Self::Pidfd(lookup_pidfd(id as i32)?)),
            _ => Err(EINVAL),
        }
    }
}

/// Outcome of a single non-blocking `waitid(2)` evaluation over the caller's
/// child list.
#[derive(Clone)]
pub enum WaitIdOutcome {
    /// A matching child had a reportable state change. Unless `WNOWAIT` was
    /// set, the state change has been consumed (exited children are marked
    /// reaped).
    Ready {
        child: Arc<ProcessRecord>,
        siginfo: SigInfo,
    },
    /// Matching un-reaped children exist, none is ready, and `WNOHANG` was set
    /// (Linux returns `0` and leaves `siginfo` zeroed).
    NoHang,
    /// Matching un-reaped children exist, none is ready, and `WNOHANG` was not
    /// set; the caller should wait on their wait queues and retry.
    WouldBlock,
}

/// Evaluates Linux `waitid(2)` selection rules over `children`.
///
/// - Validates `options` (rejects unknown bits or missing
///   `WEXITED | WSTOPPED | WCONTINUED` with `EINVAL`).
/// - Filters `children` by `target`, `__WALL` / `__WCLONE`, and `__WNOTHREAD`
///   (matching `child.parent_tid() == caller_tid` when `__WNOTHREAD` is set and
///   `caller_tid != 0`), ignoring already-reaped children.
/// - Returns `Err(ECHILD)` if no un-reaped child matches the target/filter.
/// - Picks the first matching child in a reportable state allowed by `options`,
///   populates a `SIGCHLD` [`SigInfo`] via [`signal::siginfo_child`], and
///   consumes/reaps the state unless `WNOWAIT` is set.
/// - Note: for `P_PIDFD`, if the `pidfd` has `PIDFD_NONBLOCK` set and `WNOHANG`
///   is not set, Linux returns `Err(EAGAIN)` instead of blocking; this function
///   reports `Ok(WaitIdOutcome::WouldBlock)` so callers can either map that to
///   `EAGAIN` when `pidfd.is_nonblock()` or sleep on the wait queue.
pub fn waitid(
    target: WaitIdTarget<'_>,
    options: u32,
    caller_pgid: u32,
    caller_tid: u32,
    children: &[Arc<ProcessRecord>],
) -> Result<WaitIdOutcome, i64> {
    if options & !WAITID_VALID_OPTIONS != 0 {
        return Err(EINVAL);
    }
    if options & WAITID_EVENT_MASK == 0 {
        return Err(EINVAL);
    }

    let want_all = options & __WALL != 0;
    let want_clone = options & __WCLONE != 0;
    let no_thread = options & __WNOTHREAD != 0;
    let no_wait = options & WNOWAIT != 0;
    let no_hang = options & WNOHANG != 0;

    let mut any_matching = false;

    for child in children {
        if child.is_reaped() {
            continue;
        }

        // Target filter.
        let target_matches = match target {
            WaitIdTarget::All => true,
            WaitIdTarget::Pid(pid) => child.pid() == pid,
            WaitIdTarget::Pgid(pgid) => {
                let effective = if pgid == 0 { caller_pgid } else { pgid };
                child.pgid() == effective
            }
            WaitIdTarget::Pidfd(pfd) => Arc::ptr_eq(child, pfd.record()),
        };
        if !target_matches {
            continue;
        }

        // __WNOTHREAD filter (when caller_tid is tracked).
        if no_thread && caller_tid != 0 && child.parent_tid() != caller_tid {
            continue;
        }

        // __WALL / __WCLONE filter (applies to P_ALL / P_PID / P_PGID; on Linux
        // P_PIDFD targets the specific task directly unless clone rules filter
        // it out — standard children have clone_child == false).
        if !want_all && !matches!(target, WaitIdTarget::Pidfd(_)) {
            if want_clone && !child.is_clone_child() {
                continue;
            }
            if !want_clone && child.is_clone_child() {
                continue;
            }
        }

        any_matching = true;

        // Inspect and optionally consume a reportable state transition.
        let mut reaped_now = false;
        let ready = {
            let mut st = child.state.lock().unwrap();
            match st.lifecycle {
                Lifecycle::Exited(info) if options & WEXITED != 0 => {
                    let si =
                        signal::siginfo_child(info.si_code, child.pid(), info.uid, info.status);
                    if !no_wait {
                        st.lifecycle = Lifecycle::Reaped(info);
                        reaped_now = true;
                    }
                    Some(si)
                }
                Lifecycle::Stopped { sig, reportable }
                    if reportable && (options & WSTOPPED != 0) =>
                {
                    let si = signal::siginfo_child(CLD_STOPPED, child.pid(), st.uid, sig as i32);
                    if !no_wait {
                        st.lifecycle = Lifecycle::Stopped {
                            sig,
                            reportable: false,
                        };
                    }
                    Some(si)
                }
                Lifecycle::Continued { reportable }
                    if reportable && (options & WCONTINUED != 0) =>
                {
                    let si =
                        signal::siginfo_child(CLD_CONTINUED, child.pid(), st.uid, SIGCONT as i32);
                    if !no_wait {
                        st.lifecycle = Lifecycle::Continued { reportable: false };
                    }
                    Some(si)
                }
                _ => None,
            }
        };

        if reaped_now {
            child.waitq.notify(EPOLLIN | EPOLLRDNORM | EPOLLHUP);
        }

        if let Some(siginfo) = ready {
            return Ok(WaitIdOutcome::Ready {
                child: Arc::clone(child),
                siginfo,
            });
        }
    }

    if !any_matching {
        return Err(ECHILD);
    }

    if no_hang {
        Ok(WaitIdOutcome::NoHang)
    } else {
        Ok(WaitIdOutcome::WouldBlock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use crate::epoll::{Epoll, EpollEvent};
    use crate::signal::{SI_TKILL, sig};

    fn siginfo_fields(si: &SigInfo) -> (u32, i32, u32, u32, i32) {
        let signo = u32::from_le_bytes(si[0..4].try_into().unwrap());
        let code = i32::from_le_bytes(si[8..12].try_into().unwrap());
        let pid = u32::from_le_bytes(si[16..20].try_into().unwrap());
        let uid = u32::from_le_bytes(si[20..24].try_into().unwrap());
        let status = i32::from_le_bytes(si[24..28].try_into().unwrap());
        (signo, code, pid, uid, status)
    }

    #[test]
    fn open_flags_and_pid_validation() {
        assert_eq!(validate_open_pid(0), Err(EINVAL));
        assert_eq!(validate_open_pid(-5), Err(EINVAL));
        assert_eq!(validate_open_pid(42), Ok(42));

        let rec = ProcessRecord::new(100, 100, 1000);
        let p0 = Pidfd::open(Arc::clone(&rec), 0).unwrap();
        assert!(!p0.is_nonblock());
        assert_eq!(p0.pid(), 100);

        let p1 = Pidfd::open(Arc::clone(&rec), PIDFD_NONBLOCK).unwrap();
        assert!(p1.is_nonblock());
        p1.set_nonblock(false);
        assert!(!p1.is_nonblock());

        // PIDFD_THREAD and unknown bits are refused with EINVAL.
        assert_eq!(
            Pidfd::open(Arc::clone(&rec), PIDFD_THREAD).err(),
            Some(EINVAL)
        );
        assert_eq!(
            Pidfd::open(Arc::clone(&rec), PIDFD_NONBLOCK | PIDFD_THREAD).err(),
            Some(EINVAL)
        );
        assert_eq!(Pidfd::open(rec, 1 << 20).err(), Some(EINVAL));
    }

    #[test]
    fn poll_readiness_before_exit_after_exit_and_after_reap_with_epoll() {
        let rec = ProcessRecord::new(200, 200, 1000);
        let pfd = Arc::new(Pidfd::open(Arc::clone(&rec), 0).unwrap());

        assert_eq!(pfd.poll_events(), 0);

        let ep = Epoll::create1(0).unwrap();
        ep.ctl_add(
            7,
            &(pfd.clone() as Arc<dyn Pollable>),
            EpollEvent {
                events: EPOLLIN,
                data: 0x1234,
            },
        )
        .unwrap();

        let mut out = [EpollEvent { events: 0, data: 0 }; 4];
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 0);

        // Process exits -> becomes readable (EPOLLIN), not yet EPOLLHUP.
        rec.mark_exited(42);
        assert_eq!(pfd.poll_events(), EPOLLIN | EPOLLRDNORM);
        let n = ep.wait(&mut out, Some(Duration::ZERO), None).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].data, 0x1234);
        assert_ne!(out[0].events & EPOLLIN, 0);
        assert_eq!(out[0].events & EPOLLHUP, 0);

        // Process is reaped -> EPOLLHUP is also reported.
        rec.mark_reaped();
        assert_eq!(Pidfd::open(rec.clone(), 0).err(), Some(ESRCH));
        assert_eq!(pfd.poll_events(), EPOLLIN | EPOLLRDNORM | EPOLLHUP);
        let n = ep.wait(&mut out, Some(Duration::ZERO), None).unwrap();
        assert_eq!(n, 1);
        assert_ne!(out[0].events & EPOLLIN, 0);
        assert_ne!(out[0].events & EPOLLHUP, 0);
    }

    #[test]
    fn send_signal_checks_and_delivery() {
        let rec = ProcessRecord::new(300, 300, 1000);
        let pfd = Pidfd::open(Arc::clone(&rec), 0).unwrap();

        // Non-zero flags -> EINVAL.
        assert_eq!(
            pfd.send_signal(15, None, 1, 10, 1000, |_, _, _| Ok(())),
            Err(EINVAL)
        );

        // Out-of-range signals -> EINVAL.
        assert_eq!(
            pfd.send_signal(-1, None, 0, 10, 1000, |_, _, _| Ok(())),
            Err(EINVAL)
        );
        assert_eq!(
            pfd.send_signal(NSIG as i32 + 1, None, 0, 10, 1000, |_, _, _| Ok(())),
            Err(EINVAL)
        );

        // Signal 0 checks existence without invoking deliver.
        let calls = AtomicUsize::new(0);
        pfd.send_signal(0, None, 0, 10, 1000, |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Normal send with info=None synthesizes SI_USER with caller pid/uid.
        let mut delivered: Option<(u32, u32, SigInfo)> = None;
        pfd.send_signal(15, None, 0, 10, 1000, |pid, s, si| {
            delivered = Some((pid, s, si));
            Ok(())
        })
        .unwrap();
        let (pid, s, si) = delivered.unwrap();
        assert_eq!((pid, s), (300, 15));
        assert_eq!(siginfo_fields(&si), (15, SI_USER, 10, 1000, 0));

        // Cross-process custom siginfo with non-SI_USER code -> EPERM.
        let tkill_si = signal::siginfo_sent(15, SI_TKILL, 10, 1000);
        assert_eq!(
            pfd.send_signal(15, Some(&tkill_si), 0, 10, 1000, |_, _, _| Ok(())),
            Err(EPERM)
        );
        let kernel_si = signal::siginfo(15, 1, [0, 0, 0]);
        assert_eq!(
            pfd.send_signal(15, Some(&kernel_si), 0, 10, 1000, |_, _, _| Ok(())),
            Err(EPERM)
        );
        // Cross-process SI_USER with spoofed pid -> EPERM.
        let spoof_si = signal::siginfo_sent(15, SI_USER, 999, 1000);
        assert_eq!(
            pfd.send_signal(15, Some(&spoof_si), 0, 10, 1000, |_, _, _| Ok(())),
            Err(EPERM)
        );

        // Cross-process plain SI_USER (matching caller or zeroed) -> Ok.
        let plain_si = signal::siginfo_sent(15, SI_USER, 10, 1000);
        pfd.send_signal(15, Some(&plain_si), 0, 10, 1000, |pid, s, si| {
            assert_eq!((pid, s), (300, 15));
            assert_eq!(siginfo_fields(&si), (15, SI_USER, 10, 1000, 0));
            Ok(())
        })
        .unwrap();

        // Sending custom siginfo (e.g. SI_QUEUE / -1) to caller's own process -> Ok.
        let own_si = signal::siginfo(
            10,
            -1,
            [u64::from(300u32) | (u64::from(1000u32) << 32), 0xdead, 0],
        );
        pfd.send_signal(10, Some(&own_si), 0, 300, 1000, |pid, s, si| {
            assert_eq!((pid, s), (300, 10));
            assert_eq!(siginfo_fields(&si), (10, -1, 300, 1000, 0xdead));
            Ok(())
        })
        .unwrap();

        // After exit -> ESRCH (even for signal 0).
        rec.mark_exited(0);
        assert_eq!(
            pfd.send_signal(0, None, 0, 10, 1000, |_, _, _| Ok(())),
            Err(ESRCH)
        );
        assert_eq!(
            pfd.send_signal(15, None, 0, 10, 1000, |_, _, _| Ok(())),
            Err(ESRCH)
        );
    }

    #[test]
    fn getfd_permissions_errors_and_esrch() {
        let rec = ProcessRecord::new(400, 400, 1000);
        let pfd = Pidfd::open(Arc::clone(&rec), 0).unwrap();

        // Non-zero flags -> EINVAL.
        assert_eq!(pfd.getfd(3, 1, |_| true, |_, _| Ok("fd")), Err(EINVAL));
        // Negative target_fd -> EBADF.
        assert_eq!(pfd.getfd(-1, 0, |_| true, |_, _| Ok("fd")), Err(EBADF));
        // Different non-root UID -> EPERM.
        assert_eq!(
            pfd.getfd(
                3,
                0,
                |tuid| can_attach_realcreds(2000, tuid),
                |_, _| Ok("fd")
            ),
            Err(EPERM)
        );
        // Same UID -> succeeds and forwards (pid, target_fd).
        let got = pfd
            .getfd(
                5,
                0,
                |tuid| can_attach_realcreds(1000, tuid),
                |pid, fd| Ok((pid, fd)),
            )
            .unwrap();
        assert_eq!(got, (400, 5));

        // Root (uid 0) -> succeeds even for another UID.
        let got = pfd
            .getfd(
                6,
                0,
                |tuid| can_attach_realcreds(0, tuid),
                |pid, fd| Ok((pid, fd)),
            )
            .unwrap();
        assert_eq!(got, (400, 6));

        // Missing fd in target process propagates EBADF from callback.
        assert_eq!(
            pfd.getfd(
                99,
                0,
                |tuid| can_attach_realcreds(1000, tuid),
                |_, _| Err::<(), i64>(EBADF)
            ),
            Err(EBADF)
        );

        // After exit -> ESRCH.
        rec.mark_killed(sig::SIGKILL, false);
        assert_eq!(pfd.getfd(5, 0, |_| true, |_, _| Ok("fd")), Err(ESRCH));
    }

    #[test]
    fn waitid_option_validation_and_id_types() {
        let c1 = ProcessRecord::new(10, 100, 1000);
        let c2 = ProcessRecord::new(20, 200, 1001);
        let c3 = ProcessRecord::with_parent(30, 100, 1002, 55, true);
        let children = vec![Arc::clone(&c1), Arc::clone(&c2), Arc::clone(&c3)];

        // Missing WEXITED/WSTOPPED/WCONTINUED -> EINVAL.
        assert_eq!(
            waitid(WaitIdTarget::All, WNOHANG, 100, 0, &children).err(),
            Some(EINVAL)
        );
        // Unknown option bit -> EINVAL.
        assert_eq!(
            waitid(WaitIdTarget::All, WEXITED | 0x1000, 100, 0, &children).err(),
            Some(EINVAL)
        );
        // Unknown idtype -> EINVAL.
        assert_eq!(
            WaitIdTarget::from_raw(99, 0, |_| Err(EBADF)).err(),
            Some(EINVAL)
        );

        // No matching PID -> ECHILD.
        assert_eq!(
            waitid(WaitIdTarget::Pid(999), WEXITED | WNOHANG, 100, 0, &children).err(),
            Some(ECHILD)
        );

        // Matching live child with WNOHANG -> NoHang; without -> WouldBlock.
        assert!(matches!(
            waitid(WaitIdTarget::Pid(10), WEXITED | WNOHANG, 100, 0, &children).unwrap(),
            WaitIdOutcome::NoHang
        ));
        assert!(matches!(
            waitid(WaitIdTarget::Pid(10), WEXITED, 100, 0, &children).unwrap(),
            WaitIdOutcome::WouldBlock
        ));

        // P_PGID with id=0 uses caller_pgid (100), matches c1 (not c2 in pgid 200).
        c2.mark_exited(7);
        assert!(matches!(
            waitid(WaitIdTarget::Pgid(0), WEXITED | WNOHANG, 100, 0, &children).unwrap(),
            WaitIdOutcome::NoHang
        ));
        // P_PGID(200) finds c2 with WNOWAIT leaving it waitable.
        let out = waitid(
            WaitIdTarget::Pgid(200),
            WEXITED | WNOWAIT,
            100,
            0,
            &children,
        )
        .unwrap();
        match out {
            WaitIdOutcome::Ready { child, siginfo } => {
                assert_eq!(child.pid(), 20);
                assert!(!child.is_reaped());
                assert_eq!(
                    siginfo_fields(&siginfo),
                    (sig::SIGCHLD, CLD_EXITED, 20, 1001, 7)
                );
            }
            _ => panic!("expected Ready"),
        }

        // Now reap c2 via P_PIDFD (without WNOWAIT).
        let pfd2 = Pidfd::open(Arc::clone(&c2), 0).unwrap();
        let target = WaitIdTarget::from_raw(P_PIDFD, 5, |fd| {
            assert_eq!(fd, 5);
            Ok(&pfd2)
        })
        .unwrap();
        let out = waitid(target, WEXITED, 100, 0, &children).unwrap();
        match out {
            WaitIdOutcome::Ready { child, siginfo } => {
                assert_eq!(child.pid(), 20);
                assert!(child.is_reaped());
                assert_eq!(
                    siginfo_fields(&siginfo),
                    (sig::SIGCHLD, CLD_EXITED, 20, 1001, 7)
                );
            }
            _ => panic!("expected Ready"),
        }
        // Already reaped -> ECHILD on next waitid.
        assert_eq!(
            waitid(WaitIdTarget::Pidfd(&pfd2), WEXITED, 100, 0, &children).err(),
            Some(ECHILD)
        );
    }

    #[test]
    fn waitid_stopped_continued_killed_clone_and_wnothread() {
        let c1 = ProcessRecord::with_parent(11, 100, 1000, 77, false);
        let c2 = ProcessRecord::with_parent(12, 100, 1000, 88, true);
        let children = vec![Arc::clone(&c1), Arc::clone(&c2)];

        // Stopped -> reported once with WSTOPPED (and preserved under WNOWAIT).
        c1.mark_stopped(sig::SIGSTOP);
        match waitid(WaitIdTarget::All, WSTOPPED | WNOWAIT, 100, 77, &children).unwrap() {
            WaitIdOutcome::Ready { siginfo, .. } => {
                assert_eq!(
                    siginfo_fields(&siginfo),
                    (sig::SIGCHLD, CLD_STOPPED, 11, 1000, sig::SIGSTOP as i32)
                );
            }
            _ => panic!("expected stopped"),
        }
        // Consume the stop event.
        assert!(matches!(
            waitid(WaitIdTarget::All, WSTOPPED, 100, 77, &children).unwrap(),
            WaitIdOutcome::Ready { .. }
        ));
        // Second call sees no new stop event.
        assert!(matches!(
            waitid(WaitIdTarget::All, WSTOPPED | WNOHANG, 100, 77, &children).unwrap(),
            WaitIdOutcome::NoHang
        ));

        // Continued -> reported with WCONTINUED.
        c1.mark_continued();
        match waitid(WaitIdTarget::All, WCONTINUED, 100, 77, &children).unwrap() {
            WaitIdOutcome::Ready { siginfo, .. } => {
                assert_eq!(
                    siginfo_fields(&siginfo),
                    (sig::SIGCHLD, CLD_CONTINUED, 11, 1000, SIGCONT as i32)
                );
            }
            _ => panic!("expected continued"),
        }

        // Clone child c2 is hidden without __WCLONE or __WALL.
        c2.mark_killed(sig::SIGSEGV, true);
        assert!(matches!(
            waitid(WaitIdTarget::All, WEXITED | WNOHANG, 100, 88, &children).unwrap(),
            WaitIdOutcome::NoHang
        ));

        // __WNOTHREAD from tid 77 cannot see c2 (parent_tid=88) even with __WCLONE.
        assert_eq!(
            waitid(
                WaitIdTarget::All,
                WEXITED | __WCLONE | __WNOTHREAD,
                100,
                77,
                &children
            )
            .err(),
            Some(ECHILD)
        );

        // __WALL with tid 88 finds and reaps c2 with CLD_DUMPED.
        match waitid(
            WaitIdTarget::All,
            WEXITED | __WALL | __WNOTHREAD,
            100,
            88,
            &children,
        )
        .unwrap()
        {
            WaitIdOutcome::Ready { child, siginfo } => {
                assert_eq!(child.pid(), 12);
                assert!(child.is_reaped());
                assert_eq!(
                    siginfo_fields(&siginfo),
                    (sig::SIGCHLD, CLD_DUMPED, 12, 1000, sig::SIGSEGV as i32)
                );
            }
            _ => panic!("expected Ready for clone child"),
        }
    }
}
