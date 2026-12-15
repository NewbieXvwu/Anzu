// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `epoll(7)` implementation.
//!
//! Supports `epoll_create1`, `EPOLL_CTL_ADD`/`MOD`/`DEL`, level-triggered and
//! edge-triggered (`EPOLLET`) delivery, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`,
//! `epoll_pwait` timeouts and `maxevents`, signal interruption (`EINTR`),
//! nested `epoll` instances with Linux's loop and depth (`ELOOP`) checks, and
//! automatic interest removal when a watched object is closed.
//!
//! Event masks, control operations and the arm64 `epoll_event` layout come
//! from `anzu_abi::uapi`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::{align_of, offset_of, size_of};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anzu_abi::errno::{EBADF, EEXIST, EINTR, EINVAL, ELOOP, ENOENT, EPERM};
use anzu_abi::uapi::{
    self, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLERR, EPOLLET,
    EPOLLEXCLUSIVE, EPOLLHUP, EPOLLIN, EPOLLMSG, EPOLLNVAL, EPOLLONESHOT, EPOLLOUT, EPOLLPRI,
    EPOLLRDBAND, EPOLLRDHUP, EPOLLRDNORM, EPOLLWRBAND, EPOLLWRNORM,
};

use crate::waitq::{
    Pollable, PollableId, WaitCallback, WaitEvent, WaitKey, WaitQueue, WaitResult, Waiter,
};

/// Maximum nesting depth of `epoll` instances (see `man 2 epoll_ctl`:
/// nesting deeper than 5 returns `ELOOP`).
pub const MAX_NESTING_DEPTH: usize = 5;

const ALWAYS_EVENTS: u32 = EPOLLERR | EPOLLHUP;

const EVENT_MASK_BITS: u32 = EPOLLIN
    | EPOLLPRI
    | EPOLLOUT
    | EPOLLERR
    | EPOLLHUP
    | EPOLLNVAL
    | EPOLLRDNORM
    | EPOLLRDBAND
    | EPOLLWRNORM
    | EPOLLWRBAND
    | EPOLLMSG
    | EPOLLRDHUP;

/// Flags Linux permits together with `EPOLLEXCLUSIVE`.
const EXCLUSIVE_ALLOWED_BITS: u32 =
    EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLPRI | EPOLLERR | EPOLLHUP | EPOLLET | EPOLLEXCLUSIVE;

/// Serializes epoll-watches-epoll graph checks and updates so concurrent
/// `EPOLL_CTL_ADD` calls on two epoll instances cannot race into a cycle or
/// deadlock. Lock order: `EPOLL_GRAPH_LOCK` -> single `Epoll::state` ->
/// `WaitQueue`.
static EPOLL_GRAPH_LOCK: Mutex<()> = Mutex::new(());

/// Safe Rust representation of arm64 Linux `struct epoll_event`
/// (16 bytes, 8-byte aligned, not packed).
///
/// Compile-time assertions verify that its size, alignment and field offsets
/// match [`anzu_abi::uapi::epoll_event`] (generated from bionic's arm64
/// `linux/eventpoll.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

const _: () = {
    assert!(size_of::<EpollEvent>() == 16);
    assert!(align_of::<EpollEvent>() == 8);
    assert!(offset_of!(EpollEvent, events) == 0);
    assert!(offset_of!(EpollEvent, data) == 8);

    assert!(size_of::<EpollEvent>() == size_of::<uapi::epoll_event>());
    assert!(align_of::<EpollEvent>() == align_of::<uapi::epoll_event>());
    assert!(offset_of!(EpollEvent, events) == offset_of!(uapi::epoll_event, events));
    assert!(offset_of!(EpollEvent, data) == offset_of!(uapi::epoll_event, data));
};

impl EpollEvent {
    /// Creates an [`EpollEvent`] with the given event mask and user data.
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }

    /// Converts to the raw C ABI [`uapi::epoll_event`].
    pub const fn to_uapi(self) -> uapi::epoll_event {
        uapi::epoll_event {
            events: self.events,
            data: uapi::epoll_data { u64_: self.data },
        }
    }

    /// Converts from a raw C ABI [`uapi::epoll_event`].
    pub const fn from_uapi(raw: uapi::epoll_event) -> Self {
        Self {
            events: raw.events,
            // SAFETY: all variants of `epoll_data` are 8-byte plain integers/pointers
            // initialized together as the raw 64-bit user payload.
            data: unsafe { raw.data.u64_ },
        }
    }
}

impl From<uapi::epoll_event> for EpollEvent {
    fn from(raw: uapi::epoll_event) -> Self {
        Self::from_uapi(raw)
    }
}

impl From<EpollEvent> for uapi::epoll_event {
    fn from(ev: EpollEvent) -> Self {
        ev.to_uapi()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct EpollKey {
    fd: i32,
    id: PollableId,
}

struct Interest {
    target: Weak<dyn Pollable>,
    wait_key: Option<WaitKey>,
    event_mask: u32,
    edge_triggered: bool,
    oneshot: bool,
    exclusive: bool,
    disabled: bool,
    data: u64,
    in_ready: bool,
}

struct ParentLink {
    fd: i32,
    parent_id: PollableId,
    parent: Weak<Epoll>,
}

#[derive(Default)]
struct EpollState {
    closed: bool,
    interests: HashMap<EpollKey, Interest>,
    ready_queue: VecDeque<EpollKey>,
    parents: Vec<ParentLink>,
}

/// A host-neutral Linux `epoll` instance.
///
/// Implements [`Pollable`] so an `epoll` instance can itself be monitored by
/// another `epoll` instance.
pub struct Epoll {
    self_weak: Weak<Self>,
    cloexec: bool,
    state: Mutex<EpollState>,
    waitq: WaitQueue,
}

impl Epoll {
    /// Creates a new `epoll` instance as in `epoll_create1(flags)`.
    ///
    /// Accepts `0` or `EPOLL_CLOEXEC`; any other flag returns `EINVAL`.
    pub fn create1(flags: u32) -> Result<Arc<Self>, i64> {
        if flags & !EPOLL_CLOEXEC != 0 {
            return Err(EINVAL);
        }
        Ok(Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            cloexec: flags & EPOLL_CLOEXEC != 0,
            state: Mutex::new(EpollState::default()),
            waitq: WaitQueue::new(),
        }))
    }

    /// Reports whether `EPOLL_CLOEXEC` was set at creation.
    pub fn is_cloexec(&self) -> bool {
        self.cloexec
    }

    /// Number of currently active entries in the interest list.
    pub fn interest_count(&self) -> usize {
        self.state.lock().unwrap().interests.len()
    }

    /// Closes this `epoll` instance, unregistering all interests and waking
    /// any waiters.
    pub fn close(&self) {
        let removed = {
            let _graph = EPOLL_GRAPH_LOCK.lock().unwrap();
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            st.ready_queue.clear();
            st.parents.clear();
            std::mem::take(&mut st.interests)
        };
        self.detach_interests(removed);
        self.waitq.close();
    }

    /// Dispatches `epoll_ctl(epfd, op, fd, event)`.
    pub fn ctl(
        &self,
        op: u32,
        fd: i32,
        target: &Arc<dyn Pollable>,
        event: Option<EpollEvent>,
    ) -> Result<(), i64> {
        match op {
            EPOLL_CTL_ADD => {
                let ev = event.ok_or(EINVAL)?;
                self.ctl_add(fd, target, ev)
            }
            EPOLL_CTL_MOD => {
                let ev = event.ok_or(EINVAL)?;
                self.ctl_mod(fd, target, ev)
            }
            EPOLL_CTL_DEL => self.ctl_del(fd, target),
            _ => Err(EINVAL),
        }
    }

    /// Adds `(fd, target)` to the interest list (`EPOLL_CTL_ADD`).
    pub fn ctl_add(
        &self,
        fd: i32,
        target: &Arc<dyn Pollable>,
        event: EpollEvent,
    ) -> Result<(), i64> {
        if target.poll_id() == self.poll_id() {
            return Err(EINVAL);
        }
        if !target.supports_poll() {
            return Err(EPERM);
        }

        let exclusive = event.events & EPOLLEXCLUSIVE != 0;
        let target_epoll = target.as_epoll();
        if exclusive && (target_epoll.is_some() || (event.events & !EXCLUSIVE_ALLOWED_BITS != 0)) {
            return Err(EINVAL);
        }

        let key = EpollKey {
            fd,
            id: target.poll_id(),
        };
        let event_mask = (event.events & EVENT_MASK_BITS) | ALWAYS_EVENTS;
        let edge_triggered = event.events & EPOLLET != 0;
        let oneshot = event.events & EPOLLONESHOT != 0;

        // Serialize epoll-in-epoll topology checks and insertion.
        let _graph_guard = target_epoll.map(|_| EPOLL_GRAPH_LOCK.lock().unwrap());
        if let Some(child_ep) = target_epoll {
            if child_ep.can_reach(self.poll_id()) {
                return Err(ELOOP);
            }
            let depth = self.max_ancestor_depth() + 1 + child_ep.max_descendant_depth();
            if depth > MAX_NESTING_DEPTH {
                return Err(ELOOP);
            }
        }

        {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            if st.interests.contains_key(&key) {
                return Err(EEXIST);
            }
            st.interests.insert(
                key,
                Interest {
                    target: Arc::downgrade(target),
                    wait_key: None,
                    event_mask,
                    edge_triggered,
                    oneshot,
                    exclusive,
                    disabled: false,
                    data: event.data,
                    in_ready: false,
                },
            );
        }

        if let Some(child_ep) = target_epoll {
            child_ep.add_parent(fd, self.poll_id(), self.self_weak.clone());
        }

        // Release graph lock before registering callbacks or polling target.
        drop(_graph_guard);

        let cb = self.make_callback(key);
        let Some(wait_key) = target.register_waiter(event_mask, exclusive, cb) else {
            // Target was closed concurrently; roll back our interest entry.
            let _graph_guard = target_epoll.map(|_| EPOLL_GRAPH_LOCK.lock().unwrap());
            {
                let mut st = self.state.lock().unwrap();
                st.interests.remove(&key);
                st.ready_queue.retain(|k| *k != key);
            }
            if let Some(child_ep) = target_epoll {
                child_ep.remove_parent(fd, self.poll_id());
            }
            return Err(EBADF);
        };

        let revents = target.poll_events();

        let mut should_notify = false;
        let mut stale_wait_key = None;
        {
            let mut st = self.state.lock().unwrap();
            if let Some(entry) = st.interests.get_mut(&key) {
                entry.wait_key = Some(wait_key);
                if !entry.disabled && (revents & entry.event_mask) != 0 {
                    if !entry.in_ready {
                        entry.in_ready = true;
                        st.ready_queue.push_back(key);
                    }
                    should_notify = true;
                }
            } else {
                stale_wait_key = Some(wait_key);
            }
        }

        if let Some(wk) = stale_wait_key {
            target.unregister_waiter(wk);
        }
        if should_notify {
            self.waitq.notify(EPOLLIN);
        }
        Ok(())
    }

    /// Modifies an existing interest (`EPOLL_CTL_MOD`), re-arming `EPOLLONESHOT`
    /// if it was previously disabled.
    pub fn ctl_mod(
        &self,
        fd: i32,
        target: &Arc<dyn Pollable>,
        event: EpollEvent,
    ) -> Result<(), i64> {
        if event.events & EPOLLEXCLUSIVE != 0 {
            return Err(EINVAL);
        }
        if target.poll_id() == self.poll_id() {
            return Err(EINVAL);
        }

        let key = EpollKey {
            fd,
            id: target.poll_id(),
        };
        let new_mask = (event.events & EVENT_MASK_BITS) | ALWAYS_EVENTS;
        let new_et = event.events & EPOLLET != 0;
        let new_oneshot = event.events & EPOLLONESHOT != 0;

        let old_wait_key = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let Some(entry) = st.interests.get_mut(&key) else {
                return Err(ENOENT);
            };
            if entry.exclusive {
                return Err(EINVAL);
            }
            let mask_changed = entry.event_mask != new_mask;
            entry.event_mask = new_mask;
            entry.edge_triggered = new_et;
            entry.oneshot = new_oneshot;
            entry.disabled = false;
            entry.data = event.data;
            if mask_changed {
                entry.wait_key.take()
            } else {
                None
            }
        };

        if let Some(old_wk) = old_wait_key {
            target.unregister_waiter(old_wk);
            let cb = self.make_callback(key);
            let Some(new_wk) = target.register_waiter(new_mask, false, cb) else {
                let mut st = self.state.lock().unwrap();
                st.interests.remove(&key);
                st.ready_queue.retain(|k| *k != key);
                return Err(ENOENT);
            };
            let mut stale = None;
            {
                let mut st = self.state.lock().unwrap();
                if let Some(entry) = st.interests.get_mut(&key) {
                    entry.wait_key = Some(new_wk);
                } else {
                    stale = Some(new_wk);
                }
            }
            if let Some(wk) = stale {
                target.unregister_waiter(wk);
            }
        }

        let revents = target.poll_events();
        let mut should_notify = false;
        {
            let mut st = self.state.lock().unwrap();
            if let Some(entry) = st.interests.get_mut(&key)
                && !entry.disabled
                && (revents & entry.event_mask) != 0
            {
                if !entry.in_ready {
                    entry.in_ready = true;
                    st.ready_queue.push_back(key);
                }
                should_notify = true;
            }
        }
        if should_notify {
            self.waitq.notify(EPOLLIN);
        }
        Ok(())
    }

    /// Removes `(fd, target)` from the interest list (`EPOLL_CTL_DEL`).
    pub fn ctl_del(&self, fd: i32, target: &Arc<dyn Pollable>) -> Result<(), i64> {
        if target.poll_id() == self.poll_id() {
            return Err(EINVAL);
        }

        let key = EpollKey {
            fd,
            id: target.poll_id(),
        };
        let target_epoll = target.as_epoll();
        let _graph_guard = target_epoll.map(|_| EPOLL_GRAPH_LOCK.lock().unwrap());

        let wait_key = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let Some(entry) = st.interests.remove(&key) else {
                return Err(ENOENT);
            };
            st.ready_queue.retain(|k| *k != key);
            entry.wait_key
        };

        if let Some(child_ep) = target_epoll {
            child_ep.remove_parent(fd, self.poll_id());
        }
        drop(_graph_guard);

        if let Some(wk) = wait_key {
            target.unregister_waiter(wk);
        }
        Ok(())
    }

    /// Waits for events with millisecond timeout semantics matching
    /// `epoll_pwait(2)`:
    ///
    /// - `timeout_ms < 0`: wait indefinitely;
    /// - `timeout_ms == 0`: return immediately;
    /// - `timeout_ms > 0`: wait up to `timeout_ms` milliseconds.
    pub fn pwait(
        &self,
        events: &mut [EpollEvent],
        timeout_ms: i32,
        waiter: Option<&Waiter>,
    ) -> Result<usize, i64> {
        let timeout = if timeout_ms < 0 {
            None
        } else {
            Some(Duration::from_millis(timeout_ms as u64))
        };
        self.wait(events, timeout, waiter)
    }

    /// Waits for up to `maxevents` ready events, calling `emit(index, event)`
    /// for each event before committing `EPOLLONESHOT` disarming or `EPOLLET`
    /// consumption.
    ///
    /// If `emit` returns `Err(e)`, the failed event is placed back on the ready
    /// queue without disabling `EPOLLONESHOT` or consuming `EPOLLET`. Matches
    /// Linux `ep_send_events`: if at least one event was already emitted,
    /// returns `Ok(delivered)`; otherwise returns `Err(e)`.
    pub fn pwait_with<F>(
        &self,
        maxevents: usize,
        timeout_ms: i32,
        waiter: Option<&Waiter>,
        emit: F,
    ) -> Result<usize, i64>
    where
        F: FnMut(usize, EpollEvent) -> Result<(), i64>,
    {
        let timeout = if timeout_ms < 0 {
            None
        } else {
            Some(Duration::from_millis(timeout_ms as u64))
        };
        self.wait_with(maxevents, timeout, waiter, emit)
    }

    /// Waits for ready events, filling up to `events.len()` (`maxevents`)
    /// entries.
    ///
    /// Returns `EINVAL` if `events` is empty or exceeds Linux's `maxevents`
    /// limit, `EINTR` if `waiter` is interrupted while waiting, or `Ok(n)`
    /// with the number of delivered events (`0` on timeout).
    pub fn wait(
        &self,
        events: &mut [EpollEvent],
        timeout: Option<Duration>,
        waiter: Option<&Waiter>,
    ) -> Result<usize, i64> {
        self.wait_with(events.len(), timeout, waiter, |i, ev| {
            events[i] = ev;
            Ok(())
        })
    }

    /// Waits for up to `maxevents` ready events, emitting each event via `emit`
    /// before committing its delivery state.
    pub fn wait_with<F>(
        &self,
        maxevents: usize,
        timeout: Option<Duration>,
        waiter: Option<&Waiter>,
        mut emit: F,
    ) -> Result<usize, i64>
    where
        F: FnMut(usize, EpollEvent) -> Result<(), i64>,
    {
        let max_allowed = (i32::MAX as usize) / size_of::<EpollEvent>();
        if maxevents == 0 || maxevents > max_allowed {
            return Err(EINVAL);
        }

        let deadline = timeout.map(|d| Instant::now() + d);
        let mut owned_waiter: Option<Waiter> = None;

        loop {
            let n = self.collect_ready_with(maxevents, &mut emit)?;
            if n > 0 {
                return Ok(n);
            }

            if timeout == Some(Duration::ZERO) {
                return Ok(0);
            }
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Ok(0);
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return Err(EINTR);
            }

            w.reset_notified();
            let Some(wait_key) = self.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check readiness after registering to avoid losing an event
            // that arrived concurrently.
            match self.collect_ready_with(maxevents, &mut emit) {
                Err(e) => {
                    self.waitq.unregister(wait_key);
                    return Err(e);
                }
                Ok(n) if n > 0 => {
                    self.waitq.unregister(wait_key);
                    return Ok(n);
                }
                Ok(_) => {}
            }

            let res = w.wait_until(deadline);
            self.waitq.unregister(wait_key);

            match res {
                WaitResult::Interrupted => return Err(EINTR),
                WaitResult::TimedOut => return self.collect_ready_with(maxevents, &mut emit),
                WaitResult::Notified => {}
            }
        }
    }

    fn collect_ready_with<F>(&self, maxevents: usize, emit: &mut F) -> Result<usize, i64>
    where
        F: FnMut(usize, EpollEvent) -> Result<(), i64>,
    {
        let to_scan = {
            let st = self.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            st.ready_queue.len()
        };

        let mut delivered = 0;
        let mut remaining_ready = false;

        for _ in 0..to_scan {
            if delivered >= maxevents {
                remaining_ready = !self.state.lock().unwrap().ready_queue.is_empty();
                break;
            }

            let candidate = {
                let mut st = self.state.lock().unwrap();
                let Some(key) = st.ready_queue.pop_front() else {
                    break;
                };
                let Some(entry) = st.interests.get_mut(&key) else {
                    continue;
                };
                entry.in_ready = false;
                if entry.disabled {
                    continue;
                }
                let Some(target) = entry.target.upgrade() else {
                    st.interests.remove(&key);
                    continue;
                };
                (
                    key,
                    target,
                    entry.event_mask,
                    entry.data,
                    entry.edge_triggered,
                    entry.oneshot,
                )
            };

            let (key, target, mask, data, edge_triggered, oneshot) = candidate;
            let revents = target.poll_events() & mask;
            if revents == 0 {
                continue;
            }

            let ev = EpollEvent::new(revents, data);
            if let Err(e) = emit(delivered, ev) {
                let mut st = self.state.lock().unwrap();
                if let Some(entry) = st.interests.get_mut(&key)
                    && !entry.disabled
                    && !entry.in_ready
                {
                    entry.in_ready = true;
                    st.ready_queue.push_front(key);
                }
                drop(st);
                self.waitq.notify(EPOLLIN);
                return if delivered > 0 { Ok(delivered) } else { Err(e) };
            }

            delivered += 1;

            let mut st = self.state.lock().unwrap();
            if let Some(entry) = st.interests.get_mut(&key) {
                if oneshot {
                    entry.disabled = true;
                } else if !edge_triggered && !entry.in_ready {
                    // Level-triggered: re-queue at the back for round-robin
                    // fairness when `maxevents` is smaller than the ready set.
                    entry.in_ready = true;
                    st.ready_queue.push_back(key);
                }
            }
        }

        if remaining_ready {
            self.waitq.notify(EPOLLIN);
        }

        Ok(delivered)
    }

    fn make_callback(&self, key: EpollKey) -> WaitCallback {
        let ep_weak = self.self_weak.clone();
        Arc::new(move |event| {
            let Some(ep) = ep_weak.upgrade() else {
                return;
            };
            match event {
                WaitEvent::Ready(mask) => {
                    let should_notify = {
                        let mut st = ep.state.lock().unwrap();
                        if st.closed {
                            false
                        } else if let Some(entry) = st.interests.get_mut(&key) {
                            if !entry.disabled && (mask & entry.event_mask) != 0 {
                                if !entry.in_ready {
                                    entry.in_ready = true;
                                    st.ready_queue.push_back(key);
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_notify {
                        ep.waitq.notify(EPOLLIN);
                    }
                }
                WaitEvent::Closed => {
                    let mut st = ep.state.lock().unwrap();
                    st.interests.remove(&key);
                    st.ready_queue.retain(|k| *k != key);
                }
            }
        })
    }

    fn detach_interests(&self, interests: HashMap<EpollKey, Interest>) {
        for (key, entry) in interests {
            if let Some(target) = entry.target.upgrade() {
                if let Some(wk) = entry.wait_key {
                    target.unregister_waiter(wk);
                }
                if let Some(child_ep) = target.as_epoll() {
                    child_ep.remove_parent(key.fd, self.poll_id());
                }
            }
        }
    }

    fn add_parent(&self, fd: i32, parent_id: PollableId, parent: Weak<Epoll>) {
        let mut st = self.state.lock().unwrap();
        st.parents.retain(|p| p.parent.strong_count() > 0);
        st.parents.push(ParentLink {
            fd,
            parent_id,
            parent,
        });
    }

    fn remove_parent(&self, fd: i32, parent_id: PollableId) {
        let mut st = self.state.lock().unwrap();
        if let Some(pos) = st
            .parents
            .iter()
            .position(|p| p.fd == fd && p.parent_id == parent_id)
        {
            st.parents.remove(pos);
        }
    }

    /// Returns all currently live child `Epoll` instances watched by `self`.
    fn child_epolls(&self) -> Vec<Arc<Epoll>> {
        let targets: Vec<Arc<dyn Pollable>> = {
            let st = self.state.lock().unwrap();
            st.interests
                .values()
                .filter_map(|i| i.target.upgrade())
                .collect()
        };
        targets
            .into_iter()
            .filter_map(|t| t.as_epoll().and_then(|e| e.self_weak.upgrade()))
            .collect()
    }

    /// Returns all currently live parent `Epoll` instances watching `self`.
    fn parent_epolls(&self) -> Vec<Arc<Epoll>> {
        let mut st = self.state.lock().unwrap();
        st.parents.retain(|p| p.parent.strong_count() > 0);
        st.parents
            .iter()
            .filter_map(|p| p.parent.upgrade())
            .collect()
    }

    /// Checks whether `target_id` is reachable from `self` via child `epoll`
    /// links. Caller must hold `EPOLL_GRAPH_LOCK`.
    fn can_reach(&self, target_id: PollableId) -> bool {
        let mut visited = HashSet::new();
        let mut stack = self.child_epolls();
        while let Some(node) = stack.pop() {
            let id = node.poll_id();
            if id == target_id {
                return true;
            }
            if visited.insert(id) {
                stack.extend(node.child_epolls());
            }
        }
        false
    }

    /// Longest directed path of child `epoll` edges starting from `self`
    /// (`0` if `self` watches no `epoll` instances). Caller must hold
    /// `EPOLL_GRAPH_LOCK`.
    fn max_descendant_depth(&self) -> usize {
        fn dfs(node: &Epoll, memo: &mut HashMap<PollableId, usize>) -> usize {
            let id = node.poll_id();
            if let Some(&d) = memo.get(&id) {
                return d;
            }
            let mut best = 0;
            for child in node.child_epolls() {
                best = best.max(1 + dfs(&child, memo));
            }
            memo.insert(id, best);
            best
        }
        dfs(self, &mut HashMap::new())
    }

    /// Longest directed path of parent `epoll` edges ending at `self`
    /// (`0` if no `epoll` watches `self`). Caller must hold `EPOLL_GRAPH_LOCK`.
    fn max_ancestor_depth(&self) -> usize {
        fn dfs(node: &Epoll, memo: &mut HashMap<PollableId, usize>) -> usize {
            let id = node.poll_id();
            if let Some(&d) = memo.get(&id) {
                return d;
            }
            let mut best = 0;
            for parent in node.parent_epolls() {
                best = best.max(1 + dfs(&parent, memo));
            }
            memo.insert(id, best);
            best
        }
        dfs(self, &mut HashMap::new())
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            st.ready_queue.clear();
            st.parents.clear();
            std::mem::take(&mut st.interests)
        };
        self.detach_interests(removed);
        self.waitq.close();
    }
}

impl Pollable for Epoll {
    fn poll_id(&self) -> PollableId {
        self.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        let candidates: Vec<(Arc<dyn Pollable>, u32)> = {
            let st = self.state.lock().unwrap();
            if st.closed {
                return 0;
            }
            st.ready_queue
                .iter()
                .filter_map(|key| {
                    let entry = st.interests.get(key)?;
                    if entry.disabled {
                        return None;
                    }
                    let target = entry.target.upgrade()?;
                    Some((target, entry.event_mask))
                })
                .collect()
        };

        for (target, mask) in candidates {
            if (target.poll_events() & mask) != 0 {
                return EPOLLIN;
            }
        }
        0
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.waitq.unregister(key);
    }

    fn as_epoll(&self) -> Option<&Epoll> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    use anzu_abi::uapi::EFD_NONBLOCK;

    use crate::eventfd::EventFd;

    /// Synthetic pollable for testing `EPOLLERR`, `EPOLLHUP`, `EPOLLRDHUP`,
    /// `EPOLLPRI`, and `supports_poll() == false` (`EPERM`).
    struct MockPollable {
        events: AtomicU32,
        pollable: bool,
        waitq: WaitQueue,
    }

    impl MockPollable {
        fn new(events: u32, pollable: bool) -> Arc<Self> {
            Arc::new(Self {
                events: AtomicU32::new(events),
                pollable,
                waitq: WaitQueue::new(),
            })
        }

        fn set_events(&self, events: u32) {
            self.events.store(events, Ordering::SeqCst);
            self.waitq.notify(events);
        }
    }

    impl Pollable for MockPollable {
        fn poll_id(&self) -> PollableId {
            self.waitq.id()
        }

        fn poll_events(&self) -> u32 {
            self.events.load(Ordering::SeqCst)
        }

        fn register_waiter(
            &self,
            mask: u32,
            exclusive: bool,
            callback: WaitCallback,
        ) -> Option<WaitKey> {
            self.waitq.register(mask, exclusive, callback)
        }

        fn unregister_waiter(&self, key: WaitKey) {
            self.waitq.unregister(key);
        }

        fn supports_poll(&self) -> bool {
            self.pollable
        }
    }

    fn as_pollable<T: Pollable + 'static>(arc: &Arc<T>) -> Arc<dyn Pollable> {
        Arc::clone(arc) as Arc<dyn Pollable>
    }

    #[test]
    fn arm64_epoll_event_layout_and_round_trip() {
        assert_eq!(size_of::<EpollEvent>(), 16);
        assert_eq!(align_of::<EpollEvent>(), 8);
        assert_eq!(offset_of!(EpollEvent, events), 0);
        assert_eq!(offset_of!(EpollEvent, data), 8);

        let ev = EpollEvent::new(EPOLLIN | EPOLLRDHUP, 0x0123_4567_89ab_cdef);
        let raw: uapi::epoll_event = ev.into();
        let back: EpollEvent = raw.into();
        assert_eq!(back, ev);
    }

    #[test]
    fn create_and_ctl_errors() {
        assert_eq!(Epoll::create1(1 << 30).err(), Some(EINVAL));
        let ep = Epoll::create1(EPOLL_CLOEXEC).unwrap();
        assert!(ep.is_cloexec());

        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        let target = as_pollable(&efd);

        // Self-add returns EINVAL.
        let self_target = as_pollable(&ep);
        assert_eq!(
            ep.ctl_add(3, &self_target, EpollEvent::new(EPOLLIN, 3)),
            Err(EINVAL)
        );

        // Non-pollable object returns EPERM.
        let non_poll = MockPollable::new(0, false);
        assert_eq!(
            ep.ctl_add(4, &as_pollable(&non_poll), EpollEvent::new(EPOLLIN, 4)),
            Err(EPERM)
        );

        // MOD and DEL on absent entry return ENOENT.
        assert_eq!(
            ep.ctl_mod(5, &target, EpollEvent::new(EPOLLIN, 5)),
            Err(ENOENT)
        );
        assert_eq!(ep.ctl_del(5, &target), Err(ENOENT));

        // Duplicate ADD returns EEXIST.
        ep.ctl_add(5, &target, EpollEvent::new(EPOLLIN, 5)).unwrap();
        assert_eq!(
            ep.ctl_add(5, &target, EpollEvent::new(EPOLLIN, 5)),
            Err(EEXIST)
        );

        // Same open object under a different fd (like dup(2)) is allowed.
        ep.ctl_add(6, &target, EpollEvent::new(EPOLLIN, 6)).unwrap();
        assert_eq!(ep.interest_count(), 2);

        // Invalid op and missing event return EINVAL.
        assert_eq!(ep.ctl(99, 5, &target, None), Err(EINVAL));
        assert_eq!(ep.ctl(EPOLL_CTL_ADD, 7, &target, None), Err(EINVAL));
        assert_eq!(ep.ctl(EPOLL_CTL_MOD, 5, &target, None), Err(EINVAL));

        // Empty events slice (maxevents == 0) returns EINVAL.
        let mut empty: [EpollEvent; 0] = [];
        assert_eq!(ep.pwait(&mut empty, 0, None), Err(EINVAL));

        // EPOLLEXCLUSIVE rules: rejected in MOD, cannot be combined with ONESHOT,
        // and cannot be added for an epoll fd.
        assert_eq!(
            ep.ctl_mod(5, &target, EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE, 5)),
            Err(EINVAL)
        );
        assert_eq!(
            ep.ctl_add(
                8,
                &target,
                EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE | EPOLLONESHOT, 8)
            ),
            Err(EINVAL)
        );
        let ep2 = Epoll::create1(0).unwrap();
        assert_eq!(
            ep.ctl_add(
                9,
                &as_pollable(&ep2),
                EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE, 9)
            ),
            Err(EINVAL)
        );
        // Valid EPOLLEXCLUSIVE add, followed by forbidden MOD.
        ep.ctl_add(10, &target, EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE, 10))
            .unwrap();
        assert_eq!(
            ep.ctl_mod(10, &target, EpollEvent::new(EPOLLIN, 10)),
            Err(EINVAL)
        );
        ep.ctl_del(10, &target).unwrap();
    }

    #[test]
    fn level_triggered_versus_edge_triggered() {
        let ep_lt = Epoll::create1(0).unwrap();
        let ep_et = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        let target = as_pollable(&efd);

        ep_lt
            .ctl_add(10, &target, EpollEvent::new(EPOLLIN, 10))
            .unwrap();
        ep_et
            .ctl_add(10, &target, EpollEvent::new(EPOLLIN | EPOLLET, 20))
            .unwrap();

        let mut out = [EpollEvent::default(); 4];
        assert_eq!(ep_lt.pwait(&mut out, 0, None), Ok(0));
        assert_eq!(ep_et.pwait(&mut out, 0, None), Ok(0));

        // Write once: both LT and ET report EPOLLIN.
        efd.write_u64(1, None).unwrap();
        assert_eq!(ep_lt.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 10));
        assert_eq!(ep_et.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 20));

        // Without draining the eventfd: LT keeps reporting, ET stays silent.
        assert_eq!(ep_lt.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(ep_et.pwait(&mut out, 0, None), Ok(0));

        // Another write produces a fresh edge for ET.
        efd.write_u64(1, None).unwrap();
        assert_eq!(ep_et.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 20));
        assert_eq!(ep_et.pwait(&mut out, 0, None), Ok(0));

        // After draining, LT goes silent too.
        assert_eq!(efd.read_u64(None), Ok(2));
        assert_eq!(ep_lt.pwait(&mut out, 0, None), Ok(0));
    }

    #[test]
    fn oneshot_disarms_and_mod_rearms() {
        let ep = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(1, EFD_NONBLOCK).unwrap());
        let target = as_pollable(&efd);

        ep.ctl_add(7, &target, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 100))
            .unwrap();

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 100));

        // Disarmed: even another write does not wake it.
        efd.write_u64(1, None).unwrap();
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));

        // Re-arm with EPOLL_CTL_MOD and new user data.
        ep.ctl_mod(7, &target, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 200))
            .unwrap();
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 200));
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));

        // DEL stops further notifications altogether.
        ep.ctl_del(7, &target).unwrap();
        assert_eq!(ep.ctl_del(7, &target), Err(ENOENT));
        efd.write_u64(1, None).unwrap();
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));
    }

    #[test]
    fn always_reports_err_hup_and_supports_pri_rdhup_out() {
        let ep = Epoll::create1(0).unwrap();
        let mock = MockPollable::new(0, true);
        // Only subscribe to EPOLLPRI | EPOLLRDHUP | EPOLLOUT.
        ep.ctl_add(
            1,
            &as_pollable(&mock),
            EpollEvent::new(EPOLLPRI | EPOLLRDHUP | EPOLLOUT, 1),
        )
        .unwrap();

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));

        // EPOLLERR and EPOLLHUP are delivered even though not requested.
        mock.set_events(EPOLLERR | EPOLLHUP);
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLERR | EPOLLHUP, 1));

        // EPOLLPRI, EPOLLRDHUP, EPOLLOUT are delivered; unsubscribed EPOLLIN is masked out.
        mock.set_events(EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLOUT);
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLPRI | EPOLLRDHUP | EPOLLOUT, 1));
    }

    #[test]
    fn blocking_wait_timeout_and_maxevents_round_robin() {
        let ep = Epoll::create1(0).unwrap();
        let efd1 = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        let efd2 = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        ep.ctl_add(1, &as_pollable(&efd1), EpollEvent::new(EPOLLIN, 1))
            .unwrap();
        ep.ctl_add(2, &as_pollable(&efd2), EpollEvent::new(EPOLLIN, 2))
            .unwrap();

        let mut one = [EpollEvent::default(); 1];
        let start = Instant::now();
        assert_eq!(ep.pwait(&mut one, 25, None), Ok(0));
        assert!(start.elapsed() >= Duration::from_millis(15));

        // Wake a blocked thread from another thread.
        let ep_t = Arc::clone(&ep);
        let handle = thread::spawn(move || {
            let mut buf = [EpollEvent::default(); 2];
            let n = ep_t.pwait(&mut buf, 2_000, None)?;
            Ok::<_, i64>((n, buf[0]))
        });
        thread::sleep(Duration::from_millis(20));
        efd1.write_u64(1, None).unwrap();
        let (n, ev) = handle.join().unwrap().unwrap();
        assert_eq!(n, 1);
        assert_eq!(ev, EpollEvent::new(EPOLLIN, 1));

        // Make both ready and poll with maxevents == 1: round-robin returns both.
        efd2.write_u64(1, None).unwrap();
        assert_eq!(ep.pwait(&mut one, 0, None), Ok(1));
        let first = one[0].data;
        assert_eq!(ep.pwait(&mut one, 0, None), Ok(1));
        let second = one[0].data;
        assert_ne!(first, second);
        assert!((first == 1 && second == 2) || (first == 2 && second == 1));
    }

    #[test]
    fn interrupting_blocked_epoll_pwait_returns_eintr() {
        let ep = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        ep.ctl_add(3, &as_pollable(&efd), EpollEvent::new(EPOLLIN, 3))
            .unwrap();

        let waiter = Arc::new(Waiter::new());
        let interrupter = waiter.interrupter();
        let ep_t = Arc::clone(&ep);
        let waiter_t = Arc::clone(&waiter);

        let handle = thread::spawn(move || {
            let mut out = [EpollEvent::default(); 4];
            ep_t.pwait(&mut out, -1, Some(&waiter_t))
        });

        thread::sleep(Duration::from_millis(20));
        interrupter.interrupt();

        assert_eq!(handle.join().unwrap(), Err(EINTR));
    }

    #[test]
    fn nested_epoll_propagates_readiness_and_drains_cleanly() {
        let outer = Epoll::create1(0).unwrap();
        let inner = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());

        inner
            .ctl_add(10, &as_pollable(&efd), EpollEvent::new(EPOLLIN, 10))
            .unwrap();
        outer
            .ctl_add(20, &as_pollable(&inner), EpollEvent::new(EPOLLIN, 20))
            .unwrap();

        // Block on `outer` in another thread and wake via `efd`.
        let outer_t = Arc::clone(&outer);
        let handle = thread::spawn(move || {
            let mut out = [EpollEvent::default(); 2];
            let n = outer_t.pwait(&mut out, 2_000, None)?;
            Ok::<_, i64>((n, out[0]))
        });

        thread::sleep(Duration::from_millis(20));
        efd.write_u64(1, None).unwrap();

        let (n, ev) = handle.join().unwrap().unwrap();
        assert_eq!(n, 1);
        assert_eq!(ev, EpollEvent::new(EPOLLIN, 20));

        // Drain via inner + eventfd; afterwards outer must not report stale readiness.
        let mut out = [EpollEvent::default(); 2];
        assert_eq!(inner.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 10));
        assert_eq!(efd.read_u64(None), Ok(1));

        assert_eq!(outer.pwait(&mut out, 0, None), Ok(0));

        // A subsequent write wakes outer again cleanly.
        efd.write_u64(1, None).unwrap();
        assert_eq!(outer.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 20));
    }

    #[test]
    fn nested_epoll_loop_and_depth_checks_return_eloop() {
        // Direct 2-cycle: ep1 -> ep2, then ep2 -> ep1 must fail with ELOOP.
        let ep1 = Epoll::create1(0).unwrap();
        let ep2 = Epoll::create1(0).unwrap();
        ep1.ctl_add(1, &as_pollable(&ep2), EpollEvent::new(EPOLLIN, 1))
            .unwrap();
        assert_eq!(
            ep2.ctl_add(2, &as_pollable(&ep1), EpollEvent::new(EPOLLIN, 2)),
            Err(ELOOP)
        );

        // 3-cycle: ep1 -> ep2 -> ep3, then ep3 -> ep1 must fail with ELOOP.
        let ep3 = Epoll::create1(0).unwrap();
        ep2.ctl_add(3, &as_pollable(&ep3), EpollEvent::new(EPOLLIN, 3))
            .unwrap();
        assert_eq!(
            ep3.ctl_add(4, &as_pollable(&ep1), EpollEvent::new(EPOLLIN, 4)),
            Err(ELOOP)
        );

        // Depth limit: 5 nested hops (6 epoll instances) allowed, 6th hop returns ELOOP.
        let chain: Vec<Arc<Epoll>> = (0..7).map(|_| Epoll::create1(0).unwrap()).collect();
        for i in 0..MAX_NESTING_DEPTH {
            chain[i]
                .ctl_add(
                    i as i32 + 10,
                    &as_pollable(&chain[i + 1]),
                    EpollEvent::new(EPOLLIN, i as u64),
                )
                .unwrap();
        }
        assert_eq!(
            chain[MAX_NESTING_DEPTH].ctl_add(
                99,
                &as_pollable(&chain[MAX_NESTING_DEPTH + 1]),
                EpollEvent::new(EPOLLIN, 99),
            ),
            Err(ELOOP)
        );

        // Prepending at the root of a max-depth chain also returns ELOOP.
        let root = Epoll::create1(0).unwrap();
        assert_eq!(
            root.ctl_add(100, &as_pollable(&chain[0]), EpollEvent::new(EPOLLIN, 100)),
            Err(ELOOP)
        );

        // Joining two sub-chains whose combined depth exceeds MAX_NESTING_DEPTH returns ELOOP.
        let left: Vec<Arc<Epoll>> = (0..4).map(|_| Epoll::create1(0).unwrap()).collect();
        let right: Vec<Arc<Epoll>> = (0..4).map(|_| Epoll::create1(0).unwrap()).collect();
        for i in 0..3 {
            left[i]
                .ctl_add(
                    i as i32,
                    &as_pollable(&left[i + 1]),
                    EpollEvent::new(EPOLLIN, 0),
                )
                .unwrap();
            right[i]
                .ctl_add(
                    i as i32,
                    &as_pollable(&right[i + 1]),
                    EpollEvent::new(EPOLLIN, 0),
                )
                .unwrap();
        }
        // Combined depth would be 3 + 1 + 3 = 7 > 5.
        assert_eq!(
            left[3].ctl_add(50, &as_pollable(&right[0]), EpollEvent::new(EPOLLIN, 0)),
            Err(ELOOP)
        );
    }

    #[test]
    fn closing_or_dropping_watched_object_removes_interest() {
        let ep = Epoll::create1(0).unwrap();
        let mut out = [EpollEvent::default(); 2];

        // Case 1: explicit close() removes interest even while an Arc still exists.
        let efd1 = Arc::new(EventFd::new(1, EFD_NONBLOCK).unwrap());
        let t1 = as_pollable(&efd1);
        ep.ctl_add(1, &t1, EpollEvent::new(EPOLLIN, 1)).unwrap();
        assert_eq!(ep.interest_count(), 1);
        efd1.close();
        assert_eq!(ep.interest_count(), 0);
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));
        assert_eq!(ep.ctl_del(1, &t1), Err(ENOENT));

        // Case 2: dropping the last external Arc removes interest via WaitQueue::drop.
        {
            let efd2 = Arc::new(EventFd::new(1, EFD_NONBLOCK).unwrap());
            ep.ctl_add(2, &as_pollable(&efd2), EpollEvent::new(EPOLLIN, 2))
                .unwrap();
            assert_eq!(ep.interest_count(), 1);
        }
        assert_eq!(ep.interest_count(), 0);
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(0));

        // The freed fd number can immediately be reused for a new object.
        let efd3 = Arc::new(EventFd::new(1, EFD_NONBLOCK).unwrap());
        ep.ctl_add(2, &as_pollable(&efd3), EpollEvent::new(EPOLLIN, 3))
            .unwrap();
        assert_eq!(ep.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 3));
    }

    #[test]
    fn exclusive_epoll_wakes_single_waiter_per_event() {
        let ep1 = Epoll::create1(0).unwrap();
        let ep2 = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        let target = as_pollable(&efd);

        ep1.ctl_add(1, &target, EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE, 1))
            .unwrap();
        ep2.ctl_add(2, &target, EpollEvent::new(EPOLLIN | EPOLLEXCLUSIVE, 2))
            .unwrap();

        efd.write_u64(1, None).unwrap();
        let mut out = [EpollEvent::default(); 2];
        let n1 = ep1.pwait(&mut out, 0, None).unwrap();
        let n2 = ep2.pwait(&mut out, 0, None).unwrap();
        // Exactly one of the two exclusive epoll instances was notified.
        assert_eq!(n1 + n2, 1);
    }

    #[test]
    fn concurrent_oneshot_delivers_exactly_once() {
        let ep = Epoll::create1(0).unwrap();
        let efd = Arc::new(EventFd::new(0, EFD_NONBLOCK).unwrap());
        let target = as_pollable(&efd);
        ep.ctl_add(1, &target, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 42))
            .unwrap();

        for round in 0..5u64 {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let ep_t = Arc::clone(&ep);
                handles.push(thread::spawn(move || {
                    let mut out = [EpollEvent::default(); 2];
                    ep_t.pwait(&mut out, 60, None).unwrap()
                }));
            }
            thread::sleep(Duration::from_millis(10));
            efd.write_u64(1, None).unwrap();

            let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
            assert_eq!(
                total, 1,
                "round {round}: EPOLLONESHOT must wake exactly one waiter"
            );

            // Drain and re-arm for the next round.
            assert_eq!(efd.read_u64(None), Ok(1));
            ep.ctl_mod(1, &target, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 42))
                .unwrap();
        }
    }

    #[test]
    fn concurrent_cycle_adds_never_create_cycle_or_deadlock() {
        use std::sync::Barrier;

        for _ in 0..50 {
            let ep1 = Epoll::create1(0).unwrap();
            let ep2 = Epoll::create1(0).unwrap();
            let barrier = Arc::new(Barrier::new(2));

            let b1 = Arc::clone(&barrier);
            let a1 = Arc::clone(&ep1);
            let a2 = Arc::clone(&ep2);
            let t1 = thread::spawn(move || {
                b1.wait();
                a1.ctl_add(1, &as_pollable(&a2), EpollEvent::new(EPOLLIN, 1))
            });

            let b2 = Arc::clone(&barrier);
            let b_ep1 = Arc::clone(&ep1);
            let b_ep2 = Arc::clone(&ep2);
            let t2 = thread::spawn(move || {
                b2.wait();
                b_ep2.ctl_add(2, &as_pollable(&b_ep1), EpollEvent::new(EPOLLIN, 2))
            });

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert!(
                (r1 == Ok(()) && r2 == Err(ELOOP)) || (r1 == Err(ELOOP) && r2 == Ok(())),
                "expected one Ok and one ELOOP, got ({r1:?}, {r2:?})"
            );
        }
    }
    #[test]
    fn pwait_with_fault_preserves_oneshot_and_et_and_returns_partial_count() {
        const EFAULT: i64 = 14;

        // 1. EPOLLONESHOT fault on first event leaves it armed without EPOLL_CTL_MOD.
        let ep_one = Epoll::create1(0).unwrap();
        let efd1 = Arc::new(EventFd::new(1, 0).unwrap());
        let p1: Arc<dyn Pollable> = efd1.clone();
        ep_one
            .ctl_add(1, &p1, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 0x11))
            .unwrap();
        assert_eq!(
            ep_one.pwait_with(1, 0, None, |_, _| Err(EFAULT)),
            Err(EFAULT)
        );
        let mut out = [EpollEvent::default(); 2];
        assert_eq!(ep_one.pwait(&mut out[..1], 0, None), Ok(1));
        assert_eq!(out[0].data, 0x11);
        assert_eq!(ep_one.pwait(&mut out[..1], 0, None), Ok(0));

        // 2. EPOLLET fault on first event keeps readiness for retry without a new edge.
        let ep_et = Epoll::create1(0).unwrap();
        let efd2 = Arc::new(EventFd::new(1, 0).unwrap());
        let p2: Arc<dyn Pollable> = efd2.clone();
        ep_et
            .ctl_add(2, &p2, EpollEvent::new(EPOLLIN | EPOLLET, 0x22))
            .unwrap();
        assert_eq!(
            ep_et.pwait_with(1, 0, None, |_, _| Err(EFAULT)),
            Err(EFAULT)
        );
        assert_eq!(ep_et.pwait(&mut out[..1], 0, None), Ok(1));
        assert_eq!(out[0].data, 0x22);
        assert_eq!(ep_et.pwait(&mut out[..1], 0, None), Ok(0));

        // 3. Two ready events where the second copyout faults returns Ok(1)
        //    and leaves the second event ready for the next wait.
        let ep_split = Epoll::create1(0).unwrap();
        let a = Arc::new(EventFd::new(1, 0).unwrap());
        let b = Arc::new(EventFd::new(1, 0).unwrap());
        let pa: Arc<dyn Pollable> = a.clone();
        let pb: Arc<dyn Pollable> = b.clone();
        ep_split
            .ctl_add(10, &pa, EpollEvent::new(EPOLLIN | EPOLLONESHOT, 0xaa))
            .unwrap();
        ep_split
            .ctl_add(11, &pb, EpollEvent::new(EPOLLIN | EPOLLET, 0xbb))
            .unwrap();
        let mut first = None;
        let got = ep_split.pwait_with(2, 0, None, |idx, ev| {
            if idx == 0 {
                first = Some(ev.data);
                Ok(())
            } else {
                Err(EFAULT)
            }
        });
        assert_eq!(got, Ok(1));
        let first_data = first.unwrap();
        assert!(first_data == 0xaa || first_data == 0xbb);
        let expected_second = if first_data == 0xaa { 0xbb } else { 0xaa };
        assert_eq!(ep_split.pwait(&mut out, 0, None), Ok(1));
        assert_eq!(out[0].data, expected_second);
        assert_eq!(ep_split.pwait(&mut out, 0, None), Ok(0));
    }
}
