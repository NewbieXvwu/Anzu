// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux cgroup v2 (and v1 `cpuset`/`memcg`) file system model
//! for Android's `libprocessgroup`, `init`, `ActivityManager`, and `lmkd`.
//!
//! This module maintains the in-memory cgroup hierarchy, validates and stores
//! every control and controller file that Android reads and writes, enforces
//! Linux's cgroup v2 structural rules (such as the no-internal-process rule,
//! `subtree_control` propagation, `cgroup.type` transitions, and
//! `cgroup.max.descendants`), invokes runtime callbacks on process moves,
//! freeze/thaw, kill, and PSI pressure-trigger registration, and exposes
//! `Pollable` (`EPOLLPRI`) handles for `lmkd`'s `memory.pressure` monitors.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{EACCES, EAGAIN, EBUSY, EEXIST, EINVAL, ENOENT, EOPNOTSUPP, ERANGE};
use anzu_abi::uapi::EPOLLPRI;

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue};

/// Bitflag set of cgroup v2 controllers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ControllerSet(u32);

/// Individual cgroup v2 controllers modeled by this hierarchy.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Controller {
    Cpuset,
    Cpu,
    Io,
    Memory,
    Pids,
}

impl Controller {
    const ALL: [Controller; 5] = [
        Controller::Cpuset,
        Controller::Cpu,
        Controller::Io,
        Controller::Memory,
        Controller::Pids,
    ];

    const fn bit(self) -> u32 {
        match self {
            Controller::Cpuset => 1 << 0,
            Controller::Cpu => 1 << 1,
            Controller::Io => 1 << 2,
            Controller::Memory => 1 << 3,
            Controller::Pids => 1 << 4,
        }
    }

    /// Canonical kernel name as printed in `cgroup.controllers` and
    /// `cgroup.subtree_control`.
    pub const fn name(self) -> &'static str {
        match self {
            Controller::Cpuset => "cpuset",
            Controller::Cpu => "cpu",
            Controller::Io => "io",
            Controller::Memory => "memory",
            Controller::Pids => "pids",
        }
    }

    /// Parses a cgroup v2 controller name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "cpuset" => Some(Controller::Cpuset),
            "cpu" => Some(Controller::Cpu),
            "io" => Some(Controller::Io),
            "memory" => Some(Controller::Memory),
            "pids" => Some(Controller::Pids),
            _ => None,
        }
    }

    /// Whether this controller is a threaded controller in Linux cgroup v2.
    pub const fn is_threaded(self) -> bool {
        matches!(
            self,
            Controller::Cpu | Controller::Cpuset | Controller::Pids
        )
    }
}

impl ControllerSet {
    pub const EMPTY: Self = Self(0);
    pub const ALL: Self = Self(
        Controller::Cpuset.bit()
            | Controller::Cpu.bit()
            | Controller::Io.bit()
            | Controller::Memory.bit()
            | Controller::Pids.bit(),
    );

    pub const fn contains(self, c: Controller) -> bool {
        (self.0 & c.bit()) != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn with(self, c: Controller) -> Self {
        Self(self.0 | c.bit())
    }

    pub const fn without(self, c: Controller) -> Self {
        Self(self.0 & !c.bit())
    }

    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }

    pub const fn has_domain_controllers(self) -> bool {
        (self.0 & (Controller::Memory.bit() | Controller::Io.bit())) != 0
    }

    fn threaded_only(self) -> Self {
        self.without(Controller::Memory).without(Controller::Io)
    }

    /// Formats the set in Linux `cgroup.controllers` / `cgroup.subtree_control`
    /// syntax (space-separated with trailing `\n`, or empty string if empty).
    pub fn format_line(self) -> String {
        let mut out = String::new();
        for c in Controller::ALL {
            if self.contains(c) {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(c.name());
            }
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

/// Type of a non-root cgroup v2 directory (`cgroup.type`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CgroupType {
    Domain,
    DomainThreaded,
    DomainInvalid,
    Threaded,
}

impl CgroupType {
    pub const fn as_str(self) -> &'static str {
        match self {
            CgroupType::Domain => "domain",
            CgroupType::DomainThreaded => "domain threaded",
            CgroupType::DomainInvalid => "domain invalid",
            CgroupType::Threaded => "threaded",
        }
    }
}

/// Entry kind returned by directory listing on a cgroup directory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File,
}

/// Directory entry metadata for `getdents` / `stat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: EntryKind,
    pub mode: u32,
}

/// Resource kind for Pressure Stall Information (PSI).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PsiResource {
    Memory,
    Cpu,
}

/// Stall scope for PSI (`some` or `full`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PsiKind {
    Some,
    Full,
}

impl PsiKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            PsiKind::Some => "some",
            PsiKind::Full => "full",
        }
    }
}

/// One PSI metric line (`avg10`, `avg60`, `avg300` in percent, `total` in us).
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct PsiMetric {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total_us: u64,
}

/// Full PSI snapshot (`some` and `full` lines) rendered by `memory.pressure`
/// and `cpu.pressure`.
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct PsiStats {
    pub some: PsiMetric,
    pub full: PsiMetric,
}

impl PsiStats {
    pub fn render(&self) -> String {
        format!(
            "some avg10={:.2} avg60={:.2} avg300={:.2} total={}\nfull avg10={:.2} avg60={:.2} avg300={:.2} total={}\n",
            self.some.avg10,
            self.some.avg60,
            self.some.avg300,
            self.some.total_us,
            self.full.avg10,
            self.full.avg60,
            self.full.avg300,
            self.full.total_us,
        )
    }
}

/// Descriptor for a registered PSI pressure trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PressureTriggerSpec {
    pub id: u64,
    pub path: String,
    pub resource: PsiResource,
    pub kind: PsiKind,
    pub stall_us: u64,
    pub window_us: u64,
}

static NEXT_TRIGGER_ID: AtomicU64 = AtomicU64::new(1);

/// A `Pollable` PSI pressure trigger created by writing `"some <stall> <window>"`
/// or `"full <stall> <window>"` to an open `memory.pressure` or `cpu.pressure`
/// file descriptor.
///
/// When the runtime fires the trigger, `poll_events()` reports [`EPOLLPRI`] and
/// wakes every `epoll` instance or [`crate::waitq::Waiter`] watching it.
pub struct PressureTrigger {
    spec: PressureTriggerSpec,
    triggered: AtomicBool,
    waitq: WaitQueue,
}

impl PressureTrigger {
    fn new(spec: PressureTriggerSpec) -> Self {
        Self {
            spec,
            triggered: AtomicBool::new(false),
            waitq: WaitQueue::new(),
        }
    }

    /// Returns the trigger specification registered by the guest.
    pub fn spec(&self) -> &PressureTriggerSpec {
        &self.spec
    }

    /// Reports whether the trigger is currently asserted (`EPOLLPRI`).
    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Signals the trigger, making it ready with [`EPOLLPRI`] and waking any
    /// epoll / poll waiters (such as `lmkd`).
    pub fn fire(&self) {
        self.triggered.store(true, Ordering::Release);
        self.waitq.notify(EPOLLPRI);
    }

    /// Clears the asserted [`EPOLLPRI`] state after the window resets or the
    /// event is consumed.
    pub fn clear(&self) {
        self.triggered.store(false, Ordering::Release);
    }

    /// Closes this trigger handle and releases any blocked waiters.
    pub fn close(&self) {
        self.waitq.close();
    }
}

impl Pollable for PressureTrigger {
    fn poll_id(&self) -> PollableId {
        self.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        if self.triggered.load(Ordering::Acquire) {
            EPOLLPRI
        } else {
            0
        }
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
}

/// Runtime hooks invoked by [`CgroupFs`] whenever a guest write requests an
/// observable runtime effect.
pub trait CgroupCallbacks: Send + Sync {
    /// A process moved from `old_path` to `new_path` in the cgroup v2 tree.
    fn on_move(&self, _pid: u32, _old_path: &str, _new_path: &str) {}

    /// A cgroup's effective frozen state changed (`frozen == true` means newly
    /// frozen, `false` means newly thawed), with every affected member PID.
    fn on_freeze(&self, _path: &str, _frozen: bool, _pids: &[u32]) {}

    /// `1` was written to `cgroup.kill`, requesting `SIGKILL` for every member
    /// PID in the subtree.
    fn on_kill(&self, _path: &str, _pids: &[u32]) {}

    /// A guest registered a PSI pressure trigger via `memory.pressure` or
    /// `cpu.pressure`.
    fn on_pressure_trigger(&self, _trigger: &Arc<PressureTrigger>) {}
}

/// Default no-op callback implementation.
pub struct NoopCallbacks;

impl CgroupCallbacks for NoopCallbacks {}

/// Limit value that can be `"max"` or an explicit `u64`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Limit {
    Max,
    Value(u64),
}

impl Limit {
    fn format_line(self) -> String {
        match self {
            Limit::Max => "max\n".to_string(),
            Limit::Value(v) => format!("{v}\n"),
        }
    }

    fn parse(raw: &str) -> Result<Self, i64> {
        let s = raw.trim();
        if s == "max" {
            return Ok(Limit::Max);
        }
        if s.starts_with('-') {
            return Err(EINVAL);
        }
        s.parse::<u64>().map(Limit::Value).map_err(|_| EINVAL)
    }
}

/// `cpu.uclamp.min` / `cpu.uclamp.max` stored value.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum Uclamp {
    Max,
    Percent(f64),
}

impl Uclamp {
    fn format_line(self) -> String {
        match self {
            Uclamp::Max => "max\n".to_string(),
            Uclamp::Percent(v) => format!("{v:.2}\n"),
        }
    }

    fn parse(raw: &str) -> Result<Self, i64> {
        let s = raw.trim();
        if s == "max" {
            return Ok(Uclamp::Max);
        }
        if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
            return Err(EINVAL);
        }
        let val: f64 = s.parse().map_err(|_| EINVAL)?;
        if !val.is_finite() {
            return Err(EINVAL);
        }
        if !(0.0..=100.0).contains(&val) {
            return Err(ERANGE);
        }
        // Linux rounds uclamp percentages to 2 decimal places.
        Ok(Uclamp::Percent((val * 100.0).round() / 100.0))
    }
}

/// Compact set of integer CPU / memory-node IDs formatted in Linux range-list
/// syntax (e.g. `0-3,6-7`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdList {
    ids: BTreeSet<u32>,
}

impl IdList {
    pub fn empty() -> Self {
        Self {
            ids: BTreeSet::new(),
        }
    }

    pub fn from_range(start: u32, end_inclusive: u32) -> Self {
        let mut ids = BTreeSet::new();
        for i in start..=end_inclusive {
            ids.insert(i);
        }
        Self { ids }
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            ids: self.ids.intersection(&other.ids).copied().collect(),
        }
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.ids.is_subset(&other.ids)
    }

    /// Parses Linux range-list syntax (e.g. `""`, `"0"`, `"0-3,6-7"`).
    pub fn parse(raw: &str, allowed: &Self) -> Result<Self, i64> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self::empty());
        }
        let mut ids = BTreeSet::new();
        for part in s.split(',') {
            let p = part.trim();
            if p.is_empty() {
                return Err(EINVAL);
            }
            if let Some((a, b)) = p.split_once('-') {
                let start: u32 = a.trim().parse().map_err(|_| EINVAL)?;
                let end: u32 = b.trim().parse().map_err(|_| EINVAL)?;
                if start > end {
                    return Err(EINVAL);
                }
                if end > 4096 {
                    return Err(ERANGE);
                }
                for id in start..=end {
                    if !allowed.ids.contains(&id) {
                        return Err(EINVAL);
                    }
                    ids.insert(id);
                }
            } else {
                let id: u32 = p.parse().map_err(|_| EINVAL)?;
                if !allowed.ids.contains(&id) {
                    return Err(EINVAL);
                }
                ids.insert(id);
            }
        }
        Ok(Self { ids })
    }

    /// Formats the list in canonical Linux range-list syntax with trailing `\n`.
    pub fn format_line(&self) -> String {
        if self.ids.is_empty() {
            return "\n".to_string();
        }
        let mut out = String::new();
        let mut iter = self.ids.iter().copied();
        let mut run_start = iter.next().unwrap();
        let mut run_end = run_start;
        for id in iter {
            if id == run_end + 1 {
                run_end = id;
            } else {
                append_range(&mut out, run_start, run_end);
                run_start = id;
                run_end = id;
            }
        }
        append_range(&mut out, run_start, run_end);
        out.push('\n');
        out
    }
}

fn append_range(out: &mut String, start: u32, end: u32) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

/// Configuration for creating a [`CgroupFs`] instance.
#[derive(Clone, Debug)]
pub struct CgroupConfig {
    /// Controllers exposed at the cgroup v2 root (`cgroup.controllers`).
    pub root_controllers: ControllerSet,
    /// Host CPUs available to `cpuset.cpus` / `cpuset.cpus.effective`.
    pub available_cpus: IdList,
    /// Host memory nodes available to `cpuset.mems`.
    pub available_mems: IdList,
}

impl Default for CgroupConfig {
    fn default() -> Self {
        Self {
            root_controllers: ControllerSet::ALL,
            available_cpus: IdList::from_range(0, 7),
            available_mems: IdList::from_range(0, 0),
        }
    }
}

struct CgroupNode {
    parent: Option<String>,
    children: BTreeSet<String>,
    cgroup_type: CgroupType,
    controllers: ControllerSet,
    subtree_control: ControllerSet,
    /// Direct process members (PIDs) attached to this group.
    procs: BTreeSet<u32>,
    /// Direct thread members (TIDs) attached to this group.
    threads: BTreeSet<u32>,
    /// Own `cgroup.freeze` value (`false` = 0, `true` = 1).
    self_frozen: bool,
    /// Effective frozen state (`self_frozen || parent.effective_frozen`).
    effective_frozen: bool,
    /// `cgroup.max.descendants` (`None` = `"max"`).
    max_descendants: Option<u32>,

    // cpu controller
    cpu_weight: u32,
    cpu_uclamp_min: Uclamp,
    cpu_uclamp_max: Uclamp,
    cpu_idle: bool,

    // cpuset controller
    cpuset_cpus: IdList,
    cpuset_mems: IdList,

    // memory controller
    memory_current: u64,
    memory_max: Limit,
    memory_high: Limit,
    memory_min: Limit,
    memory_low: Limit,
    memory_swap_max: Limit,

    // io controller
    io_weight_default: u32,
    io_weight_devices: BTreeMap<(u32, u32), u32>,

    // PSI stats
    memory_psi: PsiStats,
    cpu_psi: PsiStats,
}

impl CgroupNode {
    fn new(
        parent: Option<String>,
        controllers: ControllerSet,
        cgroup_type: CgroupType,
        effective_frozen: bool,
    ) -> Self {
        Self {
            parent,
            children: BTreeSet::new(),
            cgroup_type,
            controllers,
            subtree_control: ControllerSet::EMPTY,
            procs: BTreeSet::new(),
            threads: BTreeSet::new(),
            self_frozen: false,
            effective_frozen,
            max_descendants: None,
            cpu_weight: 100,
            cpu_uclamp_min: Uclamp::Percent(0.0),
            cpu_uclamp_max: Uclamp::Max,
            cpu_idle: false,
            cpuset_cpus: IdList::empty(),
            cpuset_mems: IdList::empty(),
            memory_current: 0,
            memory_max: Limit::Max,
            memory_high: Limit::Max,
            memory_min: Limit::Value(0),
            memory_low: Limit::Value(0),
            memory_swap_max: Limit::Max,
            io_weight_default: 100,
            io_weight_devices: BTreeMap::new(),
            memory_psi: PsiStats::default(),
            cpu_psi: PsiStats::default(),
        }
    }

    fn is_root(&self) -> bool {
        self.parent.is_none()
    }
}

struct ProcessRecord {
    /// Path of the process's primary domain cgroup.
    cgroup_path: String,
    /// Map of TID -> cgroup path (main thread TID == PID is always included).
    threads: BTreeMap<u32, String>,
}

struct CgroupState {
    config: CgroupConfig,
    nodes: BTreeMap<String, CgroupNode>,
    procs: BTreeMap<u32, ProcessRecord>,
    /// TID -> owning PID lookup.
    tid_to_pid: BTreeMap<u32, u32>,
    /// Active PSI triggers keyed by trigger ID.
    triggers: BTreeMap<u64, Arc<PressureTrigger>>,
    /// Optional v1 controller hierarchies attached for `/proc/<pid>/cgroup`.
    v1_trees: Vec<V1Attachment>,
}

struct V1Attachment {
    hierarchy_id: u32,
    controller_name: String,
    tree: Arc<CgroupV1Tree>,
}

/// Host-neutral Linux cgroup v2 hierarchy with optional v1 trees and runtime
/// callbacks.
pub struct CgroupFs {
    state: Mutex<CgroupState>,
    callbacks: Arc<dyn CgroupCallbacks>,
}

impl CgroupFs {
    /// Creates a new cgroup v2 hierarchy with default configuration and no-op
    /// callbacks.
    pub fn new() -> Self {
        Self::with_config(CgroupConfig::default(), Arc::new(NoopCallbacks))
    }

    /// Creates a new cgroup v2 hierarchy with explicit configuration and
    /// runtime callbacks.
    pub fn with_config(config: CgroupConfig, callbacks: Arc<dyn CgroupCallbacks>) -> Self {
        let mut root = CgroupNode::new(None, config.root_controllers, CgroupType::Domain, false);
        root.cpuset_cpus = config.available_cpus.clone();
        root.cpuset_mems = config.available_mems.clone();

        let mut nodes = BTreeMap::new();
        nodes.insert("/".to_string(), root);

        Self {
            state: Mutex::new(CgroupState {
                config,
                nodes,
                procs: BTreeMap::new(),
                tid_to_pid: BTreeMap::new(),
                triggers: BTreeMap::new(),
                v1_trees: Vec::new(),
            }),
            callbacks,
        }
    }

    /// Attaches a v1 hierarchy (such as `cpuset` or `memory`) so that
    /// [`CgroupFs::render_proc_cgroup`] includes it alongside the v2 `0::` line.
    pub fn attach_v1_hierarchy(
        &self,
        hierarchy_id: u32,
        controller_name: impl Into<String>,
        tree: Arc<CgroupV1Tree>,
    ) {
        let mut st = self.state.lock().unwrap();
        st.v1_trees.push(V1Attachment {
            hierarchy_id,
            controller_name: controller_name.into(),
            tree,
        });
    }

    /// Registers a process (with initial main thread `tid == pid`) in the root
    /// cgroup `"/"` if it is not already tracked.
    pub fn register_process(&self, pid: u32) {
        let mut st = self.state.lock().unwrap();
        ensure_process(&mut st, pid);
    }

    /// Registers an additional thread `tid` belonging to `pid` in `pid`'s
    /// current cgroup.
    pub fn register_thread(&self, pid: u32, tid: u32) {
        let mut st = self.state.lock().unwrap();
        ensure_process(&mut st, pid);
        let path = st.procs.get(&pid).unwrap().cgroup_path.clone();
        if let Some(rec) = st.procs.get_mut(&pid)
            && !rec.threads.contains_key(&tid)
        {
            rec.threads.insert(tid, path.clone());
            st.tid_to_pid.insert(tid, pid);
            if let Some(node) = st.nodes.get_mut(&path) {
                node.threads.insert(tid);
            }
        }
    }

    /// Removes a exited process and all of its threads from the hierarchy.
    pub fn remove_process(&self, pid: u32) {
        let mut st = self.state.lock().unwrap();
        if let Some(rec) = st.procs.remove(&pid) {
            if let Some(node) = st.nodes.get_mut(&rec.cgroup_path) {
                node.procs.remove(&pid);
            }
            for (tid, tpath) in rec.threads {
                st.tid_to_pid.remove(&tid);
                if let Some(node) = st.nodes.get_mut(&tpath) {
                    node.threads.remove(&tid);
                }
            }
            refresh_domain(&mut st, &rec.cgroup_path);
        }
    }

    /// Updates the runtime-supplied `memory.current` byte count for `path`.
    pub fn set_memory_current(&self, path: &str, bytes: u64) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get_mut(&norm).ok_or(ENOENT)?;
        node.memory_current = bytes;
        Ok(())
    }

    /// Updates the runtime-supplied PSI snapshot for `memory.pressure` or
    /// `cpu.pressure` at `path`.
    pub fn set_psi(&self, path: &str, resource: PsiResource, stats: PsiStats) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get_mut(&norm).ok_or(ENOENT)?;
        match resource {
            PsiResource::Memory => node.memory_psi = stats,
            PsiResource::Cpu => node.cpu_psi = stats,
        }
        Ok(())
    }

    /// Fires every registered PSI trigger on `(path, resource, kind)` whose
    /// stall threshold is `<= observed_stall_us`, returning the number of
    /// triggers fired.
    pub fn notify_pressure(
        &self,
        path: &str,
        resource: PsiResource,
        kind: PsiKind,
        observed_stall_us: u64,
    ) -> usize {
        let Ok(norm) = normalize_dir_path(path) else {
            return 0;
        };
        let matching: Vec<Arc<PressureTrigger>> = {
            let st = self.state.lock().unwrap();
            st.triggers
                .values()
                .filter(|t| {
                    let s = t.spec();
                    s.path == norm
                        && s.resource == resource
                        && s.kind == kind
                        && observed_stall_us >= s.stall_us
                })
                .cloned()
                .collect()
        };
        for trig in &matching {
            trig.fire();
        }
        matching.len()
    }

    /// Creates a new cgroup v2 directory at `path` (e.g. `"/top-app"` or
    /// `"/uid_1000/pid_42"`).
    pub fn mkdir(&self, path: &str) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        if norm == "/" {
            return Err(EEXIST);
        }
        let (parent_path, name) = split_parent_child(&norm)?;

        let mut st = self.state.lock().unwrap();
        if st.nodes.contains_key(&norm) {
            return Err(EEXIST);
        }
        if !st.nodes.contains_key(&parent_path) {
            return Err(ENOENT);
        }
        // Reject colliding with a control or controller file name in parent.
        if is_file_in_node(st.nodes.get(&parent_path).unwrap(), &name) {
            return Err(EEXIST);
        }

        // Enforce `cgroup.max.descendants` on every ancestor up to root.
        let mut anc = Some(parent_path.clone());
        while let Some(a_path) = anc {
            let limit = st.nodes.get(&a_path).unwrap().max_descendants;
            if let Some(max_desc) = limit
                && count_descendants(&st, &a_path) >= max_desc as usize
            {
                return Err(EAGAIN);
            }
            anc = st.nodes.get(&a_path).unwrap().parent.clone();
        }

        let parent = st.nodes.get(&parent_path).unwrap();
        let child_controllers = parent.subtree_control;
        let child_type = match parent.cgroup_type {
            CgroupType::Domain => CgroupType::Domain,
            CgroupType::DomainThreaded | CgroupType::Threaded | CgroupType::DomainInvalid => {
                CgroupType::DomainInvalid
            }
        };
        let child_frozen = parent.effective_frozen;

        let child = CgroupNode::new(
            Some(parent_path.clone()),
            child_controllers,
            child_type,
            child_frozen,
        );
        st.nodes.insert(norm.clone(), child);
        st.nodes
            .get_mut(&parent_path)
            .unwrap()
            .children
            .insert(norm);
        Ok(())
    }

    /// Removes an empty cgroup v2 directory (`EBUSY` if it has child groups or
    /// any member processes/threads).
    pub fn rmdir(&self, path: &str) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        if norm == "/" {
            return Err(EBUSY);
        }
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        if !node.children.is_empty() || !node.procs.is_empty() || !node.threads.is_empty() {
            return Err(EBUSY);
        }
        let parent_path = node.parent.clone().unwrap();
        st.nodes.remove(&norm);
        if let Some(parent) = st.nodes.get_mut(&parent_path) {
            parent.children.remove(&norm);
        }
        refresh_domain(&mut st, &parent_path);
        // Drop any PSI triggers bound to the removed group.
        st.triggers.retain(|_, t| t.spec().path != norm);
        Ok(())
    }

    /// Returns whether `path` is an existing cgroup directory.
    pub fn is_dir(&self, path: &str) -> bool {
        let Ok(norm) = normalize_dir_path(path) else {
            return false;
        };
        self.state.lock().unwrap().nodes.contains_key(&norm)
    }

    /// Lists child cgroup directories and active control/controller files in
    /// `path`.
    pub fn list_dir(&self, path: &str) -> Result<Vec<DirEntry>, i64> {
        let norm = normalize_dir_path(path)?;
        let st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        let mut entries = Vec::new();
        for child_path in &node.children {
            let name = child_path.rsplit('/').next().unwrap_or(child_path);
            entries.push(DirEntry {
                name: name.to_string(),
                kind: EntryKind::Directory,
                mode: 0o755,
            });
        }
        for (name, mode) in node_files(node) {
            entries.push(DirEntry {
                name: name.to_string(),
                kind: EntryKind::File,
                mode,
            });
        }
        Ok(entries)
    }

    /// Reads a cgroup v2 control or controller file at `dir_path`/`file_name`.
    pub fn read_file(&self, dir_path: &str, file_name: &str) -> Result<String, i64> {
        let norm = normalize_dir_path(dir_path)?;
        let st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        if !is_file_in_node(node, file_name) {
            return Err(ENOENT);
        }

        match file_name {
            "cgroup.procs" => {
                if matches!(
                    node.cgroup_type,
                    CgroupType::Threaded | CgroupType::DomainInvalid
                ) {
                    return Err(EOPNOTSUPP);
                }
                let mut out = String::new();
                for pid in &node.procs {
                    let _ = writeln!(out, "{pid}");
                }
                Ok(out)
            }
            "cgroup.threads" => {
                if node.cgroup_type == CgroupType::DomainInvalid {
                    return Err(EOPNOTSUPP);
                }
                let mut out = String::new();
                for tid in &node.threads {
                    let _ = writeln!(out, "{tid}");
                }
                Ok(out)
            }
            "cgroup.controllers" => Ok(node.controllers.format_line()),
            "cgroup.subtree_control" => Ok(node.subtree_control.format_line()),
            "cgroup.type" => Ok(format!("{}\n", node.cgroup_type.as_str())),
            "cgroup.events" => {
                let populated = u8::from(is_populated(&st, &norm));
                let frozen = u8::from(node.effective_frozen);
                Ok(format!("populated {populated}\nfrozen {frozen}\n"))
            }
            "cgroup.freeze" => Ok(format!("{}\n", u8::from(node.self_frozen))),
            "cgroup.kill" => Err(EACCES),
            "cgroup.max.descendants" => match node.max_descendants {
                None => Ok("max\n".to_string()),
                Some(n) => Ok(format!("{n}\n")),
            },
            "cpu.weight" => Ok(format!("{}\n", node.cpu_weight)),
            "cpu.uclamp.min" => Ok(node.cpu_uclamp_min.format_line()),
            "cpu.uclamp.max" => Ok(node.cpu_uclamp_max.format_line()),
            "cpu.idle" => Ok(format!("{}\n", u8::from(node.cpu_idle))),
            "cpuset.cpus" => Ok(node.cpuset_cpus.format_line()),
            "cpuset.cpus.effective" => Ok(effective_cpuset_cpus(&st, &norm).format_line()),
            "cpuset.mems" => Ok(node.cpuset_mems.format_line()),
            "cpuset.mems.effective" => Ok(effective_cpuset_mems(&st, &norm).format_line()),
            "memory.current" => Ok(format!("{}\n", node.memory_current)),
            "memory.max" => Ok(node.memory_max.format_line()),
            "memory.high" => Ok(node.memory_high.format_line()),
            "memory.min" => Ok(node.memory_min.format_line()),
            "memory.low" => Ok(node.memory_low.format_line()),
            "memory.swap.max" => Ok(node.memory_swap_max.format_line()),
            "memory.pressure" => Ok(node.memory_psi.render()),
            "cpu.pressure" => Ok(node.cpu_psi.render()),
            "io.weight" => {
                let mut out = format!("default {}\n", node.io_weight_default);
                for ((maj, min), w) in &node.io_weight_devices {
                    let _ = writeln!(out, "{maj}:{min} {w}");
                }
                Ok(out)
            }
            _ => Err(ENOENT),
        }
    }

    /// Writes `value` to a cgroup v2 file at `dir_path`/`file_name`.
    ///
    /// Pass `caller_pid` so writes of `"0"` to `cgroup.procs` or
    /// `cgroup.threads` resolve to the calling process/thread (Linux semantics).
    pub fn write_file(
        &self,
        dir_path: &str,
        file_name: &str,
        value: &str,
        caller_pid: Option<u32>,
    ) -> Result<(), i64> {
        let norm = normalize_dir_path(dir_path)?;

        // Collect deferred callback payloads so callbacks never run under the
        // internal mutex.
        let mut move_event: Option<(u32, String, String)> = None;
        let mut freeze_events: Vec<(String, bool, Vec<u32>)> = Vec::new();
        let mut kill_event: Option<(String, Vec<u32>)> = None;

        {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get(&norm).ok_or(ENOENT)?;
            if !is_file_in_node(node, file_name) {
                return Err(ENOENT);
            }

            match file_name {
                "cgroup.controllers"
                | "cgroup.events"
                | "cpuset.cpus.effective"
                | "cpuset.mems.effective"
                | "memory.current" => return Err(EACCES),

                "cgroup.procs" => {
                    let tid = parse_pid(value, caller_pid)?;
                    let node = st.nodes.get(&norm).unwrap();
                    if node.cgroup_type == CgroupType::DomainInvalid {
                        return Err(EOPNOTSUPP);
                    }
                    // Linux cgroup v2, cgroup.procs: a threaded destination
                    // accepts every thread, but its domain owns the process.
                    let domain = domain_root_of(&st, &norm);
                    // Threaded controllers may coexist with direct tasks
                    // when this group can serve as the thread root.
                    if !node.subtree_control.is_empty()
                        && !can_host_threads(&st, node, node.subtree_control)
                    {
                        return Err(EBUSY);
                    }
                    // Any member TID selects the entire thread group. A write
                    // to its current domain can still gather scattered threads.
                    let pid = process_for_tid(&mut st, tid);
                    let record = st.procs.get(&pid).unwrap();
                    let old_path = record.cgroup_path.clone();
                    if old_path != domain || record.threads.values().any(|p| p != &norm) {
                        // Remove process and all its threads from old locations.
                        let tids: Vec<(u32, String)> = record
                            .threads
                            .iter()
                            .map(|(&t, p)| (t, p.clone()))
                            .collect();
                        if let Some(old_node) = st.nodes.get_mut(&old_path) {
                            old_node.procs.remove(&pid);
                        }
                        for (tid, tpath) in &tids {
                            if let Some(tn) = st.nodes.get_mut(tpath) {
                                tn.threads.remove(tid);
                            }
                        }
                        st.nodes.get_mut(&domain).unwrap().procs.insert(pid);
                        let target = st.nodes.get_mut(&norm).unwrap();
                        for (tid, _) in &tids {
                            target.threads.insert(*tid);
                        }
                        let rec = st.procs.get_mut(&pid).unwrap();
                        rec.cgroup_path = domain.clone();
                        for (tid, _) in &tids {
                            rec.threads.insert(*tid, norm.clone());
                        }
                        if old_path != domain {
                            move_event = Some((pid, old_path, domain));
                        }
                    }
                }

                "cgroup.threads" => {
                    let tid = parse_pid(value, caller_pid)?;
                    let node = st.nodes.get(&norm).unwrap();
                    if node.cgroup_type == CgroupType::DomainInvalid {
                        return Err(EOPNOTSUPP);
                    }
                    if !node.is_root()
                        && node.cgroup_type == CgroupType::Domain
                        && !node.subtree_control.is_empty()
                    {
                        return Err(EBUSY);
                    }
                    let pid = process_for_tid(&mut st, tid);
                    let proc_domain = st.procs.get(&pid).unwrap().cgroup_path.clone();
                    let target_domain = domain_root_of(&st, &norm);
                    if target_domain != proc_domain {
                        // Threads can only move within their process's threaded
                        // domain; cross-domain movement requires cgroup.procs.
                        return Err(EOPNOTSUPP);
                    }
                    let old_tpath = st
                        .procs
                        .get(&pid)
                        .unwrap()
                        .threads
                        .get(&tid)
                        .cloned()
                        .unwrap_or_else(|| proc_domain.clone());
                    if old_tpath != norm {
                        if let Some(old_node) = st.nodes.get_mut(&old_tpath) {
                            old_node.threads.remove(&tid);
                        }
                        st.nodes.get_mut(&norm).unwrap().threads.insert(tid);
                        st.procs
                            .get_mut(&pid)
                            .unwrap()
                            .threads
                            .insert(tid, norm.clone());
                    }
                }

                "cgroup.subtree_control" => {
                    apply_subtree_control(&mut st, &norm, value)?;
                }

                "cgroup.type" => {
                    let s = value.trim();
                    if s != "threaded" {
                        return Err(EINVAL);
                    }
                    enable_threaded(&mut st, &norm)?;
                }

                "cgroup.freeze" => {
                    let s = value.trim();
                    let desired = match s {
                        "0" => false,
                        "1" => true,
                        _ => return Err(EINVAL),
                    };
                    let old_effective = st.nodes.get(&norm).unwrap().effective_frozen;
                    let parent_frozen = st
                        .nodes
                        .get(&norm)
                        .unwrap()
                        .parent
                        .as_ref()
                        .is_some_and(|p| st.nodes.get(p).unwrap().effective_frozen);
                    st.nodes.get_mut(&norm).unwrap().self_frozen = desired;
                    let new_effective = desired || parent_frozen;
                    if new_effective != old_effective {
                        let mut changed = BTreeSet::new();
                        propagate_freeze(&mut st, &norm, parent_frozen, &mut changed);
                        freeze_events.push((
                            norm.clone(),
                            new_effective,
                            changed.into_iter().collect(),
                        ));
                    }
                }

                "cgroup.kill" => {
                    if value.trim() != "1" {
                        return Err(EINVAL);
                    }
                    // Linux cgroup v2, cgroup.kill operates on whole processes.
                    if node.cgroup_type == CgroupType::Threaded {
                        return Err(EOPNOTSUPP);
                    }
                    let pids = collect_subtree_pids(&st, &norm);
                    kill_event = Some((norm.clone(), pids));
                }

                "cgroup.max.descendants" => {
                    let s = value.trim();
                    let next = if s == "max" {
                        None
                    } else if s.starts_with('-') {
                        return Err(EINVAL);
                    } else {
                        Some(s.parse::<u32>().map_err(|_| EINVAL)?)
                    };
                    st.nodes.get_mut(&norm).unwrap().max_descendants = next;
                }

                "cpu.weight" => {
                    let w = parse_weight_1_10000(value)?;
                    st.nodes.get_mut(&norm).unwrap().cpu_weight = w;
                }

                "cpu.uclamp.min" => {
                    let u = Uclamp::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().cpu_uclamp_min = u;
                }

                "cpu.uclamp.max" => {
                    let u = Uclamp::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().cpu_uclamp_max = u;
                }

                "cpu.idle" => {
                    let idle = match value.trim() {
                        "0" => false,
                        "1" => true,
                        _ => return Err(EINVAL),
                    };
                    st.nodes.get_mut(&norm).unwrap().cpu_idle = idle;
                }

                "cpuset.cpus" => {
                    let allowed = st.config.available_cpus.clone();
                    let list = IdList::parse(value, &allowed)?;
                    st.nodes.get_mut(&norm).unwrap().cpuset_cpus = list;
                }

                "cpuset.mems" => {
                    let allowed = st.config.available_mems.clone();
                    let list = IdList::parse(value, &allowed)?;
                    st.nodes.get_mut(&norm).unwrap().cpuset_mems = list;
                }

                "memory.max" => {
                    let lim = Limit::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().memory_max = lim;
                }
                "memory.high" => {
                    let lim = Limit::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().memory_high = lim;
                }
                "memory.min" => {
                    let lim = Limit::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().memory_min = lim;
                }
                "memory.low" => {
                    let lim = Limit::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().memory_low = lim;
                }
                "memory.swap.max" => {
                    let lim = Limit::parse(value)?;
                    st.nodes.get_mut(&norm).unwrap().memory_swap_max = lim;
                }

                "io.weight" => {
                    apply_io_weight(st.nodes.get_mut(&norm).unwrap(), value)?;
                }

                "memory.pressure" | "cpu.pressure" => {
                    // Use `register_pressure_trigger` when opening a pressure fd
                    // to receive the `Pollable` handle; plain write validates
                    // syntax so callers without an fd still see errors.
                    let _ = parse_psi_trigger(value)?;
                }

                _ => return Err(ENOENT),
            }
            if let Some((_, old, new)) = &move_event {
                refresh_domain(&mut st, old);
                refresh_domain(&mut st, new);
            }
        }

        if let Some((pid, old_path, new_path)) = move_event {
            self.callbacks.on_move(pid, &old_path, &new_path);
        }
        for (p, frozen, pids) in freeze_events {
            self.callbacks.on_freeze(&p, frozen, &pids);
        }
        if let Some((p, pids)) = kill_event {
            self.callbacks.on_kill(&p, &pids);
        }

        Ok(())
    }

    /// Registers a PSI pressure trigger on `memory.pressure` or `cpu.pressure`
    /// (e.g. `lmkd` writing `"some 150000 1000000\0"`) and returns a `Pollable`
    /// handle that becomes ready with [`EPOLLPRI`] when fired.
    pub fn register_pressure_trigger(
        &self,
        dir_path: &str,
        resource: PsiResource,
        trigger_text: &str,
    ) -> Result<Arc<PressureTrigger>, i64> {
        let norm = normalize_dir_path(dir_path)?;
        let (kind, stall_us, window_us) = parse_psi_trigger(trigger_text)?;

        let trigger = {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get(&norm).ok_or(ENOENT)?;
            let fname = match resource {
                PsiResource::Memory => "memory.pressure",
                PsiResource::Cpu => "cpu.pressure",
            };
            if !is_file_in_node(node, fname) {
                return Err(ENOENT);
            }
            let id = NEXT_TRIGGER_ID.fetch_add(1, Ordering::Relaxed);
            let trig = Arc::new(PressureTrigger::new(PressureTriggerSpec {
                id,
                path: norm,
                resource,
                kind,
                stall_us,
                window_us,
            }));
            st.triggers.insert(id, Arc::clone(&trig));
            trig
        };

        self.callbacks.on_pressure_trigger(&trigger);
        Ok(trigger)
    }

    /// Unregisters and closes a previously registered [`PressureTrigger`] (e.g.
    /// when the guest closes its `memory.pressure` fd).
    pub fn unregister_pressure_trigger(&self, trigger: &PressureTrigger) {
        trigger.close();
        let mut st = self.state.lock().unwrap();
        st.triggers.remove(&trigger.spec().id);
    }

    /// Returns the cgroup v2 path for `pid` (defaults to `"/"` if untracked).
    pub fn cgroup_of(&self, pid: u32) -> String {
        let st = self.state.lock().unwrap();
        st.procs
            .get(&pid)
            .map(|r| r.cgroup_path.clone())
            .unwrap_or_else(|| "/".to_string())
    }

    /// Renders `/proc/<pid>/cgroup` (Linux format: v1 lines `<id>:<ctrl>:<path>`
    /// if attached, plus unified v2 line `0::<path>`).
    pub fn render_proc_cgroup(&self, pid: u32) -> String {
        let (v2_path, v1_lines) = {
            let st = self.state.lock().unwrap();
            let v2 = st
                .tid_to_pid
                .get(&pid)
                .and_then(|leader| st.procs.get(leader))
                .and_then(|record| record.threads.get(&pid))
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let v1: Vec<(u32, String, Arc<CgroupV1Tree>)> = st
                .v1_trees
                .iter()
                .map(|a| {
                    (
                        a.hierarchy_id,
                        a.controller_name.clone(),
                        Arc::clone(&a.tree),
                    )
                })
                .collect();
            (v2, v1)
        };

        let mut out = String::new();
        for (id, name, tree) in v1_lines {
            let p = tree.cgroup_of(pid);
            let _ = writeln!(out, "{id}:{name}:{p}");
        }
        let _ = writeln!(out, "0::{v2_path}");
        out
    }
}

impl Default for CgroupFs {
    fn default() -> Self {
        Self::new()
    }
}

/// Kind of legacy cgroup v1 hierarchy configured by Android's `cgroups.json`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum V1Controller {
    /// `cpuset` mounted at `/dev/cpuset` (supports both `noprefix` `cpus`/`mems`
    /// and prefixed `cpuset.cpus`/`cpuset.mems`).
    Cpuset { noprefix: bool },
    /// `memory` (`memcg`) mounted at `/dev/memcg`.
    Memory,
}

struct V1Node {
    children: BTreeSet<String>,
    procs: BTreeSet<u32>,
    tasks: BTreeSet<u32>,
    // cpuset
    cpus: IdList,
    mems: IdList,
    // memcg
    swappiness: u32,
    soft_limit_in_bytes: u64,
    limit_in_bytes: u64,
    usage_in_bytes: u64,
    oom_kill_disable: bool,
}

impl V1Node {
    fn new(cpus: IdList, mems: IdList) -> Self {
        Self {
            children: BTreeSet::new(),
            procs: BTreeSet::new(),
            tasks: BTreeSet::new(),
            cpus,
            mems,
            swappiness: 60,
            soft_limit_in_bytes: u64::MAX,
            limit_in_bytes: u64::MAX,
            usage_in_bytes: 0,
            oom_kill_disable: false,
        }
    }
}

struct V1State {
    kind: V1Controller,
    available_cpus: IdList,
    available_mems: IdList,
    nodes: BTreeMap<String, V1Node>,
    pid_to_path: BTreeMap<u32, String>,
    tid_to_path: BTreeMap<u32, String>,
}

/// Simpler cgroup v1 hierarchy model for Android's legacy `cpuset` (`/dev/cpuset`)
/// and `memcg` (`/dev/memcg`) mounts from `cgroups.json`.
pub struct CgroupV1Tree {
    state: Mutex<V1State>,
}

impl CgroupV1Tree {
    /// Creates a new v1 hierarchy (`cpuset` or `memory`).
    pub fn new(kind: V1Controller, available_cpus: IdList, available_mems: IdList) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".to_string(),
            V1Node::new(available_cpus.clone(), available_mems.clone()),
        );
        Self {
            state: Mutex::new(V1State {
                kind,
                available_cpus,
                available_mems,
                nodes,
                pid_to_path: BTreeMap::new(),
                tid_to_path: BTreeMap::new(),
            }),
        }
    }

    pub fn mkdir(&self, path: &str) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        if norm == "/" {
            return Err(EEXIST);
        }
        let (parent_path, _) = split_parent_child(&norm)?;
        let mut st = self.state.lock().unwrap();
        if st.nodes.contains_key(&norm) {
            return Err(EEXIST);
        }
        if !st.nodes.contains_key(&parent_path) {
            return Err(ENOENT);
        }
        st.nodes
            .insert(norm.clone(), V1Node::new(IdList::empty(), IdList::empty()));
        st.nodes
            .get_mut(&parent_path)
            .unwrap()
            .children
            .insert(norm);
        Ok(())
    }

    pub fn rmdir(&self, path: &str) -> Result<(), i64> {
        let norm = normalize_dir_path(path)?;
        if norm == "/" {
            return Err(EBUSY);
        }
        let (parent_path, _) = split_parent_child(&norm)?;
        let mut st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        if !node.children.is_empty() || !node.procs.is_empty() || !node.tasks.is_empty() {
            return Err(EBUSY);
        }
        st.nodes.remove(&norm);
        if let Some(p) = st.nodes.get_mut(&parent_path) {
            p.children.remove(&norm);
        }
        Ok(())
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<DirEntry>, i64> {
        let norm = normalize_dir_path(path)?;
        let st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        let mut entries = Vec::new();
        for child in &node.children {
            let name = child.rsplit('/').next().unwrap_or(child);
            entries.push(DirEntry {
                name: name.to_string(),
                kind: EntryKind::Directory,
                mode: 0o755,
            });
        }
        entries.push(DirEntry {
            name: "cgroup.procs".to_string(),
            kind: EntryKind::File,
            mode: 0o644,
        });
        entries.push(DirEntry {
            name: "tasks".to_string(),
            kind: EntryKind::File,
            mode: 0o644,
        });
        match st.kind {
            V1Controller::Cpuset { noprefix } => {
                let (cpus_name, mems_name) = if noprefix {
                    ("cpus", "mems")
                } else {
                    ("cpuset.cpus", "cpuset.mems")
                };
                entries.push(DirEntry {
                    name: cpus_name.to_string(),
                    kind: EntryKind::File,
                    mode: 0o644,
                });
                entries.push(DirEntry {
                    name: mems_name.to_string(),
                    kind: EntryKind::File,
                    mode: 0o644,
                });
            }
            V1Controller::Memory => {
                for &(name, mode) in &[
                    ("memory.swappiness", 0o644),
                    ("memory.soft_limit_in_bytes", 0o644),
                    ("memory.limit_in_bytes", 0o644),
                    ("memory.usage_in_bytes", 0o444),
                    ("memory.oom_control", 0o644),
                ] {
                    entries.push(DirEntry {
                        name: name.to_string(),
                        kind: EntryKind::File,
                        mode,
                    });
                }
            }
        }
        Ok(entries)
    }

    pub fn read_file(&self, dir_path: &str, file_name: &str) -> Result<String, i64> {
        let norm = normalize_dir_path(dir_path)?;
        let st = self.state.lock().unwrap();
        let node = st.nodes.get(&norm).ok_or(ENOENT)?;
        match file_name {
            "cgroup.procs" => {
                let mut out = String::new();
                for pid in &node.procs {
                    let _ = writeln!(out, "{pid}");
                }
                Ok(out)
            }
            "tasks" => {
                let mut out = String::new();
                for tid in &node.tasks {
                    let _ = writeln!(out, "{tid}");
                }
                Ok(out)
            }
            _ => match st.kind {
                V1Controller::Cpuset { noprefix } => match (noprefix, file_name) {
                    (true, "cpus") | (false, "cpuset.cpus") => Ok(node.cpus.format_line()),
                    (true, "mems") | (false, "cpuset.mems") => Ok(node.mems.format_line()),
                    _ => Err(ENOENT),
                },
                V1Controller::Memory => match file_name {
                    "memory.swappiness" => Ok(format!("{}\n", node.swappiness)),
                    "memory.soft_limit_in_bytes" => Ok(format!("{}\n", node.soft_limit_in_bytes)),
                    "memory.limit_in_bytes" => Ok(format!("{}\n", node.limit_in_bytes)),
                    "memory.usage_in_bytes" => Ok(format!("{}\n", node.usage_in_bytes)),
                    "memory.oom_control" => Ok(format!(
                        "oom_kill_disable {}\nunder_oom 0\noom_kill 0\n",
                        u8::from(node.oom_kill_disable)
                    )),
                    _ => Err(ENOENT),
                },
            },
        }
    }

    pub fn write_file(
        &self,
        dir_path: &str,
        file_name: &str,
        value: &str,
        caller_pid: Option<u32>,
    ) -> Result<(), i64> {
        let norm = normalize_dir_path(dir_path)?;
        let mut st = self.state.lock().unwrap();
        if !st.nodes.contains_key(&norm) {
            return Err(ENOENT);
        }
        match file_name {
            "cgroup.procs" => {
                let pid = parse_pid(value, caller_pid)?;
                if let Some(old) = st.pid_to_path.insert(pid, norm.clone())
                    && let Some(old_node) = st.nodes.get_mut(&old)
                {
                    old_node.procs.remove(&pid);
                }
                if let Some(old) = st.tid_to_path.insert(pid, norm.clone())
                    && let Some(old_node) = st.nodes.get_mut(&old)
                {
                    old_node.tasks.remove(&pid);
                }
                let node = st.nodes.get_mut(&norm).unwrap();
                node.procs.insert(pid);
                node.tasks.insert(pid);
                Ok(())
            }
            "tasks" => {
                let tid = parse_pid(value, caller_pid)?;
                if let Some(old) = st.tid_to_path.insert(tid, norm.clone())
                    && let Some(old_node) = st.nodes.get_mut(&old)
                {
                    old_node.tasks.remove(&tid);
                }
                if let std::collections::btree_map::Entry::Vacant(e) = st.pid_to_path.entry(tid) {
                    e.insert(norm.clone());
                    st.nodes.get_mut(&norm).unwrap().procs.insert(tid);
                }
                st.nodes.get_mut(&norm).unwrap().tasks.insert(tid);
                Ok(())
            }
            _ => match st.kind {
                V1Controller::Cpuset { noprefix } => match (noprefix, file_name) {
                    (true, "cpus") | (false, "cpuset.cpus") => {
                        let allowed = st.available_cpus.clone();
                        let list = IdList::parse(value, &allowed)?;
                        st.nodes.get_mut(&norm).unwrap().cpus = list;
                        Ok(())
                    }
                    (true, "mems") | (false, "cpuset.mems") => {
                        let allowed = st.available_mems.clone();
                        let list = IdList::parse(value, &allowed)?;
                        st.nodes.get_mut(&norm).unwrap().mems = list;
                        Ok(())
                    }
                    _ => Err(ENOENT),
                },
                V1Controller::Memory => match file_name {
                    "memory.swappiness" => {
                        let v: u32 = value.trim().parse().map_err(|_| EINVAL)?;
                        if v > 200 {
                            return Err(ERANGE);
                        }
                        st.nodes.get_mut(&norm).unwrap().swappiness = v;
                        Ok(())
                    }
                    "memory.soft_limit_in_bytes" => {
                        let v = parse_v1_mem_limit(value)?;
                        st.nodes.get_mut(&norm).unwrap().soft_limit_in_bytes = v;
                        Ok(())
                    }
                    "memory.limit_in_bytes" => {
                        let v = parse_v1_mem_limit(value)?;
                        st.nodes.get_mut(&norm).unwrap().limit_in_bytes = v;
                        Ok(())
                    }
                    "memory.usage_in_bytes" => Err(EACCES),
                    "memory.oom_control" => {
                        let disable = match value.trim() {
                            "0" => false,
                            "1" => true,
                            _ => return Err(EINVAL),
                        };
                        st.nodes.get_mut(&norm).unwrap().oom_kill_disable = disable;
                        Ok(())
                    }
                    _ => Err(ENOENT),
                },
            },
        }
    }

    pub fn cgroup_of(&self, pid: u32) -> String {
        self.state
            .lock()
            .unwrap()
            .pid_to_path
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| "/".to_string())
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn normalize_dir_path(raw: &str) -> Result<String, i64> {
    if raw.is_empty() {
        return Err(ENOENT);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn split_parent_child(norm: &str) -> Result<(String, String), i64> {
    let idx = norm.rfind('/').ok_or(EINVAL)?;
    let name = &norm[idx + 1..];
    if name.is_empty() {
        return Err(EINVAL);
    }
    let parent = if idx == 0 {
        "/".to_string()
    } else {
        norm[..idx].to_string()
    };
    Ok((parent, name.to_string()))
}

fn node_files(node: &CgroupNode) -> Vec<(&'static str, u32)> {
    let mut files: Vec<(&'static str, u32)> = vec![
        ("cgroup.controllers", 0o444),
        ("cgroup.max.descendants", 0o644),
        ("cgroup.procs", 0o644),
        ("cgroup.subtree_control", 0o644),
        ("cgroup.threads", 0o644),
    ];
    if !node.is_root() {
        files.push(("cgroup.events", 0o444));
        files.push(("cgroup.freeze", 0o644));
        files.push(("cgroup.kill", 0o200));
        files.push(("cgroup.type", 0o644));
    }
    // PSI pressure files exist on root and whenever the controller is available.
    if node.is_root() || node.controllers.contains(Controller::Cpu) {
        files.push(("cpu.pressure", 0o644));
    }
    if node.is_root() || node.controllers.contains(Controller::Memory) {
        files.push(("memory.pressure", 0o644));
    }
    // Non-root controller interface files are exposed according to
    // `cgroup.controllers` (i.e. enabled in parent's `cgroup.subtree_control`).
    if !node.is_root() {
        if node.controllers.contains(Controller::Cpu) {
            files.extend_from_slice(&[
                ("cpu.idle", 0o644),
                ("cpu.uclamp.max", 0o644),
                ("cpu.uclamp.min", 0o644),
                ("cpu.weight", 0o644),
            ]);
        }
        if node.controllers.contains(Controller::Cpuset) {
            files.extend_from_slice(&[
                ("cpuset.cpus", 0o644),
                ("cpuset.cpus.effective", 0o444),
                ("cpuset.mems", 0o644),
                ("cpuset.mems.effective", 0o444),
            ]);
        }
        if node.controllers.contains(Controller::Memory) {
            files.extend_from_slice(&[
                ("memory.current", 0o444),
                ("memory.high", 0o644),
                ("memory.low", 0o644),
                ("memory.max", 0o644),
                ("memory.min", 0o644),
                ("memory.swap.max", 0o644),
            ]);
        }
        if node.controllers.contains(Controller::Io) {
            files.push(("io.weight", 0o644));
        }
    }
    files.sort_by_key(|&(n, _)| n);
    files
}

fn is_file_in_node(node: &CgroupNode, name: &str) -> bool {
    node_files(node).iter().any(|&(n, _)| n == name)
}

fn process_for_tid(st: &mut CgroupState, tid: u32) -> u32 {
    if let Some(&pid) = st.tid_to_pid.get(&tid) {
        return pid;
    }
    // Preserve the existing lazy registration of unknown process IDs.
    ensure_process(st, tid);
    tid
}

fn ensure_process(st: &mut CgroupState, pid: u32) {
    if st.procs.contains_key(&pid) {
        return;
    }
    let mut threads = BTreeMap::new();
    threads.insert(pid, "/".to_string());
    st.procs.insert(
        pid,
        ProcessRecord {
            cgroup_path: "/".to_string(),
            threads,
        },
    );
    st.tid_to_pid.insert(pid, pid);
    let root = st.nodes.get_mut("/").unwrap();
    root.procs.insert(pid);
    root.threads.insert(pid);
}

fn parse_pid(raw: &str, caller_pid: Option<u32>) -> Result<u32, i64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(EINVAL);
    }
    let pid: u32 = s.parse().map_err(|_| EINVAL)?;
    if pid == 0 {
        caller_pid.ok_or(EINVAL)
    } else {
        Ok(pid)
    }
}

fn parse_weight_1_10000(raw: &str) -> Result<u32, i64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(EINVAL);
    }
    let v: u32 = s.parse().map_err(|_| EINVAL)?;
    if !(1..=10_000).contains(&v) {
        return Err(ERANGE);
    }
    Ok(v)
}

fn parse_v1_mem_limit(raw: &str) -> Result<u64, i64> {
    let s = raw.trim();
    if s == "-1" || s == "max" {
        return Ok(u64::MAX);
    }
    if s.starts_with('-') {
        return Err(EINVAL);
    }
    s.parse::<u64>().map_err(|_| EINVAL)
}

fn apply_io_weight(node: &mut CgroupNode, raw: &str) -> Result<(), i64> {
    let s = raw.trim();
    let mut parts = s.split_whitespace();
    let first = parts.next().ok_or(EINVAL)?;
    if first == "default" {
        let w_str = parts.next().ok_or(EINVAL)?;
        if parts.next().is_some() {
            return Err(EINVAL);
        }
        node.io_weight_default = parse_weight_1_10000(w_str)?;
        return Ok(());
    }
    if let Some((maj_s, min_s)) = first.split_once(':') {
        let maj: u32 = maj_s.parse().map_err(|_| EINVAL)?;
        let min: u32 = min_s.parse().map_err(|_| EINVAL)?;
        let w_str = parts.next().ok_or(EINVAL)?;
        if parts.next().is_some() {
            return Err(EINVAL);
        }
        if w_str == "default" {
            node.io_weight_devices.remove(&(maj, min));
        } else {
            let w = parse_weight_1_10000(w_str)?;
            node.io_weight_devices.insert((maj, min), w);
        }
        return Ok(());
    }
    if parts.next().is_some() {
        return Err(EINVAL);
    }
    node.io_weight_default = parse_weight_1_10000(first)?;
    Ok(())
}

/// Parses a Linux PSI trigger string (`"{some|full} <stall_us> <window_us>"`).
///
/// Trims trailing NUL bytes (Android's `lmkd` writes NUL-terminated trigger
/// strings) and validates the Linux window (`500_000..=10_000_000` us) and
/// stall (`1..=window_us`) bounds.
pub fn parse_psi_trigger(raw: &str) -> Result<(PsiKind, u64, u64), i64> {
    let trimmed = raw.trim_end_matches('\0').trim();
    let mut parts = trimmed.split_whitespace();
    let kind_str = parts.next().ok_or(EINVAL)?;
    let stall_str = parts.next().ok_or(EINVAL)?;
    let window_str = parts.next().ok_or(EINVAL)?;
    if parts.next().is_some() {
        return Err(EINVAL);
    }

    let kind = match kind_str {
        "some" => PsiKind::Some,
        "full" => PsiKind::Full,
        _ => return Err(EINVAL),
    };
    let stall_us: u64 = stall_str.parse().map_err(|_| EINVAL)?;
    let window_us: u64 = window_str.parse().map_err(|_| EINVAL)?;

    if !(500_000..=10_000_000).contains(&window_us) {
        return Err(EINVAL);
    }
    if stall_us == 0 || stall_us > window_us {
        return Err(EINVAL);
    }
    Ok((kind, stall_us, window_us))
}

fn apply_subtree_control(st: &mut CgroupState, path: &str, raw: &str) -> Result<(), i64> {
    let node = st.nodes.get(path).ok_or(ENOENT)?;
    let mut next = node.subtree_control;
    let available = node.controllers;
    let ctype = node.cgroup_type;
    let has_procs = !node.procs.is_empty();
    let children: Vec<String> = node.children.iter().cloned().collect();

    for tok in raw.split_whitespace() {
        let (op, name) = tok.split_at(1);
        if name.is_empty() || (op != "+" && op != "-") {
            return Err(EINVAL);
        }
        let ctrl = Controller::from_name(name).ok_or(ENOENT)?;
        if op == "+" {
            if !available.contains(ctrl) {
                return Err(ENOENT);
            }
            if ctype == CgroupType::DomainInvalid {
                return Err(EOPNOTSUPP);
            }
            if matches!(ctype, CgroupType::Threaded | CgroupType::DomainThreaded)
                && !ctrl.is_threaded()
            {
                return Err(EOPNOTSUPP);
            }
            next = next.with(ctrl);
        } else {
            next = next.without(ctrl);
        }
    }

    if has_procs && !next.is_empty() && !can_host_threads(st, node, next) {
        return Err(EBUSY);
    }

    // Cannot disable a controller that is still enabled in any child's
    // `subtree_control`.
    for child_path in &children {
        let child = st.nodes.get(child_path).unwrap();
        if !child.subtree_control.is_subset_of(next) {
            return Err(EBUSY);
        }
    }

    st.nodes.get_mut(path).unwrap().subtree_control = next;
    for child_path in children {
        let child = st.nodes.get_mut(&child_path).unwrap();
        child.controllers = if child.cgroup_type == CgroupType::Threaded {
            next.threaded_only()
        } else {
            next
        };
    }
    refresh_domain(st, path);
    Ok(())
}

// The hierarchy root may mix threaded children and populated domains.
// Elsewhere a domain must have neither active domain controllers nor
// populated domain children to become a thread root.
fn can_host_threads(st: &CgroupState, node: &CgroupNode, controls: ControllerSet) -> bool {
    node.is_root()
        || (!controls.has_domain_controllers()
            && node.children.iter().all(|child| {
                st.nodes[child].cgroup_type == CgroupType::Threaded || !is_populated(st, child)
            }))
}

// Only explicit threaded membership is permanent. The domain type and
// validity of its descendants follow the current topology and occupancy.
fn refresh_domain(st: &mut CgroupState, path: &str) {
    let node = &st.nodes[path];
    let Some(parent) = &node.parent else {
        return;
    };
    if node.cgroup_type == CgroupType::Threaded {
        return;
    }
    let next = if st.nodes[parent].cgroup_type != CgroupType::Domain {
        CgroupType::DomainInvalid
    } else if (!node.procs.is_empty() && !node.subtree_control.threaded_only().is_empty())
        || node
            .children
            .iter()
            .any(|c| st.nodes[c].cgroup_type == CgroupType::Threaded)
    {
        CgroupType::DomainThreaded
    } else {
        CgroupType::Domain
    };
    if next != node.cgroup_type {
        let children = node.children.clone();
        st.nodes.get_mut(path).unwrap().cgroup_type = next;
        for child in children {
            refresh_domain(st, &child);
        }
    }
}

fn enable_threaded(st: &mut CgroupState, path: &str) -> Result<(), i64> {
    let node = st.nodes.get(path).ok_or(ENOENT)?;
    if node.cgroup_type == CgroupType::Threaded {
        return Ok(());
    }
    let parent_path = node.parent.clone().ok_or(EOPNOTSUPP)?;
    if is_populated(st, path) || node.subtree_control.has_domain_controllers() {
        return Err(EOPNOTSUPP);
    }
    let domain = &st.nodes[&domain_root_of(st, &parent_path)];
    if domain.cgroup_type == CgroupType::DomainInvalid
        || !can_host_threads(st, domain, domain.subtree_control)
    {
        return Err(EOPNOTSUPP);
    }

    let children = node.children.clone();
    let node = st.nodes.get_mut(path).unwrap();
    node.cgroup_type = CgroupType::Threaded;
    node.controllers = node.controllers.threaded_only();
    refresh_domain(st, &parent_path);
    for child in children {
        refresh_domain(st, &child);
    }
    Ok(())
}

fn domain_root_of(st: &CgroupState, path: &str) -> String {
    let mut cur = path.to_string();
    loop {
        let node = st.nodes.get(&cur).unwrap();
        if node.cgroup_type != CgroupType::Threaded {
            return cur;
        }
        match &node.parent {
            Some(p) => cur = p.clone(),
            None => return cur,
        }
    }
}

fn count_descendants(st: &CgroupState, path: &str) -> usize {
    let Some(node) = st.nodes.get(path) else {
        return 0;
    };
    let mut total = node.children.len();
    for child in &node.children {
        total += count_descendants(st, child);
    }
    total
}

fn is_populated(st: &CgroupState, path: &str) -> bool {
    let Some(node) = st.nodes.get(path) else {
        return false;
    };
    if !node.procs.is_empty() || !node.threads.is_empty() {
        return true;
    }
    node.children.iter().any(|c| is_populated(st, c))
}

fn propagate_freeze(
    st: &mut CgroupState,
    path: &str,
    ancestor_frozen: bool,
    changed: &mut BTreeSet<u32>,
) {
    let (children, effective) = {
        let node = st.nodes.get_mut(path).unwrap();
        let eff = node.self_frozen || ancestor_frozen;
        // An independent freeze keeps the entire branch unchanged; descendants
        // see the same parent state and must not receive a spurious callback.
        if eff == node.effective_frozen {
            return;
        }
        changed.extend(node.procs.iter().copied());
        node.effective_frozen = eff;
        (node.children.iter().cloned().collect::<Vec<_>>(), eff)
    };
    for child in children {
        propagate_freeze(st, &child, effective, changed);
    }
}

fn collect_subtree_pids(st: &CgroupState, path: &str) -> Vec<u32> {
    let mut out = BTreeSet::new();
    collect_subtree_pids_rec(st, path, &mut out);
    out.into_iter().collect()
}

fn collect_subtree_pids_rec(st: &CgroupState, path: &str, out: &mut BTreeSet<u32>) {
    if let Some(node) = st.nodes.get(path) {
        out.extend(node.procs.iter().copied());
        for child in &node.children {
            collect_subtree_pids_rec(st, child, out);
        }
    }
}

fn effective_cpuset_cpus(st: &CgroupState, path: &str) -> IdList {
    let node = st.nodes.get(path).unwrap();
    let parent_eff = match &node.parent {
        None => st.config.available_cpus.clone(),
        Some(p) => effective_cpuset_cpus(st, p),
    };
    if node.cpuset_cpus.is_empty() {
        return parent_eff;
    }
    let inter = node.cpuset_cpus.intersection(&parent_eff);
    if inter.is_empty() { parent_eff } else { inter }
}

fn effective_cpuset_mems(st: &CgroupState, path: &str) -> IdList {
    let node = st.nodes.get(path).unwrap();
    let parent_eff = match &node.parent {
        None => st.config.available_mems.clone(),
        Some(p) => effective_cpuset_mems(st, p),
    };
    if node.cpuset_mems.is_empty() {
        return parent_eff;
    }
    let inter = node.cpuset_mems.intersection(&parent_eff);
    if inter.is_empty() { parent_eff } else { inter }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoll::{Epoll, EpollEvent};
    use anzu_abi::uapi::{EPOLL_CTL_ADD, EPOLLPRI};

    #[derive(Default)]
    struct RecordingCallbacks {
        moves: Mutex<Vec<(u32, String, String)>>,
        freezes: Mutex<Vec<(String, bool, Vec<u32>)>>,
        kills: Mutex<Vec<(String, Vec<u32>)>>,
        triggers: Mutex<Vec<PressureTriggerSpec>>,
    }

    impl CgroupCallbacks for RecordingCallbacks {
        fn on_move(&self, pid: u32, old_path: &str, new_path: &str) {
            self.moves
                .lock()
                .unwrap()
                .push((pid, old_path.to_string(), new_path.to_string()));
        }

        fn on_freeze(&self, path: &str, frozen: bool, pids: &[u32]) {
            self.freezes
                .lock()
                .unwrap()
                .push((path.to_string(), frozen, pids.to_vec()));
        }

        fn on_kill(&self, path: &str, pids: &[u32]) {
            self.kills
                .lock()
                .unwrap()
                .push((path.to_string(), pids.to_vec()));
        }

        fn on_pressure_trigger(&self, trigger: &Arc<PressureTrigger>) {
            self.triggers.lock().unwrap().push(trigger.spec().clone());
        }
    }

    #[test]
    fn mkdir_rmdir_max_descendants_and_subtree_control_propagation() {
        let fs = CgroupFs::new();

        // Root has all controllers, no cgroup.events / cgroup.freeze / cgroup.type.
        assert_eq!(
            fs.read_file("/", "cgroup.controllers").unwrap(),
            "cpuset cpu io memory pids\n"
        );
        assert_eq!(fs.read_file("/", "cgroup.subtree_control").unwrap(), "");
        assert_eq!(fs.read_file("/", "cgroup.events"), Err(ENOENT));
        assert_eq!(fs.read_file("/", "cgroup.type"), Err(ENOENT));
        assert_eq!(fs.rmdir("/"), Err(EBUSY));

        // Cannot create directory with same name as control file.
        assert_eq!(fs.mkdir("/cgroup.procs"), Err(EEXIST));

        // Enable cpu + memory on root -> propagated to children.
        fs.write_file("/", "cgroup.subtree_control", "+cpu +memory", None)
            .unwrap();
        assert_eq!(
            fs.read_file("/", "cgroup.subtree_control").unwrap(),
            "cpu memory\n"
        );

        // Unknown controller -> ENOENT; bad prefix -> EINVAL.
        assert_eq!(
            fs.write_file("/", "cgroup.subtree_control", "+bogus", None),
            Err(ENOENT)
        );
        assert_eq!(
            fs.write_file("/", "cgroup.subtree_control", "cpu", None),
            Err(EINVAL)
        );

        fs.mkdir("/apps").unwrap();
        assert_eq!(
            fs.read_file("/apps", "cgroup.controllers").unwrap(),
            "cpu memory\n"
        );
        // `cpu.weight` and `memory.max` are present, but `cpuset.cpus` is not yet enabled.
        assert_eq!(fs.read_file("/apps", "cpu.weight").unwrap(), "100\n");
        assert_eq!(fs.read_file("/apps", "memory.max").unwrap(), "max\n");
        assert_eq!(fs.read_file("/apps", "cpuset.cpus"), Err(ENOENT));

        // Enabling `cpuset` on root immediately exposes it to `/apps`.
        fs.write_file("/", "cgroup.subtree_control", "+cpuset", None)
            .unwrap();
        assert_eq!(
            fs.read_file("/apps", "cpuset.cpus.effective").unwrap(),
            "0-7\n"
        );

        // Propagate `cpu` down from `/apps`, then try removing `cpu` at root -> EBUSY.
        fs.write_file("/apps", "cgroup.subtree_control", "+cpu", None)
            .unwrap();
        assert_eq!(
            fs.write_file("/", "cgroup.subtree_control", "-cpu", None),
            Err(EBUSY)
        );

        // Enforce `cgroup.max.descendants` = 1 on `/apps`.
        fs.write_file("/apps", "cgroup.max.descendants", "1", None)
            .unwrap();
        assert_eq!(
            fs.read_file("/apps", "cgroup.max.descendants").unwrap(),
            "1\n"
        );
        fs.mkdir("/apps/a").unwrap();
        assert_eq!(fs.mkdir("/apps/b"), Err(EAGAIN));
        assert_eq!(fs.mkdir("/apps/a/nested"), Err(EAGAIN));

        // rmdir non-empty fails with EBUSY; succeeds once child is removed.
        assert_eq!(fs.rmdir("/apps"), Err(EBUSY));
        fs.rmdir("/apps/a").unwrap();
        fs.rmdir("/apps").unwrap();
        assert!(!fs.is_dir("/apps"));
    }

    #[test]
    fn no_internal_process_rule_and_threaded_mode() {
        let cb = Arc::new(RecordingCallbacks::default());
        let fs = CgroupFs::with_config(CgroupConfig::default(), cb.clone());

        fs.write_file("/", "cgroup.subtree_control", "+cpu +memory +cpuset", None)
            .unwrap();
        fs.mkdir("/svc").unwrap();

        // Root is exempt from the no-internal-process rule even with subtree_control set.
        fs.register_process(10);
        assert_eq!(fs.read_file("/", "cgroup.procs").unwrap(), "10\n");

        // Move pid 10 into `/svc`.
        fs.write_file("/svc", "cgroup.procs", "10\n", None).unwrap();
        assert_eq!(fs.read_file("/svc", "cgroup.procs").unwrap(), "10\n");
        assert_eq!(
            fs.read_file("/svc", "cgroup.events").unwrap(),
            "populated 1\nfrozen 0\n"
        );

        // Domain controllers and direct tasks still exclude each other.
        assert_eq!(
            fs.write_file("/svc", "cgroup.subtree_control", "+memory", None),
            Err(EBUSY)
        );
        fs.write_file("/", "cgroup.procs", "0", Some(10)).unwrap();
        fs.write_file("/svc", "cgroup.subtree_control", "+memory", None)
            .unwrap();
        assert_eq!(
            fs.write_file("/svc", "cgroup.procs", "10", None),
            Err(EBUSY)
        );
        assert_eq!(
            fs.write_file("/svc", "cgroup.type", "threaded", None),
            Err(EOPNOTSUPP)
        );
        fs.write_file("/svc", "cgroup.subtree_control", "-memory +cpu", None)
            .unwrap();

        // Root can host a threaded child alongside an ordinary domain.
        fs.mkdir("/root-worker").unwrap();
        fs.write_file("/root-worker", "cgroup.type", "threaded", None)
            .unwrap();
        assert_eq!(fs.read_file("/svc", "cgroup.type").unwrap(), "domain\n");
        fs.mkdir("/svc/t1").unwrap();
        fs.mkdir("/svc/t2").unwrap();
        fs.write_file("/svc/t1", "cgroup.type", "threaded", None)
            .unwrap();
        assert_eq!(
            fs.read_file("/svc", "cgroup.type").unwrap(),
            "domain threaded\n"
        );
        assert_eq!(
            fs.read_file("/svc/t1", "cgroup.type").unwrap(),
            "threaded\n"
        );
        assert_eq!(
            fs.read_file("/svc/t2", "cgroup.type").unwrap(),
            "domain invalid\n"
        );
        // Threaded reads and writes into an invalid domain both fail.
        assert_eq!(fs.read_file("/svc/t1", "cgroup.procs"), Err(EOPNOTSUPP));
        assert_eq!(
            fs.write_file("/svc/t2", "cgroup.procs", "10", None),
            Err(EOPNOTSUPP)
        );

        // Verify move callbacks recorded both moves.
        let moves = cb.moves.lock().unwrap();
        assert_eq!(
            *moves,
            vec![
                (10, "/".to_string(), "/svc".to_string()),
                (10, "/svc".to_string(), "/".to_string()),
            ]
        );
    }

    #[test]
    fn controller_files_validation_and_formatting() {
        let fs = CgroupFs::new();
        fs.write_file(
            "/",
            "cgroup.subtree_control",
            "+cpu +cpuset +memory +io",
            None,
        )
        .unwrap();
        fs.mkdir("/g").unwrap();

        // cpu.weight
        fs.write_file("/g", "cpu.weight", "250", None).unwrap();
        assert_eq!(fs.read_file("/g", "cpu.weight").unwrap(), "250\n");
        assert_eq!(fs.write_file("/g", "cpu.weight", "0", None), Err(ERANGE));
        assert_eq!(
            fs.write_file("/g", "cpu.weight", "10001", None),
            Err(ERANGE)
        );
        assert_eq!(fs.write_file("/g", "cpu.weight", "abc", None), Err(EINVAL));

        // cpu.uclamp.min / max
        fs.write_file("/g", "cpu.uclamp.min", "25.5", None).unwrap();
        assert_eq!(fs.read_file("/g", "cpu.uclamp.min").unwrap(), "25.50\n");
        fs.write_file("/g", "cpu.uclamp.max", "max", None).unwrap();
        assert_eq!(fs.read_file("/g", "cpu.uclamp.max").unwrap(), "max\n");
        assert_eq!(
            fs.write_file("/g", "cpu.uclamp.min", "101", None),
            Err(ERANGE)
        );
        assert_eq!(
            fs.write_file("/g", "cpu.uclamp.min", "-1", None),
            Err(EINVAL)
        );

        // cpu.idle
        fs.write_file("/g", "cpu.idle", "1", None).unwrap();
        assert_eq!(fs.read_file("/g", "cpu.idle").unwrap(), "1\n");
        assert_eq!(fs.write_file("/g", "cpu.idle", "2", None), Err(EINVAL));

        // cpuset.cpus + cpuset.cpus.effective inheritance
        fs.write_file("/g", "cpuset.cpus", "0-3,6-7", None).unwrap();
        assert_eq!(fs.read_file("/g", "cpuset.cpus").unwrap(), "0-3,6-7\n");
        assert_eq!(
            fs.read_file("/g", "cpuset.cpus.effective").unwrap(),
            "0-3,6-7\n"
        );
        assert_eq!(
            fs.write_file("/g", "cpuset.cpus", "0-99", None),
            Err(EINVAL)
        );
        assert_eq!(
            fs.write_file("/g", "cpuset.cpus.effective", "0", None),
            Err(EACCES)
        );

        // memory.*
        fs.set_memory_current("/g", 4096 * 1024).unwrap();
        assert_eq!(fs.read_file("/g", "memory.current").unwrap(), "4194304\n");
        assert_eq!(
            fs.write_file("/g", "memory.current", "0", None),
            Err(EACCES)
        );
        for f in [
            "memory.max",
            "memory.high",
            "memory.min",
            "memory.low",
            "memory.swap.max",
        ] {
            fs.write_file("/g", f, "67108864", None).unwrap();
            assert_eq!(fs.read_file("/g", f).unwrap(), "67108864\n");
            fs.write_file("/g", f, "max", None).unwrap();
            assert_eq!(fs.read_file("/g", f).unwrap(), "max\n");
            assert_eq!(fs.write_file("/g", f, "-5", None), Err(EINVAL));
        }

        // io.weight
        fs.write_file("/g", "io.weight", "default 200", None)
            .unwrap();
        fs.write_file("/g", "io.weight", "253:0 500", None).unwrap();
        assert_eq!(
            fs.read_file("/g", "io.weight").unwrap(),
            "default 200\n253:0 500\n"
        );
        assert_eq!(
            fs.write_file("/g", "io.weight", "default 0", None),
            Err(ERANGE)
        );

        // PSI formatting
        fs.set_psi(
            "/g",
            PsiResource::Memory,
            PsiStats {
                some: PsiMetric {
                    avg10: 1.25,
                    avg60: 0.5,
                    avg300: 0.1,
                    total_us: 42_000,
                },
                full: PsiMetric {
                    avg10: 0.25,
                    avg60: 0.0,
                    avg300: 0.0,
                    total_us: 1_500,
                },
            },
        )
        .unwrap();
        assert_eq!(
            fs.read_file("/g", "memory.pressure").unwrap(),
            "some avg10=1.25 avg60=0.50 avg300=0.10 total=42000\n\
             full avg10=0.25 avg60=0.00 avg300=0.00 total=1500\n"
        );
    }

    #[test]
    fn freeze_inheritance_kill_callback_and_psi_epollpri() {
        let cb = Arc::new(RecordingCallbacks::default());
        let fs = CgroupFs::with_config(CgroupConfig::default(), cb.clone());

        fs.mkdir("/parent").unwrap();
        fs.mkdir("/parent/child").unwrap();
        fs.write_file("/parent/child", "cgroup.procs", "101", None)
            .unwrap();
        fs.write_file("/parent/child", "cgroup.procs", "102", None)
            .unwrap();

        // Freeze parent -> child inherits `frozen 1` in cgroup.events even though
        // child's own `cgroup.freeze` remains `0`.
        fs.write_file("/parent", "cgroup.freeze", "1", None)
            .unwrap();
        assert_eq!(fs.read_file("/parent", "cgroup.freeze").unwrap(), "1\n");
        assert_eq!(
            fs.read_file("/parent/child", "cgroup.freeze").unwrap(),
            "0\n"
        );
        assert_eq!(
            fs.read_file("/parent/child", "cgroup.events").unwrap(),
            "populated 1\nfrozen 1\n"
        );
        assert_eq!(
            fs.read_file("/parent", "cgroup.events").unwrap(),
            "populated 1\nfrozen 1\n"
        );

        // Thaw parent -> both become unfrozen.
        fs.write_file("/parent", "cgroup.freeze", "0", None)
            .unwrap();
        assert_eq!(
            fs.read_file("/parent/child", "cgroup.events").unwrap(),
            "populated 1\nfrozen 0\n"
        );

        // cgroup.kill is write-only (`EACCES` on read), rejects non-"1", and fires callback.
        assert_eq!(fs.read_file("/parent", "cgroup.kill"), Err(EACCES));
        assert_eq!(
            fs.write_file("/parent", "cgroup.kill", "0", None),
            Err(EINVAL)
        );
        fs.write_file("/parent", "cgroup.kill", "1", None).unwrap();

        assert_eq!(
            *cb.freezes.lock().unwrap(),
            vec![
                ("/parent".to_string(), true, vec![101, 102]),
                ("/parent".to_string(), false, vec![101, 102]),
            ]
        );
        assert_eq!(
            *cb.kills.lock().unwrap(),
            vec![("/parent".to_string(), vec![101, 102])]
        );

        // PSI pressure trigger (`lmkd` NUL-terminated write) + epoll `EPOLLPRI`.
        assert_eq!(
            fs.register_pressure_trigger("/", PsiResource::Memory, "some 0 1000000")
                .err(),
            Some(EINVAL)
        );
        assert_eq!(
            fs.register_pressure_trigger("/", PsiResource::Memory, "some 150000 100000")
                .err(),
            Some(EINVAL)
        );
        let trig = fs
            .register_pressure_trigger("/", PsiResource::Memory, "some 150000 1000000\0")
            .unwrap();
        assert_eq!(cb.triggers.lock().unwrap().len(), 1);
        assert_eq!(trig.poll_events(), 0);

        let ep = Epoll::create1(0).unwrap();
        let dyn_trig: Arc<dyn Pollable> = trig.clone();
        ep.ctl(
            EPOLL_CTL_ADD,
            7,
            &dyn_trig,
            Some(EpollEvent {
                events: EPOLLPRI,
                data: 0xdead_beef,
            }),
        )
        .unwrap();

        let mut evs = [EpollEvent::default(); 4];
        assert_eq!(
            ep.wait(&mut evs, Some(std::time::Duration::ZERO), None)
                .unwrap(),
            0
        );

        // Below threshold: does not fire.
        assert_eq!(
            fs.notify_pressure("/", PsiResource::Memory, PsiKind::Some, 100_000),
            0
        );
        assert_eq!(
            ep.wait(&mut evs, Some(std::time::Duration::ZERO), None)
                .unwrap(),
            0
        );

        // At threshold: fires and epoll reports EPOLLPRI.
        assert_eq!(
            fs.notify_pressure("/", PsiResource::Memory, PsiKind::Some, 150_000),
            1
        );
        assert_eq!(
            ep.wait(&mut evs, Some(std::time::Duration::ZERO), None)
                .unwrap(),
            1
        );
        assert_eq!(evs[0].events, EPOLLPRI);
        assert_eq!(evs[0].data, 0xdead_beef);

        trig.clear();
        assert_eq!(trig.poll_events(), 0);
        fs.unregister_pressure_trigger(&trig);
    }

    #[test]
    fn android_17_libprocessgroup_max_performance_and_frozen_replay() {
        // Replays stock Android 17 `cgroups.json` + `task_profiles.json`
        // operations performed by `init` and `libprocessgroup`:
        // - v2 hierarchy at `/sys/fs/cgroup`
        // - v1 `cpuset` (noprefix) at `/dev/cpuset`
        // - v1 `memory` (`memcg`) at `/dev/memcg`
        let cb = Arc::new(RecordingCallbacks::default());
        let cfg = CgroupConfig {
            root_controllers: ControllerSet::ALL,
            available_cpus: IdList::from_range(0, 7),
            available_mems: IdList::from_range(0, 0),
        };
        let v2 = CgroupFs::with_config(cfg.clone(), cb.clone());
        let cpuset_v1 = Arc::new(CgroupV1Tree::new(
            V1Controller::Cpuset { noprefix: true },
            cfg.available_cpus.clone(),
            cfg.available_mems.clone(),
        ));
        let memcg_v1 = Arc::new(CgroupV1Tree::new(
            V1Controller::Memory,
            cfg.available_cpus.clone(),
            cfg.available_mems.clone(),
        ));
        v2.attach_v1_hierarchy(1, "cpuset", Arc::clone(&cpuset_v1));
        v2.attach_v1_hierarchy(2, "memory", Arc::clone(&memcg_v1));

        // 1. `init` sets up cgroups according to `cgroups.json` & `init.rc`.
        v2.write_file(
            "/",
            "cgroup.subtree_control",
            "+cpu +cpuset +memory +io",
            None,
        )
        .unwrap();
        for dir in [
            "/top-app",
            "/foreground",
            "/background",
            "/system-background",
            "/restricted",
        ] {
            cpuset_v1.mkdir(dir).unwrap();
        }
        cpuset_v1
            .write_file("/top-app", "cpus", "0-7", None)
            .unwrap();
        cpuset_v1.write_file("/top-app", "mems", "0", None).unwrap();
        cpuset_v1
            .write_file("/background", "cpus", "0-3", None)
            .unwrap();
        cpuset_v1
            .write_file("/background", "mems", "0", None)
            .unwrap();

        memcg_v1.mkdir("/apps").unwrap();
        memcg_v1
            .write_file("/apps", "memory.swappiness", "100", None)
            .unwrap();

        // 2. App process pid=2048 (uid=10123) starts in per-uid/per-pid cgroup v2
        //    directory (`/uid_10123/pid_2048`) as `createProcessGroup` does.
        v2.mkdir("/uid_10123").unwrap();
        v2.write_file("/uid_10123", "cgroup.subtree_control", "+cpu +memory", None)
            .unwrap();
        v2.mkdir("/uid_10123/pid_2048").unwrap();
        v2.write_file("/uid_10123/pid_2048", "cgroup.procs", "2048", None)
            .unwrap();
        memcg_v1
            .write_file("/apps", "cgroup.procs", "2048", None)
            .unwrap();

        // 3. `SetTaskProfiles(2048, {"MaxPerformance"})` from stock A17
        //    `task_profiles.json` (`MaxPerformance` aggregates `HighCapacity` /
        //    `ProcessCapacityMax` -> moves to `/top-app` cpuset and boosts
        //    `cpu.uclamp.min` to `max` / `100.00`).
        cpuset_v1
            .write_file("/top-app", "tasks", "2048", None)
            .unwrap();
        v2.write_file("/uid_10123/pid_2048", "cpu.uclamp.min", "max", None)
            .unwrap();
        v2.write_file("/uid_10123/pid_2048", "cpu.uclamp.max", "max", None)
            .unwrap();

        assert_eq!(cpuset_v1.read_file("/top-app", "tasks").unwrap(), "2048\n");
        assert_eq!(
            v2.read_file("/uid_10123/pid_2048", "cpu.uclamp.min")
                .unwrap(),
            "max\n"
        );
        assert_eq!(
            v2.render_proc_cgroup(2048),
            "1:cpuset:/top-app\n2:memory:/apps\n0::/uid_10123/pid_2048\n"
        );

        // 4. `SetProcessProfiles(10123, 2048, {"Frozen"})` from stock A17
        //    `task_profiles.json` (`SetAttribute` `Freeze` -> writes `"1"` to
        //    `/sys/fs/cgroup/uid_<uid>/pid_<pid>/cgroup.freeze`).
        v2.write_file("/uid_10123/pid_2048", "cgroup.freeze", "1", None)
            .unwrap();

        assert_eq!(
            v2.read_file("/uid_10123/pid_2048", "cgroup.freeze")
                .unwrap(),
            "1\n"
        );
        assert_eq!(
            v2.read_file("/uid_10123/pid_2048", "cgroup.events")
                .unwrap(),
            "populated 1\nfrozen 1\n"
        );
        assert_eq!(
            *cb.moves.lock().unwrap(),
            vec![(2048, "/".to_string(), "/uid_10123/pid_2048".to_string())]
        );
        assert_eq!(
            *cb.freezes.lock().unwrap(),
            vec![("/uid_10123/pid_2048".to_string(), true, vec![2048])]
        );
    }
}
