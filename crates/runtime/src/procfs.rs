// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral renderers for Linux arm64 `/proc` pseudo-files.
//!
//! Formats `/proc/self/maps`, `/proc/self/status`, `/proc/self/stat`, and
//! `/proc/meminfo` byte for byte in Linux's layout from plain Rust data
//! structures without reading host process or kernel state.

use std::fmt::Write;

/// Linux arm64 page size used by Anzu (16 KiB).
pub const PAGE_SIZE: u64 = 16 * 1024;

/// Column at which Linux `show_map_vma` aligns the optional pathname in
/// `/proc/<pid>/maps` (0-based, matching Linux's `seq_pad` column 73).
const MAPS_PATH_COLUMN: usize = 73;

/// Protection and sharing flags for a single `/proc/<pid>/maps` entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    /// `true` renders `s` (shared); `false` renders `p` (private).
    pub shared: bool,
}

impl Perms {
    pub const fn new(read: bool, write: bool, exec: bool, shared: bool) -> Self {
        Self {
            read,
            write,
            exec,
            shared,
        }
    }

    fn write_to(self, out: &mut String) {
        out.push(if self.read { 'r' } else { '-' });
        out.push(if self.write { 'w' } else { '-' });
        out.push(if self.exec { 'x' } else { '-' });
        out.push(if self.shared { 's' } else { 'p' });
    }
}

/// Optional name column for a `/proc/<pid>/maps` line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum MappingName {
    /// Unnamed anonymous mapping (line ends with the trailing space after inode).
    #[default]
    Anonymous,
    /// File-backed path (e.g. `/system/bin/linker64`).
    Path(String),
    /// `[heap]`.
    Heap,
    /// `[stack]`.
    Stack,
    /// `[vdso]`.
    Vdso,
    /// `[vvar]`.
    Vvar,
    /// Named anonymous VMA (`PR_SET_VMA_ANON_NAME`), rendered as `[anon:<name>]`.
    Anon(String),
    /// Any other verbatim label (e.g. `[stack:1234]`).
    Verbatim(String),
}

/// One virtual memory region for `/proc/self/maps`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mapping {
    /// Inclusive start address (aligned to [`PAGE_SIZE`] on 16 KiB arm64).
    pub start: u64,
    /// Exclusive end address (aligned to [`PAGE_SIZE`] on 16 KiB arm64).
    pub end: u64,
    pub perms: Perms,
    /// File offset in bytes (0 for anonymous mappings).
    pub offset: u64,
    /// Major device number (0 for anonymous mappings).
    pub dev_major: u32,
    /// Minor device number (0 for anonymous mappings).
    pub dev_minor: u32,
    /// Inode number (0 for anonymous mappings).
    pub inode: u64,
    pub name: MappingName,
}

/// Renders `/proc/self/maps` in Linux's `show_map_vma` format.
pub fn maps(entries: &[Mapping]) -> String {
    let mut out = String::new();
    for m in entries {
        let line_start = out.len();
        let _ = write!(out, "{:08x}-{:08x} ", m.start, m.end);
        m.perms.write_to(&mut out);
        let _ = write!(
            out,
            " {:08x} {:02x}:{:02x} {} ",
            m.offset, m.dev_major, m.dev_minor, m.inode
        );

        let has_name = !matches!(m.name, MappingName::Anonymous);
        if has_name {
            let line_len = out.len() - line_start;
            if line_len < MAPS_PATH_COLUMN {
                for _ in 0..(MAPS_PATH_COLUMN - line_len) {
                    out.push(' ');
                }
            }
            match &m.name {
                MappingName::Anonymous => {}
                MappingName::Path(path) => {
                    // proc_pid_maps(5): escape LF only; a literal backslash
                    // (even one followed by 012) stays as it was.
                    for (i, part) in path.split('\n').enumerate() {
                        if i != 0 {
                            out.push_str(r"\012");
                        }
                        out.push_str(part);
                    }
                }
                MappingName::Verbatim(p) => out.push_str(p),
                MappingName::Heap => out.push_str("[heap]"),
                MappingName::Stack => out.push_str("[stack]"),
                MappingName::Vdso => out.push_str("[vdso]"),
                MappingName::Vvar => out.push_str("[vvar]"),
                MappingName::Anon(label) => {
                    out.push_str("[anon:");
                    out.push_str(label);
                    out.push(']');
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Linux process / task state character and description.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProcState {
    #[default]
    Running,
    Sleeping,
    DiskSleep,
    Stopped,
    TracingStop,
    Zombie,
    Dead,
    Idle,
}

impl ProcState {
    /// Single-letter code used in `/proc/<pid>/stat` and `/proc/<pid>/status`.
    pub const fn code(self) -> char {
        match self {
            Self::Running => 'R',
            Self::Sleeping => 'S',
            Self::DiskSleep => 'D',
            Self::Stopped => 'T',
            Self::TracingStop => 't',
            Self::Zombie => 'Z',
            Self::Dead => 'X',
            Self::Idle => 'I',
        }
    }

    /// Parenthesized description used in `/proc/<pid>/status`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Sleeping => "sleeping",
            Self::DiskSleep => "disk sleep",
            Self::Stopped => "stopped",
            Self::TracingStop => "tracing stop",
            Self::Zombie => "zombie",
            Self::Dead => "dead",
            Self::Idle => "idle",
        }
    }
}

/// Real, effective, saved-set, and filesystem IDs (`Uid` / `Gid` lines in
/// `/proc/self/status`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredIds {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
    pub fs: u32,
}

impl CredIds {
    pub const fn uniform(id: u32) -> Self {
        Self {
            real: id,
            effective: id,
            saved: id,
            fs: id,
        }
    }
}

/// Plain data inputs for `/proc/self/status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub name: String,
    pub umask: u32,
    pub state: ProcState,
    pub tgid: i32,
    pub ngid: i32,
    pub pid: i32,
    pub ppid: i32,
    pub tracer_pid: i32,
    pub uid: CredIds,
    pub gid: CredIds,
    pub fd_size: u32,
    pub groups: Vec<u32>,
    pub vm_peak_kb: u64,
    pub vm_size_kb: u64,
    pub vm_lck_kb: u64,
    pub vm_pin_kb: u64,
    pub vm_hwm_kb: u64,
    pub vm_rss_kb: u64,
    pub rss_anon_kb: u64,
    pub rss_file_kb: u64,
    pub rss_shmem_kb: u64,
    pub vm_data_kb: u64,
    pub vm_stk_kb: u64,
    pub vm_exe_kb: u64,
    pub vm_lib_kb: u64,
    pub vm_pte_kb: u64,
    pub vm_swap_kb: u64,
    pub threads: u32,
    pub sig_q_count: u64,
    pub sig_q_limit: u64,
    pub sig_pnd: u64,
    pub shd_pnd: u64,
    pub sig_blk: u64,
    pub sig_ign: u64,
    pub sig_cgt: u64,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    pub cap_bnd: u64,
    pub cap_amb: u64,
    pub no_new_privs: u32,
    pub seccomp: u32,
    /// Hex bitmask string for `Cpus_allowed` (e.g. `"ff"`).
    pub cpus_allowed: String,
    /// Range list string for `Cpus_allowed_list` (e.g. `"0-7"`).
    pub cpus_allowed_list: String,
    /// Hex bitmask string for `Mems_allowed` (e.g. `"1"`).
    pub mems_allowed: String,
    /// Range list string for `Mems_allowed_list` (e.g. `"0"`).
    pub mems_allowed_list: String,
    pub voluntary_ctxt_switches: u64,
    pub nonvoluntary_ctxt_switches: u64,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            name: String::new(),
            umask: 0o022,
            state: ProcState::Running,
            tgid: 1,
            ngid: 0,
            pid: 1,
            ppid: 0,
            tracer_pid: 0,
            uid: CredIds::default(),
            gid: CredIds::default(),
            fd_size: 64,
            groups: Vec::new(),
            vm_peak_kb: 0,
            vm_size_kb: 0,
            vm_lck_kb: 0,
            vm_pin_kb: 0,
            vm_hwm_kb: 0,
            vm_rss_kb: 0,
            rss_anon_kb: 0,
            rss_file_kb: 0,
            rss_shmem_kb: 0,
            vm_data_kb: 0,
            vm_stk_kb: 0,
            vm_exe_kb: 0,
            vm_lib_kb: 0,
            vm_pte_kb: 0,
            vm_swap_kb: 0,
            threads: 1,
            sig_q_count: 0,
            sig_q_limit: 0,
            sig_pnd: 0,
            shd_pnd: 0,
            sig_blk: 0,
            sig_ign: 0,
            sig_cgt: 0,
            cap_inh: 0,
            cap_prm: 0,
            cap_eff: 0,
            cap_bnd: 0,
            cap_amb: 0,
            no_new_privs: 0,
            seccomp: 0,
            cpus_allowed: "1".into(),
            cpus_allowed_list: "0".into(),
            mems_allowed: "1".into(),
            mems_allowed_list: "0".into(),
            voluntary_ctxt_switches: 0,
            nonvoluntary_ctxt_switches: 0,
        }
    }
}

/// Renders `/proc/self/status` in Linux's field order and formatting.
pub fn status(s: &Status) -> String {
    let mut out = String::with_capacity(1024);
    // Unlike stat's raw comm, status quotes both LF and backslash.
    out.push_str("Name:\t");
    for c in s.name.chars() {
        match c {
            '\n' => out.push_str(r"\n"),
            '\\' => out.push_str(r"\\"),
            _ => out.push(c),
        }
    }
    out.push('\n');
    let _ = writeln!(out, "Umask:\t{:04o}", s.umask);
    let _ = writeln!(out, "State:\t{} ({})", s.state.code(), s.state.label());
    let _ = writeln!(out, "Tgid:\t{}", s.tgid);
    let _ = writeln!(out, "Ngid:\t{}", s.ngid);
    let _ = writeln!(out, "Pid:\t{}", s.pid);
    let _ = writeln!(out, "PPid:\t{}", s.ppid);
    let _ = writeln!(out, "TracerPid:\t{}", s.tracer_pid);
    let _ = writeln!(
        out,
        "Uid:\t{}\t{}\t{}\t{}",
        s.uid.real, s.uid.effective, s.uid.saved, s.uid.fs
    );
    let _ = writeln!(
        out,
        "Gid:\t{}\t{}\t{}\t{}",
        s.gid.real, s.gid.effective, s.gid.saved, s.gid.fs
    );
    let _ = writeln!(out, "FDSize:\t{}", s.fd_size);
    out.push_str("Groups:\t");
    for (i, g) in s.groups.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{g}");
    }
    if !s.groups.is_empty() {
        out.push(' ');
    }
    out.push('\n');

    let vm_fields = [
        ("VmPeak", s.vm_peak_kb),
        ("VmSize", s.vm_size_kb),
        ("VmLck", s.vm_lck_kb),
        ("VmPin", s.vm_pin_kb),
        ("VmHWM", s.vm_hwm_kb),
        ("VmRSS", s.vm_rss_kb),
        ("RssAnon", s.rss_anon_kb),
        ("RssFile", s.rss_file_kb),
        ("RssShmem", s.rss_shmem_kb),
        ("VmData", s.vm_data_kb),
        ("VmStk", s.vm_stk_kb),
        ("VmExe", s.vm_exe_kb),
        ("VmLib", s.vm_lib_kb),
        ("VmPTE", s.vm_pte_kb),
        ("VmSwap", s.vm_swap_kb),
    ];
    for (label, kb) in vm_fields {
        let _ = writeln!(out, "{label}:\t{kb:>8} kB");
    }

    let _ = writeln!(out, "Threads:\t{}", s.threads);
    let _ = writeln!(out, "SigQ:\t{}/{}", s.sig_q_count, s.sig_q_limit);
    let _ = writeln!(out, "SigPnd:\t{:016x}", s.sig_pnd);
    let _ = writeln!(out, "ShdPnd:\t{:016x}", s.shd_pnd);
    let _ = writeln!(out, "SigBlk:\t{:016x}", s.sig_blk);
    let _ = writeln!(out, "SigIgn:\t{:016x}", s.sig_ign);
    let _ = writeln!(out, "SigCgt:\t{:016x}", s.sig_cgt);
    let _ = writeln!(out, "CapInh:\t{:016x}", s.cap_inh);
    let _ = writeln!(out, "CapPrm:\t{:016x}", s.cap_prm);
    let _ = writeln!(out, "CapEff:\t{:016x}", s.cap_eff);
    let _ = writeln!(out, "CapBnd:\t{:016x}", s.cap_bnd);
    let _ = writeln!(out, "CapAmb:\t{:016x}", s.cap_amb);
    let _ = writeln!(out, "NoNewPrivs:\t{}", s.no_new_privs);
    let _ = writeln!(out, "Seccomp:\t{}", s.seccomp);
    let _ = writeln!(out, "Cpus_allowed:\t{}", s.cpus_allowed);
    let _ = writeln!(out, "Cpus_allowed_list:\t{}", s.cpus_allowed_list);
    let _ = writeln!(out, "Mems_allowed:\t{}", s.mems_allowed);
    let _ = writeln!(out, "Mems_allowed_list:\t{}", s.mems_allowed_list);
    let _ = writeln!(
        out,
        "voluntary_ctxt_switches:\t{}",
        s.voluntary_ctxt_switches
    );
    let _ = writeln!(
        out,
        "nonvoluntary_ctxt_switches:\t{}",
        s.nonvoluntary_ctxt_switches
    );
    out
}

/// The 52 fields of `/proc/<pid>/stat` in Linux order (`man 5 proc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    pub pid: i32,
    /// Command name (field 2, rendered verbatim inside `(...)`; may contain
    /// spaces and parentheses).
    pub comm: String,
    pub state: ProcState,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub tty_nr: i32,
    pub tpgid: i32,
    pub flags: u32,
    pub minflt: u64,
    pub cminflt: u64,
    pub majflt: u64,
    pub cmajflt: u64,
    pub utime: u64,
    pub stime: u64,
    pub cutime: i64,
    pub cstime: i64,
    pub priority: i64,
    pub nice: i64,
    pub num_threads: i64,
    pub itrealvalue: i64,
    pub starttime: u64,
    /// Virtual memory size in bytes.
    pub vsize: u64,
    /// Resident set size in pages (16 KiB pages on arm64 Anzu).
    pub rss: i64,
    pub rsslim: u64,
    pub startcode: u64,
    pub endcode: u64,
    pub startstack: u64,
    pub kstkesp: u64,
    pub kstkeip: u64,
    pub signal: u64,
    pub blocked: u64,
    pub sigignore: u64,
    pub sigcatch: u64,
    pub wchan: u64,
    pub nswap: u64,
    pub cnswap: u64,
    pub exit_signal: i32,
    pub processor: i32,
    pub rt_priority: u32,
    pub policy: u32,
    pub delayacct_blkio_ticks: u64,
    pub guest_time: u64,
    pub cguest_time: i64,
    pub start_data: u64,
    pub end_data: u64,
    pub start_brk: u64,
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
    pub exit_code: i32,
}

impl Default for Stat {
    fn default() -> Self {
        Self {
            pid: 1,
            comm: String::new(),
            state: ProcState::Running,
            ppid: 0,
            pgrp: 1,
            session: 1,
            tty_nr: 0,
            tpgid: -1,
            flags: 0,
            minflt: 0,
            cminflt: 0,
            majflt: 0,
            cmajflt: 0,
            utime: 0,
            stime: 0,
            cutime: 0,
            cstime: 0,
            priority: 20,
            nice: 0,
            num_threads: 1,
            itrealvalue: 0,
            starttime: 0,
            vsize: 0,
            rss: 0,
            rsslim: u64::MAX,
            startcode: 0,
            endcode: 0,
            startstack: 0,
            kstkesp: 0,
            kstkeip: 0,
            signal: 0,
            blocked: 0,
            sigignore: 0,
            sigcatch: 0,
            wchan: 0,
            nswap: 0,
            cnswap: 0,
            exit_signal: 17, // SIGCHLD
            processor: 0,
            rt_priority: 0,
            policy: 0,
            delayacct_blkio_ticks: 0,
            guest_time: 0,
            cguest_time: 0,
            start_data: 0,
            end_data: 0,
            start_brk: 0,
            arg_start: 0,
            arg_end: 0,
            env_start: 0,
            env_end: 0,
            exit_code: 0,
        }
    }
}

/// Renders `/proc/<pid>/stat` (all 52 space-separated fields terminated by `\n`).
pub fn stat(s: &Stat) -> String {
    format!(
        "{} ({}) {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
        s.pid,
        s.comm,
        s.state.code(),
        s.ppid,
        s.pgrp,
        s.session,
        s.tty_nr,
        s.tpgid,
        s.flags,
        s.minflt,
        s.cminflt,
        s.majflt,
        s.cmajflt,
        s.utime,
        s.stime,
        s.cutime,
        s.cstime,
        s.priority,
        s.nice,
        s.num_threads,
        s.itrealvalue,
        s.starttime,
        s.vsize,
        s.rss,
        s.rsslim,
        s.startcode,
        s.endcode,
        s.startstack,
        s.kstkesp,
        s.kstkeip,
        s.signal,
        s.blocked,
        s.sigignore,
        s.sigcatch,
        s.wchan,
        s.nswap,
        s.cnswap,
        s.exit_signal,
        s.processor,
        s.rt_priority,
        s.policy,
        s.delayacct_blkio_ticks,
        s.guest_time,
        s.cguest_time,
        s.start_data,
        s.end_data,
        s.start_brk,
        s.arg_start,
        s.arg_end,
        s.env_start,
        s.env_end,
        s.exit_code,
    )
}

/// Memory statistics in KiB for `/proc/meminfo`, covering the fields read by
/// Android (`ActivityManager`, `libmeminfo`, `ART`, and `toybox`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub mem_total_kb: u64,
    pub mem_free_kb: u64,
    pub mem_available_kb: u64,
    pub buffers_kb: u64,
    pub cached_kb: u64,
    pub swap_cached_kb: u64,
    pub active_kb: u64,
    pub inactive_kb: u64,
    pub active_anon_kb: u64,
    pub inactive_anon_kb: u64,
    pub active_file_kb: u64,
    pub inactive_file_kb: u64,
    pub unevictable_kb: u64,
    pub mlocked_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub dirty_kb: u64,
    pub writeback_kb: u64,
    pub anon_pages_kb: u64,
    pub mapped_kb: u64,
    pub shmem_kb: u64,
    pub kreclaimable_kb: u64,
    pub slab_kb: u64,
    pub sreclaimable_kb: u64,
    pub sunreclaim_kb: u64,
    pub kernel_stack_kb: u64,
    pub page_tables_kb: u64,
    pub commit_limit_kb: u64,
    pub committed_as_kb: u64,
    pub vmalloc_total_kb: u64,
    pub vmalloc_used_kb: u64,
    pub vmalloc_chunk_kb: u64,
    pub cma_total_kb: u64,
    pub cma_free_kb: u64,
}

/// Renders `/proc/meminfo` in Linux's `show_val_kb` column format (values in kB).
pub fn meminfo(m: &MemInfo) -> String {
    let rows = [
        ("MemTotal:", m.mem_total_kb),
        ("MemFree:", m.mem_free_kb),
        ("MemAvailable:", m.mem_available_kb),
        ("Buffers:", m.buffers_kb),
        ("Cached:", m.cached_kb),
        ("SwapCached:", m.swap_cached_kb),
        ("Active:", m.active_kb),
        ("Inactive:", m.inactive_kb),
        ("Active(anon):", m.active_anon_kb),
        ("Inactive(anon):", m.inactive_anon_kb),
        ("Active(file):", m.active_file_kb),
        ("Inactive(file):", m.inactive_file_kb),
        ("Unevictable:", m.unevictable_kb),
        ("Mlocked:", m.mlocked_kb),
        ("SwapTotal:", m.swap_total_kb),
        ("SwapFree:", m.swap_free_kb),
        ("Dirty:", m.dirty_kb),
        ("Writeback:", m.writeback_kb),
        ("AnonPages:", m.anon_pages_kb),
        ("Mapped:", m.mapped_kb),
        ("Shmem:", m.shmem_kb),
        ("KReclaimable:", m.kreclaimable_kb),
        ("Slab:", m.slab_kb),
        ("SReclaimable:", m.sreclaimable_kb),
        ("SUnreclaim:", m.sunreclaim_kb),
        ("KernelStack:", m.kernel_stack_kb),
        ("PageTables:", m.page_tables_kb),
        ("CommitLimit:", m.commit_limit_kb),
        ("Committed_AS:", m.committed_as_kb),
        ("VmallocTotal:", m.vmalloc_total_kb),
        ("VmallocUsed:", m.vmalloc_used_kb),
        ("VmallocChunk:", m.vmalloc_chunk_kb),
        ("CmaTotal:", m.cma_total_kb),
        ("CmaFree:", m.cma_free_kb),
    ];
    let mut out = String::with_capacity(rows.len() * 28);
    for (label, kb) in rows {
        let _ = writeln!(out, "{label:<16}{kb:>8} kB");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_matches_linux_arm64_16k_sample() {
        let entries = [
            Mapping {
                start: 0x0000_0055_8000_0000,
                end: 0x0000_0055_8000_4000, // 16 KiB
                perms: Perms::new(true, false, false, false),
                offset: 0,
                dev_major: 0xfc,
                dev_minor: 0x01,
                inode: 1234,
                name: MappingName::Path("/system/bin/app_process64".into()),
            },
            Mapping {
                start: 0x0000_0055_8000_4000,
                end: 0x0000_0055_8001_0000, // 48 KiB
                perms: Perms::new(true, false, true, false),
                offset: PAGE_SIZE,
                dev_major: 0xfc,
                dev_minor: 0x01,
                inode: 1234,
                name: MappingName::Path("/system/bin/app_process64".into()),
            },
            Mapping {
                start: 0x0000_0055_8001_4000,
                end: 0x0000_0055_8003_4000,
                perms: Perms::new(true, true, false, false),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: MappingName::Heap,
            },
            Mapping {
                start: 0x0000_0070_0000_0000,
                end: 0x0000_0070_0010_0000,
                perms: Perms::new(true, true, false, false),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: MappingName::Anon("dalvik-main space".into()),
            },
            Mapping {
                start: 0x0000_0070_0010_0000,
                end: 0x0000_0070_0010_4000,
                perms: Perms::new(false, false, false, false),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: MappingName::Anonymous,
            },
            Mapping {
                start: 0x0000_007f_c000_0000,
                end: 0x0000_007f_c080_0000,
                perms: Perms::new(true, true, false, false),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: MappingName::Stack,
            },
            Mapping {
                start: 0x0000_007f_d000_0000,
                end: 0x0000_007f_d000_4000,
                perms: Perms::new(true, false, true, true),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: MappingName::Vdso,
            },
        ];

        let expected = concat!(
            "5580000000-5580004000 r--p 00000000 fc:01 1234                           /system/bin/app_process64\n",
            "5580004000-5580010000 r-xp 00004000 fc:01 1234                           /system/bin/app_process64\n",
            "5580014000-5580034000 rw-p 00000000 00:00 0                              [heap]\n",
            "7000000000-7000100000 rw-p 00000000 00:00 0                              [anon:dalvik-main space]\n",
            "7000100000-7000104000 ---p 00000000 00:00 0 \n",
            "7fc0000000-7fc0800000 rw-p 00000000 00:00 0                              [stack]\n",
            "7fd0000000-7fd0004000 r-xs 00000000 00:00 0                              [vdso]\n",
        );

        let rendered = maps(&entries);
        assert_eq!(rendered, expected);

        // Every named line starts its name at column 73 (Linux seq_pad).
        for line in rendered.lines() {
            if let Some(col) = line.find('/').or_else(|| line.find('[')) {
                assert_eq!(col, 73, "wrong path column in line: {line:?}");
            }
        }
    }

    #[test]
    fn maps_pads_short_addresses_to_8_hex_digits() {
        let entries = [Mapping {
            start: 0x0040_0000,
            end: 0x0040_4000,
            perms: Perms::new(true, false, true, false),
            offset: 0,
            dev_major: 0,
            dev_minor: 0x24,
            inode: 7,
            name: MappingName::Path("/bin/sh".into()),
        }];
        let rendered = maps(&entries);
        assert_eq!(
            rendered,
            "00400000-00404000 r-xp 00000000 00:24 7                                  /bin/sh\n"
        );
        assert_eq!(rendered.find('/').unwrap(), 73);
    }

    #[test]
    fn status_matches_linux_arm64_sample() {
        let st = Status {
            name: "main".into(),
            umask: 0o0077,
            state: ProcState::Sleeping,
            tgid: 4200,
            ngid: 0,
            pid: 4200,
            ppid: 1000,
            tracer_pid: 0,
            uid: CredIds::uniform(10123),
            gid: CredIds::uniform(10123),
            fd_size: 128,
            groups: vec![3003, 9997, 20123],
            vm_peak_kb: 1_572_864,
            vm_size_kb: 1_520_640,
            vm_lck_kb: 0,
            vm_pin_kb: 0,
            vm_hwm_kb: 98_304,
            vm_rss_kb: 81_920,
            rss_anon_kb: 49_152,
            rss_file_kb: 32_768,
            rss_shmem_kb: 0,
            vm_data_kb: 131_072,
            vm_stk_kb: 8_192,
            vm_exe_kb: 64,
            vm_lib_kb: 40_960,
            vm_pte_kb: 512,
            vm_swap_kb: 0,
            threads: 14,
            sig_q_count: 0,
            sig_q_limit: 31_415,
            sig_pnd: 0,
            shd_pnd: 0,
            sig_blk: 0x0000_0000_0000_1204,
            sig_ign: 0x0000_0000_0000_1000,
            sig_cgt: 0x0000_0002_0000_44f8,
            cap_inh: 0,
            cap_prm: 0,
            cap_eff: 0,
            cap_bnd: 0x0000_01ff_ffff_ffff,
            cap_amb: 0,
            no_new_privs: 1,
            seccomp: 2,
            cpus_allowed: "ff".into(),
            cpus_allowed_list: "0-7".into(),
            mems_allowed: "1".into(),
            mems_allowed_list: "0".into(),
            voluntary_ctxt_switches: 321,
            nonvoluntary_ctxt_switches: 12,
        };

        let expected = concat!(
            "Name:\tmain\n",
            "Umask:\t0077\n",
            "State:\tS (sleeping)\n",
            "Tgid:\t4200\n",
            "Ngid:\t0\n",
            "Pid:\t4200\n",
            "PPid:\t1000\n",
            "TracerPid:\t0\n",
            "Uid:\t10123\t10123\t10123\t10123\n",
            "Gid:\t10123\t10123\t10123\t10123\n",
            "FDSize:\t128\n",
            "Groups:\t3003 9997 20123 \n",
            "VmPeak:\t 1572864 kB\n",
            "VmSize:\t 1520640 kB\n",
            "VmLck:\t       0 kB\n",
            "VmPin:\t       0 kB\n",
            "VmHWM:\t   98304 kB\n",
            "VmRSS:\t   81920 kB\n",
            "RssAnon:\t   49152 kB\n",
            "RssFile:\t   32768 kB\n",
            "RssShmem:\t       0 kB\n",
            "VmData:\t  131072 kB\n",
            "VmStk:\t    8192 kB\n",
            "VmExe:\t      64 kB\n",
            "VmLib:\t   40960 kB\n",
            "VmPTE:\t     512 kB\n",
            "VmSwap:\t       0 kB\n",
            "Threads:\t14\n",
            "SigQ:\t0/31415\n",
            "SigPnd:\t0000000000000000\n",
            "ShdPnd:\t0000000000000000\n",
            "SigBlk:\t0000000000001204\n",
            "SigIgn:\t0000000000001000\n",
            "SigCgt:\t00000002000044f8\n",
            "CapInh:\t0000000000000000\n",
            "CapPrm:\t0000000000000000\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t000001ffffffffff\n",
            "CapAmb:\t0000000000000000\n",
            "NoNewPrivs:\t1\n",
            "Seccomp:\t2\n",
            "Cpus_allowed:\tff\n",
            "Cpus_allowed_list:\t0-7\n",
            "Mems_allowed:\t1\n",
            "Mems_allowed_list:\t0\n",
            "voluntary_ctxt_switches:\t321\n",
            "nonvoluntary_ctxt_switches:\t12\n",
        );

        assert_eq!(status(&st), expected);
    }

    #[test]
    fn stat_matches_linux_arm64_sample_and_parses_like_bionic_and_toybox() {
        let st = Stat {
            pid: 4200,
            comm: "my (weird) proc".into(),
            state: ProcState::Running,
            ppid: 1000,
            pgrp: 1000,
            session: 1,
            tty_nr: 0,
            tpgid: -1,
            flags: 4_194_304,
            minflt: 1024,
            cminflt: 12,
            majflt: 3,
            cmajflt: 0,
            utime: 150,
            stime: 45,
            cutime: 5,
            cstime: 2,
            priority: 20,
            nice: 0,
            num_threads: 14,
            itrealvalue: 0,
            starttime: 98_765,
            vsize: 1_557_135_360,
            rss: 5120, // 5120 * 16 KiB = 80 MiB
            rsslim: u64::MAX,
            startcode: 0x55_8000_0000,
            endcode: 0x55_8001_0000,
            startstack: 0x7f_c07f_f000,
            kstkesp: 0,
            kstkeip: 0,
            signal: 0,
            blocked: 0x1204,
            sigignore: 0x1000,
            sigcatch: 0x44f8,
            wchan: 0,
            nswap: 0,
            cnswap: 0,
            exit_signal: 17,
            processor: 3,
            rt_priority: 0,
            policy: 0,
            delayacct_blkio_ticks: 8,
            guest_time: 0,
            cguest_time: 0,
            start_data: 0x55_8001_0000,
            end_data: 0x55_8001_4000,
            start_brk: 0x55_8001_4000,
            arg_start: 0x7f_c07f_f100,
            arg_end: 0x7f_c07f_f140,
            env_start: 0x7f_c07f_f140,
            env_end: 0x7f_c07f_f400,
            exit_code: 0,
        };

        let expected = "4200 (my (weird) proc) R 1000 1000 1 0 -1 4194304 1024 12 3 0 150 45 5 2 20 0 14 0 98765 1557135360 5120 18446744073709551615 367219703808 367219769344 548690456576 0 0 0 4612 4096 17656 0 0 0 17 3 0 0 8 0 0 367219769344 367219785728 367219785728 548690456832 548690456896 548690456896 548690457600 0\n";
        let rendered = stat(&st);
        assert_eq!(rendered, expected);

        // Parse the way bionic / toybox do: find first '(' and last ')'.
        let line = rendered.strip_suffix('\n').unwrap();
        let open = line.find('(').unwrap();
        let close = line.rfind(')').unwrap();
        let pid: i32 = line[..open].trim().parse().unwrap();
        let comm = &line[open + 1..close];
        assert_eq!(pid, 4200);
        assert_eq!(comm, "my (weird) proc");

        // Remaining 50 fields follow ") " and bring the total to 52.
        let rest: Vec<&str> = line[close + 1..].split_whitespace().collect();
        assert_eq!(rest.len(), 50);
        assert_eq!(rest[0], "R"); // field 3: state
        assert_eq!(rest[1], "1000"); // field 4: ppid
        assert_eq!(rest[17], "14"); // field 20: num_threads
        assert_eq!(rest[19], "98765"); // field 22: starttime
        assert_eq!(rest[20], "1557135360"); // field 23: vsize
        assert_eq!(rest[21], "5120"); // field 24: rss
        assert_eq!(rest[35], "17"); // field 38: exit_signal
        assert_eq!(rest[36], "3"); // field 39: processor
        assert_eq!(rest[49], "0"); // field 52: exit_code
    }

    #[test]
    fn meminfo_matches_linux_arm64_sample() {
        let mi = MemInfo {
            mem_total_kb: 8_388_608,
            mem_free_kb: 2_097_152,
            mem_available_kb: 5_242_880,
            buffers_kb: 131_072,
            cached_kb: 3_145_728,
            swap_cached_kb: 0,
            active_kb: 3_670_016,
            inactive_kb: 1_572_864,
            active_anon_kb: 2_097_152,
            inactive_anon_kb: 524_288,
            active_file_kb: 1_572_864,
            inactive_file_kb: 1_048_576,
            unevictable_kb: 65_536,
            mlocked_kb: 65_536,
            swap_total_kb: 4_194_304,
            swap_free_kb: 4_194_304,
            dirty_kb: 128,
            writeback_kb: 0,
            anon_pages_kb: 2_621_440,
            mapped_kb: 524_288,
            shmem_kb: 32_768,
            kreclaimable_kb: 196_608,
            slab_kb: 327_680,
            sreclaimable_kb: 196_608,
            sunreclaim_kb: 131_072,
            kernel_stack_kb: 32_768,
            page_tables_kb: 65_536,
            commit_limit_kb: 8_388_608,
            committed_as_kb: 4_718_592,
            vmalloc_total_kb: 135_291_469_824,
            vmalloc_used_kb: 65_536,
            vmalloc_chunk_kb: 0,
            cma_total_kb: 262_144,
            cma_free_kb: 196_608,
        };

        let expected = concat!(
            "MemTotal:        8388608 kB\n",
            "MemFree:         2097152 kB\n",
            "MemAvailable:    5242880 kB\n",
            "Buffers:          131072 kB\n",
            "Cached:          3145728 kB\n",
            "SwapCached:            0 kB\n",
            "Active:          3670016 kB\n",
            "Inactive:        1572864 kB\n",
            "Active(anon):    2097152 kB\n",
            "Inactive(anon):   524288 kB\n",
            "Active(file):    1572864 kB\n",
            "Inactive(file):  1048576 kB\n",
            "Unevictable:       65536 kB\n",
            "Mlocked:           65536 kB\n",
            "SwapTotal:       4194304 kB\n",
            "SwapFree:        4194304 kB\n",
            "Dirty:               128 kB\n",
            "Writeback:             0 kB\n",
            "AnonPages:       2621440 kB\n",
            "Mapped:           524288 kB\n",
            "Shmem:             32768 kB\n",
            "KReclaimable:     196608 kB\n",
            "Slab:             327680 kB\n",
            "SReclaimable:     196608 kB\n",
            "SUnreclaim:       131072 kB\n",
            "KernelStack:       32768 kB\n",
            "PageTables:        65536 kB\n",
            "CommitLimit:     8388608 kB\n",
            "Committed_AS:    4718592 kB\n",
            "VmallocTotal:   135291469824 kB\n",
            "VmallocUsed:       65536 kB\n",
            "VmallocChunk:          0 kB\n",
            "CmaTotal:         262144 kB\n",
            "CmaFree:          196608 kB\n",
        );

        assert_eq!(meminfo(&mi), expected);
    }
}
