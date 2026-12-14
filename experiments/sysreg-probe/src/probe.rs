// SPDX-License-Identifier: GPL-3.0-or-later

//! Each probe is one instruction, emitted as a raw word so that no target
//! feature is needed to build it. A child process runs it with `x0` pointing
//! at a page-aligned buffer, `x1` = 0x1234 and `x2` = 0, then reports `x0`
//! through a pipe; a fault ends the child with 128 + the signal number.

use std::arch::asm;
use std::process::Command;

const X1: u64 = 0x1234;

macro_rules! probe {
    ($name:expr, $word:expr) => {
        ($name, {
            fn run(buf: u64) -> u64 {
                let out: u64;
                // SAFETY: runs in a forked child that exits right after; the
                // instruction may clobber any caller-saved register.
                unsafe {
                    asm!(
                        ".inst {w}",
                        w = const ($word as u32),
                        inout("x0") buf => out,
                        inout("x1") X1 => _,
                        inout("x2") 0u64 => _,
                        clobber_abi("C"),
                        options(nostack),
                    )
                }
                out
            }
            run as fn(u64) -> u64
        })
    };
}

/// A probe's name and the function that runs its instruction.
type Probe = (&'static str, fn(u64) -> u64);

const PROBES: &[Probe] = &[
    probe!("mrs x0, MIDR_EL1", 0xd5380000_u32),
    probe!("mrs x0, MPIDR_EL1", 0xd53800a0_u32),
    probe!("mrs x0, REVIDR_EL1", 0xd53800c0_u32),
    probe!("mrs x0, ID_AA64ISAR0_EL1", 0xd5380600_u32),
    probe!("mrs x0, ID_AA64ISAR1_EL1", 0xd5380620_u32),
    probe!("mrs x0, ID_AA64PFR0_EL1", 0xd5380400_u32),
    probe!("mrs x0, ID_AA64PFR1_EL1", 0xd5380420_u32),
    probe!("mrs x0, ID_AA64ZFR0_EL1", 0xd5380480_u32),
    probe!("mrs x0, ID_AA64MMFR0_EL1", 0xd5380700_u32),
    probe!("mrs x0, CTR_EL0", 0xd53b0020_u32),
    probe!("mrs x0, DCZID_EL0", 0xd53b00e0_u32),
    probe!("mrs x0, CNTVCT_EL0", 0xd53be040_u32),
    probe!("mrs x0, CNTFRQ_EL0", 0xd53be000_u32),
    probe!("mrs x0, CNTPCT_EL0", 0xd53be020_u32),
    probe!("mrs x0, CNTVCTSS_EL0", 0xd53be0c0_u32),
    probe!("mrs x0, TPIDRRO_EL0", 0xd53bd060_u32),
    probe!("mrs x0, TPIDR2_EL0", 0xd53bd0a0_u32),
    probe!("mrs x0, SVCR", 0xd53b4240_u32),
    probe!("mrs x0, TCO", 0xd53b42e0_u32),
    probe!("mrs x0, RNDR", 0xd53b2400_u32),
    probe!("mrs x0, GCSPR_EL0", 0xd53b2520_u32),
    probe!("msr TCO, #0", 0xd503409f_u32),
    probe!("dc zva, x0", 0xd50b7420_u32),
    probe!("dc cvau, x0", 0xd50b7b20_u32),
    probe!("dc civac, x0", 0xd50b7e20_u32),
    probe!("dc cvac, x0", 0xd50b7a20_u32),
    probe!("dc cvap, x0", 0xd50b7c20_u32),
    probe!("ic ivau, x0", 0xd50b7520_u32),
    probe!("pacia x0, x1", 0xdac10020_u32),
    probe!("pacga x0, x0, x1", 0x9ac13000_u32),
    probe!("autia x0, x1", 0xdac11020_u32),
    probe!("paciasp (hint)", 0xd503233f_u32),
    probe!("sb", 0xd50330ff_u32),
    probe!("chkfeat x16", 0xd503251f_u32),
    probe!("rdvl x0, #1 (SVE)", 0x04bf5020_u32),
    probe!("smstart sm (SME)", 0xd503437f_u32),
    probe!("cpyfp [x0]!, [x1]!, x2! (MOPS)", 0x19010440_u32),
    probe!("setp [x0]!, x2!, x1 (MOPS)", 0x19c10440_u32),
    probe!("abs x0, x0 (CSSC)", 0xdac02000_u32),
    probe!("cnt x0, x0 (CSSC)", 0xdac01c00_u32),
    probe!("bc.eq (HBC)", 0x54000030_u32),
    probe!("ldapur x0, [x0] (LRCPC2)", 0xd9400000_u32),
    probe!("ldapr x0, [x0] (LRCPC)", 0xf8bfc000_u32),
    probe!("ldadd x1, x2, [x0] (LSE)", 0xf8210002_u32),
    probe!("sdot (DotProd)", 0x4e829420_u32),
    probe!("smmla (I8MM)", 0x4e82a420_u32),
    probe!("bfdot (BF16)", 0x6e42fc20_u32),
    probe!("fadd h0, h1, h2 (FP16)", 0x1ee22820_u32),
    probe!("frint32x (FRINTTS)", 0x1e68c020_u32),
    probe!("fjcvtzs (JSCVT)", 0x1e7e0000_u32),
    probe!("fcmla (FCMA)", 0x6e82c420_u32),
    probe!("eor3 (SHA3)", 0xce020c20_u32),
    probe!("sha512h (SHA512)", 0xce628020_u32),
    probe!("sm4e (SM4)", 0xcec08420_u32),
    probe!("crc32x (CRC32)", 0x9ac14c00_u32),
    probe!("cfinv (FlagM)", 0xd500401f_u32),
    probe!("axflag (FlagM2)", 0xd500405f_u32),
    probe!("irg x0, x0 (MTE)", 0x9adf1000_u32),
];

extern "C" fn on_fault(sig: libc::c_int) {
    // SAFETY: _exit is async-signal-safe.
    unsafe { libc::_exit(128 + sig) }
}

enum Outcome {
    Value(u64),
    Signal(i32),
    Other(String),
}

fn run_child(f: fn(u64) -> u64) -> Outcome {
    let mut fds = [0; 2];
    // SAFETY: plain POSIX calls; the child only runs the probe, writes eight
    // bytes and exits, and the program has a single thread when it forks.
    unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return Outcome::Other("pipe failed".into());
        }
        let pid = libc::fork();
        if pid == 0 {
            libc::close(fds[0]);
            for sig in [
                libc::SIGILL,
                libc::SIGSEGV,
                libc::SIGBUS,
                libc::SIGTRAP,
                libc::SIGSYS,
            ] {
                libc::signal(sig, on_fault as *const () as libc::sighandler_t);
            }
            let buf = libc::mmap(
                std::ptr::null_mut(),
                1 << 16,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            );
            let v = f(buf as u64);
            libc::write(fds[1], (&v as *const u64).cast(), 8);
            libc::_exit(0);
        }
        libc::close(fds[1]);
        let mut v = 0u64;
        let n = libc::read(fds[0], (&mut v as *mut u64).cast(), 8);
        libc::close(fds[0]);
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
        if n == 8 {
            Outcome::Value(v)
        } else if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) > 128 {
            Outcome::Signal(libc::WEXITSTATUS(status) - 128)
        } else if libc::WIFSIGNALED(status) {
            Outcome::Signal(libc::WTERMSIG(status))
        } else {
            Outcome::Other(format!("status {status:#x}"))
        }
    }
}

fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGILL => "SIGILL".into(),
        libc::SIGSEGV => "SIGSEGV".into(),
        libc::SIGBUS => "SIGBUS".into(),
        libc::SIGTRAP => "SIGTRAP".into(),
        libc::SIGSYS => "SIGSYS".into(),
        s => format!("signal {s}"),
    }
}

pub fn main() {
    println!(
        "# sysreg-probe on {} {}\n",
        std::env::consts::OS,
        os_version()
    );
    println!("`x0` = buffer, `x1` = {X1:#x}, `x2` = 0 before each instruction.\n");
    println!("| Instruction | Result |");
    println!("| --- | --- |");
    for (name, f) in PROBES {
        let result = match run_child(*f) {
            Outcome::Value(v) => format!("ok, x0 = `{v:#x}`"),
            Outcome::Signal(s) => signal_name(s),
            Outcome::Other(s) => s,
        };
        println!("| `{name}` | {result} |");
    }
    println!();
    if cfg!(target_os = "macos") {
        println!("## sysctl hw.optional.arm\n\n```");
        print_command("sysctl", &["hw.optional.arm"]);
        print_command("sysctl", &["machdep.cpu.brand_string", "hw.cpufamily"]);
        println!("```");
    } else {
        println!("## /proc/cpuinfo\n\n```");
        if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
            for line in s
                .lines()
                .filter(|l| l.starts_with("Features") || l.starts_with("CPU part"))
                .take(2)
            {
                println!("{line}");
            }
        }
        println!("```");
    }
}

fn print_command(cmd: &str, args: &[&str]) {
    if let Ok(out) = Command::new(cmd).args(args).output() {
        print!("{}", String::from_utf8_lossy(&out.stdout));
    }
}

fn os_version() -> String {
    let (cmd, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("sw_vers", &["-productVersion"])
    } else {
        ("uname", &["-r"])
    };
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}
