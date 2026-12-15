// SPDX-License-Identifier: GPL-3.0-or-later

//! The system registers that interpreted guest code sees.
//!
//! [`GuestSysRegs`] answers the interpreter's `MRS` callbacks from the guest
//! CPU model ([`SysRegs`]), the same values translated code gets, and takes
//! the Generic Timer's virtual counter from the host ([`HostCounter`]) on
//! arm64 hosts. Native guest code reads `CNTVCT_EL0` and `CNTFRQ_EL0`
//! directly, so a timestamp taken in interpreted code and one taken in native
//! code then agree. On other hosts the interpreter keeps its deterministic
//! counter.
//!
//! Linux behaviour followed: EL0 may read `CNTVCT_EL0` and `CNTFRQ_EL0`
//! (`CNTKCTL_EL1.EL0VCTEN`, set by `arch_counter_set_user_access` in
//! `drivers/clocksource/arm_arch_timer.c`; Arm ARM D12, the Generic Timer),
//! and `CNTVCTSS_EL0` only on CPUs with `FEAT_ECV` (`HWCAP2_ECV`, from
//! `ID_AA64MMFR0_EL1.ECV` in `arch/arm64/kernel/cpufeature.c`). The
//! interpreter answers `CNTVCTSS_EL0` when the CPU model's
//! `ID_AA64MMFR0_EL1.ECV` is set, which [`crate::cpu`] derives from the host.
//! `CNTPCT_EL0` stays undefined: Linux does not give EL0 the physical counter.

#[cfg(target_arch = "aarch64")]
use anzu_interp::CounterSource;
use anzu_interp::SysRegHandler;

use crate::cpu::SysRegs;

/// [`SysRegHandler`] for interpreted guest code: the guest CPU model's
/// registers and, on arm64 hosts, the host's counter.
#[derive(Clone, Copy, Debug)]
pub struct GuestSysRegs {
    regs: SysRegs,
    #[cfg(target_arch = "aarch64")]
    counter: HostCounter,
}

impl GuestSysRegs {
    /// Answers `MRS` of `CTR_EL0` and the EL0 ID space from `regs`.
    #[must_use]
    pub const fn new(regs: SysRegs) -> Self {
        Self {
            regs,
            #[cfg(target_arch = "aarch64")]
            counter: HostCounter,
        }
    }
}

impl SysRegHandler for GuestSysRegs {
    fn read(&mut self, reg: u32) -> Option<u64> {
        self.regs.get(reg)
    }

    #[cfg(target_arch = "aarch64")]
    fn counter(&mut self) -> Option<&mut dyn CounterSource> {
        Some(&mut self.counter)
    }
}

/// The host's Generic Timer virtual counter, read with `MRS`: the registers
/// native guest code reads.
///
/// Linux arm64 and Darwin both let EL0 read `CNTFRQ_EL0` and `CNTVCT_EL0`.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default)]
pub struct HostCounter;

#[cfg(target_arch = "aarch64")]
impl CounterSource for HostCounter {
    fn frequency(&mut self) -> u64 {
        let frequency: u64;
        // SAFETY: `CNTFRQ_EL0` is readable at EL0 on Linux and Darwin; the
        // read touches no memory.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) frequency,
                options(nomem, nostack, preserves_flags),
            );
        }
        frequency
    }

    fn count(&mut self) -> u64 {
        let count: u64;
        // SAFETY: `CNTVCT_EL0` is readable at EL0 on Linux and Darwin; the
        // read touches no memory. The `isb` orders it after earlier
        // instructions, which `CNTVCTSS_EL0` guarantees by itself (Linux's
        // `arch_timer_read_cntvct_el0` does the same without `FEAT_ECV`).
        unsafe {
            core::arch::asm!(
                "isb",
                "mrs {}, cntvct_el0",
                out(reg) count,
                options(nomem, nostack, preserves_flags),
            );
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use anzu_interp::sysreg::{CTR_EL0, ID_AA64ISAR0_EL1, ID_AA64MMFR0_EL1};
    use anzu_interp::{Exit, HostMemory, Interpreter};

    use super::*;
    use crate::cpu::{CpuModel, Features, HostCpu, from_interp_features};

    const MRS_X0_CNTVCT: u32 = 0xD53B_E040; // mrs x0, cntvct_el0
    const MRS_X1_CNTFRQ: u32 = 0xD53B_E001; // mrs x1, cntfrq_el0
    const MRS_X2_CNTVCTSS: u32 = 0xD53B_E0C2; // mrs x2, cntvctss_el0

    fn model(host_features: Features) -> CpuModel {
        CpuModel::from_host(HostCpu {
            features: host_features,
            icache_line: 64,
            dcache_line: 64,
            cpus: 1,
            cpu_family: 0,
        })
    }

    fn interp_features() -> Features {
        from_interp_features(anzu_interp::INTERP_FEATURES)
    }

    /// The handler answers ID registers from the CPU model, and
    /// `CNTVCTSS_EL0` follows the model's `FEAT_ECV`.
    #[test]
    fn guest_sysregs_follow_the_cpu_model() {
        // SAFETY: none of the system instructions below access memory.
        let mut mem = unsafe { HostMemory::new() };

        let with_ecv = model(interp_features());
        assert!(with_ecv.features().contains(Features::FEAT_ECV));
        let mut regs = GuestSysRegs::new(*with_ecv.regs());
        for key in [CTR_EL0, ID_AA64ISAR0_EL1, ID_AA64MMFR0_EL1] {
            assert_eq!(regs.read(key), with_ecv.regs().get(key));
        }
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        assert_eq!(cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut regs), None);
        assert_ne!(cpu.x()[2], 0);

        let without_ecv = model(interp_features().difference(Features::FEAT_ECV));
        assert!(!without_ecv.features().contains(Features::FEAT_ECV));
        let mut regs = GuestSysRegs::new(*without_ecv.regs());
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        assert_eq!(
            cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut regs),
            Some(Exit::Undefined {
                pc: 0x1000,
                insn: MRS_X2_CNTVCTSS,
            })
        );
        // CNTVCT_EL0 and CNTFRQ_EL0 need no extension.
        assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut regs), None);
        assert_eq!(cpu.step_insn(MRS_X1_CNTFRQ, &mut mem, &mut regs), None);
        assert_ne!(cpu.x()[1], 0);
    }

    #[cfg(target_arch = "aarch64")]
    fn native_cntvct() -> u64 {
        let count: u64;
        // SAFETY: EL0 may read CNTVCT_EL0 on Linux and Darwin.
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) count, options(nomem, nostack));
        }
        count
    }

    #[cfg(target_arch = "aarch64")]
    fn native_cntfrq() -> u64 {
        let frequency: u64;
        // SAFETY: EL0 may read CNTFRQ_EL0 on Linux and Darwin.
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack));
        }
        frequency
    }

    /// Interpreted counter reads agree with native ones: the same frequency,
    /// and a count between the native reads taken before and after.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn interpreted_counter_reads_agree_with_native() {
        // SAFETY: none of the system instructions below access memory.
        let mut mem = unsafe { HostMemory::new() };
        let cpu_model = model(interp_features());
        let mut regs = GuestSysRegs::new(*cpu_model.regs());
        let mut cpu = Interpreter::new(0x1000, 0x2000);

        let frequency = native_cntfrq();
        assert_ne!(frequency, 0);
        let before = native_cntvct();
        assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut regs), None);
        assert_eq!(cpu.step_insn(MRS_X1_CNTFRQ, &mut mem, &mut regs), None);
        assert_eq!(cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut regs), None);
        let after = native_cntvct();

        let (count, interp_frequency, count_ss) = (cpu.x()[0], cpu.x()[1], cpu.x()[2]);
        assert_eq!(interp_frequency, frequency);
        assert!(
            before <= count && count <= count_ss && count_ss <= after,
            "native {before}, interpreted {count} then {count_ss}, native {after}"
        );
    }
}
