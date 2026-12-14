// SPDX-License-Identifier: GPL-3.0-or-later
//! ELF auxiliary vector types and AArch64 `AT_HWCAP` / `AT_HWCAP2` bits.
//!
//! `AT_*` constants come from `linux/auxvec.h`; `HWCAP_*` / `HWCAP2_*` re-export
//! the values generated from bionic's cleaned UAPI headers (`crate::uapi`).

pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;
pub const AT_MINSIGSTKSZ: u64 = 51;

pub const HWCAP_FP: u64 = crate::uapi::HWCAP_FP as u64;
pub const HWCAP_ASIMD: u64 = crate::uapi::HWCAP_ASIMD as u64;
pub const HWCAP_EVTSTRM: u64 = crate::uapi::HWCAP_EVTSTRM as u64;
pub const HWCAP_AES: u64 = crate::uapi::HWCAP_AES as u64;
pub const HWCAP_PMULL: u64 = crate::uapi::HWCAP_PMULL as u64;
pub const HWCAP_SHA1: u64 = crate::uapi::HWCAP_SHA1 as u64;
pub const HWCAP_SHA2: u64 = crate::uapi::HWCAP_SHA2 as u64;
pub const HWCAP_CRC32: u64 = crate::uapi::HWCAP_CRC32 as u64;
pub const HWCAP_ATOMICS: u64 = crate::uapi::HWCAP_ATOMICS as u64;
pub const HWCAP_FPHP: u64 = crate::uapi::HWCAP_FPHP as u64;
pub const HWCAP_ASIMDHP: u64 = crate::uapi::HWCAP_ASIMDHP as u64;
pub const HWCAP_CPUID: u64 = crate::uapi::HWCAP_CPUID as u64;
pub const HWCAP_ASIMDRDM: u64 = crate::uapi::HWCAP_ASIMDRDM as u64;
pub const HWCAP_JSCVT: u64 = crate::uapi::HWCAP_JSCVT as u64;
pub const HWCAP_FCMA: u64 = crate::uapi::HWCAP_FCMA as u64;
pub const HWCAP_LRCPC: u64 = crate::uapi::HWCAP_LRCPC as u64;
pub const HWCAP_DCPOP: u64 = crate::uapi::HWCAP_DCPOP as u64;
pub const HWCAP_SHA3: u64 = crate::uapi::HWCAP_SHA3 as u64;
pub const HWCAP_SM3: u64 = crate::uapi::HWCAP_SM3 as u64;
pub const HWCAP_SM4: u64 = crate::uapi::HWCAP_SM4 as u64;
pub const HWCAP_ASIMDDP: u64 = crate::uapi::HWCAP_ASIMDDP as u64;
pub const HWCAP_SHA512: u64 = crate::uapi::HWCAP_SHA512 as u64;
pub const HWCAP_SVE: u64 = crate::uapi::HWCAP_SVE as u64;
pub const HWCAP_ASIMDFHM: u64 = crate::uapi::HWCAP_ASIMDFHM as u64;
pub const HWCAP_DIT: u64 = crate::uapi::HWCAP_DIT as u64;
pub const HWCAP_USCAT: u64 = crate::uapi::HWCAP_USCAT as u64;
pub const HWCAP_ILRCPC: u64 = crate::uapi::HWCAP_ILRCPC as u64;
pub const HWCAP_FLAGM: u64 = crate::uapi::HWCAP_FLAGM as u64;
pub const HWCAP_SSBS: u64 = crate::uapi::HWCAP_SSBS as u64;
pub const HWCAP_SB: u64 = crate::uapi::HWCAP_SB as u64;
pub const HWCAP_PACA: u64 = crate::uapi::HWCAP_PACA as u64;
pub const HWCAP_PACG: u64 = crate::uapi::HWCAP_PACG as u64;
pub const HWCAP_GCS: u64 = crate::uapi::HWCAP_GCS;

pub const HWCAP2_DCPODP: u64 = crate::uapi::HWCAP2_DCPODP as u64;
pub const HWCAP2_SVE2: u64 = crate::uapi::HWCAP2_SVE2 as u64;
pub const HWCAP2_FLAGM2: u64 = crate::uapi::HWCAP2_FLAGM2 as u64;
pub const HWCAP2_FRINT: u64 = crate::uapi::HWCAP2_FRINT as u64;
pub const HWCAP2_I8MM: u64 = crate::uapi::HWCAP2_I8MM as u64;
pub const HWCAP2_BF16: u64 = crate::uapi::HWCAP2_BF16 as u64;
pub const HWCAP2_DGH: u64 = crate::uapi::HWCAP2_DGH as u64;
pub const HWCAP2_RNG: u64 = crate::uapi::HWCAP2_RNG as u64;
pub const HWCAP2_BTI: u64 = crate::uapi::HWCAP2_BTI as u64;
pub const HWCAP2_MTE: u64 = crate::uapi::HWCAP2_MTE as u64;
pub const HWCAP2_ECV: u64 = crate::uapi::HWCAP2_ECV as u64;
pub const HWCAP2_AFP: u64 = crate::uapi::HWCAP2_AFP as u64;
pub const HWCAP2_RPRES: u64 = crate::uapi::HWCAP2_RPRES as u64;
pub const HWCAP2_MTE3: u64 = crate::uapi::HWCAP2_MTE3 as u64;
pub const HWCAP2_SME: u64 = crate::uapi::HWCAP2_SME as u64;
pub const HWCAP2_WFXT: u64 = crate::uapi::HWCAP2_WFXT as u64;
pub const HWCAP2_EBF16: u64 = crate::uapi::HWCAP2_EBF16;
pub const HWCAP2_CSSC: u64 = crate::uapi::HWCAP2_CSSC;
pub const HWCAP2_SME2: u64 = crate::uapi::HWCAP2_SME2;
pub const HWCAP2_SME2P1: u64 = crate::uapi::HWCAP2_SME2P1;
pub const HWCAP2_MOPS: u64 = crate::uapi::HWCAP2_MOPS;
pub const HWCAP2_HBC: u64 = crate::uapi::HWCAP2_HBC;
pub const HWCAP2_LRCPC3: u64 = crate::uapi::HWCAP2_LRCPC3;
pub const HWCAP2_LSE128: u64 = crate::uapi::HWCAP2_LSE128;
