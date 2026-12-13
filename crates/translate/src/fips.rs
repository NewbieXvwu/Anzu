// SPDX-License-Identifier: GPL-3.0-or-later
//! BoringSSL's FIPS module checks, when it loads, an HMAC-SHA-256 of its own
//! code and read-only data against a hash stored in the library. Rewritten
//! code changes that HMAC, so the translator finds the module and stores the
//! HMAC of the translated code in place of the original hash.
//!
//! The module's bounds are not in the symbol table of a stripped library.
//! The integrity test loads them, and the expected hash, through nearby
//! `adrp` sequences, so the translator collects the addresses each stretch
//! of code loads and tries the pairs that could be the bounds until the HMAC
//! of the original bytes equals 32 bytes at one of those addresses.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Where a library's FIPS module and its expected hash are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Module {
    pub text: (u64, u64),
    pub rodata: (u64, u64),
    /// ELF address of the 32-byte expected hash.
    pub hash: u64,
}

/// A string only a FIPS build of BoringSSL contains.
const MARKER: &[u8] = b"FIPS integrity test";
/// Code addresses this close to each other are taken as one function.
const WINDOW: u64 = 0x800;
/// The module is never smaller than this.
const MIN_TEXT: u64 = 0x1_0000;
const MIN_RODATA: u64 = 0x400;

/// The HMAC the integrity test computes over the given code and data.
pub fn hmac(text: &[u8], rodata: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(&[0; 64]).expect("any key length");
    mac.update(&(text.len() as u64).to_le_bytes());
    mac.update(text);
    mac.update(&(rodata.len() as u64).to_le_bytes());
    mac.update(rodata);
    mac.finalize().into_bytes().into()
}

/// Finds the FIPS module of a library. `code` is the `.text` section's
/// address and bytes, `rodata` the `.rodata` section's; `read(v, n)` gives
/// the file's bytes at ELF address `v`.
pub fn find<'a>(
    file: &'a [u8],
    code: (u64, &[u8]),
    rodata: (u64, u64),
    read: impl Fn(u64, u64) -> Option<&'a [u8]>,
) -> Option<Module> {
    if !file.windows(MARKER.len()).any(|w| w == MARKER) {
        return None;
    }
    let loads = address_loads(code, &read);
    let in_text = |v: u64| (code.0..=code.0 + code.1.len() as u64).contains(&v);
    let in_rodata = |v: u64| (rodata.0..=rodata.1).contains(&v);
    for (k, &(pc0, _)) in loads.iter().enumerate() {
        let group: Vec<u64> = loads[k..]
            .iter()
            .take_while(|(pc, _)| pc - pc0 < WINDOW)
            .map(|&(_, t)| t)
            .collect();
        let mut t: Vec<u64> = group.iter().copied().filter(|&v| in_text(v)).collect();
        let mut r: Vec<u64> = group.iter().copied().filter(|&v| in_rodata(v)).collect();
        t.sort_unstable();
        t.dedup();
        r.sort_unstable();
        r.dedup();
        if t.len() < 2 || r.len() < 2 {
            continue;
        }
        let hashes: Vec<(u64, &[u8])> = group
            .iter()
            .filter_map(|&v| read(v, 32).map(|b| (v, b)))
            .collect();
        for (i, &t1) in t.iter().enumerate() {
            for &t2 in &t[i + 1..] {
                if t2 - t1 < MIN_TEXT {
                    continue;
                }
                let Some(text) = read(t1, t2 - t1) else {
                    continue;
                };
                for (j, &r1) in r.iter().enumerate() {
                    for &r2 in &r[j + 1..] {
                        if r2 - r1 < MIN_RODATA {
                            continue;
                        }
                        let Some(data) = read(r1, r2 - r1) else {
                            continue;
                        };
                        let h = hmac(text, data);
                        if let Some(&(at, _)) = hashes.iter().find(|(_, b)| *b == h) {
                            return Some(Module {
                                text: (t1, t2),
                                rodata: (r1, r2),
                                hash: at,
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

/// Every address the code forms with `adrp` and `add`, or loads with `adrp`
/// and `ldr` from a pointer in the file, as (pc, address), in pc order.
fn address_loads<'a>(
    code: (u64, &[u8]),
    read: &impl Fn(u64, u64) -> Option<&'a [u8]>,
) -> Vec<(u64, u64)> {
    let words: Vec<u32> = code
        .1
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect();
    let mut out = Vec::new();
    for (i, &w) in words.iter().enumerate() {
        if w & 0x9f00_0000 != 0x9000_0000 {
            continue;
        }
        let rd = w & 31;
        let imm = (((w >> 5) & 0x7ffff) << 2 | (w >> 29) & 3) as i64;
        let imm = (imm << 43) >> 43;
        let pc = code.0 + 4 * i as u64;
        let page = (pc & !0xfff).wrapping_add((imm << 12) as u64);
        for &w2 in words.iter().skip(i + 1).take(7) {
            if (w2 >> 5) & 31 != rd {
                continue;
            }
            if w2 & 0xffc0_0000 == 0x9100_0000 {
                out.push((pc, page + u64::from((w2 >> 10) & 0xfff)));
            } else if w2 & 0xffc0_0000 == 0xf940_0000 {
                let slot = page + 8 * u64::from((w2 >> 10) & 0xfff);
                if let Some(b) = read(slot, 8) {
                    let v = u64::from_le_bytes(b.try_into().unwrap());
                    if v != 0 {
                        out.push((pc, v));
                    }
                }
            } else {
                continue;
            }
            break;
        }
    }
    out
}
