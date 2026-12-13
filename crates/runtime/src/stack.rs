// SPDX-License-Identifier: GPL-3.0-or-later
//! The initial process stack Linux gives a new program: `argc`, `argv`,
//! `envp` and the auxiliary vector, with the strings above them.

use anzu_abi::auxv::{AT_EXECFN, AT_NULL, AT_PLATFORM, AT_RANDOM};

/// A built stack: `bytes` belong at `[sp, top)`.
pub struct InitialStack {
    pub sp: u64,
    pub bytes: Vec<u8>,
}

/// Lays out the stack that ends at `top` (16-byte aligned). `aux` holds
/// the auxiliary vector without `AT_RANDOM`, `AT_PLATFORM`, `AT_EXECFN` and
/// the terminating `AT_NULL`, which this adds.
pub fn build(
    top: u64,
    args: &[&[u8]],
    env: &[&[u8]],
    aux: &[(u64, u64)],
    random: [u8; 16],
    platform: &[u8],
) -> InitialStack {
    // Strings and the random bytes, from the top down in the order Linux
    // uses: execfn (the first argument) highest, then the rest.
    let mut strings: Vec<u8> = Vec::new();
    let mut place = |s: &[u8]| -> usize {
        let at = strings.len();
        strings.extend_from_slice(s);
        strings.push(0);
        at
    };
    let arg_at: Vec<usize> = args.iter().map(|a| place(a)).collect();
    let env_at: Vec<usize> = env.iter().map(|e| place(e)).collect();
    let platform_at = place(platform);
    let execfn_at = args.first().map(|a| place(a));
    let random_at = strings.len();
    strings.extend_from_slice(&random);
    let strings_len = (strings.len() as u64).next_multiple_of(16);
    let strings_base = top - strings_len;
    let addr = |at: usize| strings_base + at as u64;

    let mut auxv: Vec<(u64, u64)> = aux.to_vec();
    auxv.push((AT_RANDOM, addr(random_at)));
    auxv.push((AT_PLATFORM, addr(platform_at)));
    if let Some(at) = execfn_at {
        auxv.push((AT_EXECFN, addr(at)));
    }
    auxv.push((AT_NULL, 0));

    let mut words: Vec<u64> = vec![args.len() as u64];
    words.extend(arg_at.iter().map(|&a| addr(a)));
    words.push(0);
    words.extend(env_at.iter().map(|&a| addr(a)));
    words.push(0);
    for (k, v) in auxv {
        words.push(k);
        words.push(v);
    }
    // sp points at argc and must be 16-byte aligned; any padding goes
    // between the table and the strings.
    let pad = if words.len() % 2 == 1 { 8 } else { 0 };
    let sp = strings_base - pad - 8 * words.len() as u64;
    let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bytes.resize(bytes.len() + pad as usize, 0);
    bytes.extend_from_slice(&strings);
    bytes.resize((top - sp) as usize, 0);
    InitialStack { sp, bytes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::auxv::AT_PAGESZ;

    fn word(st: &InitialStack, addr: u64) -> u64 {
        let at = (addr - st.sp) as usize;
        u64::from_le_bytes(st.bytes[at..at + 8].try_into().unwrap())
    }

    fn string(st: &InitialStack, addr: u64) -> Vec<u8> {
        let at = (addr - st.sp) as usize;
        let end = st.bytes[at..].iter().position(|&b| b == 0).unwrap();
        st.bytes[at..at + end].to_vec()
    }

    #[test]
    fn lays_out_like_linux() {
        let top = 0x1_0000_0000;
        for nargs in 1..=3 {
            let args: Vec<&[u8]> = [&b"prog"[..], b"a", b"bc"][..nargs].to_vec();
            let st = build(
                top,
                &args,
                &[b"K=V"],
                &[(AT_PAGESZ, 16384)],
                [7; 16],
                b"aarch64",
            );
            assert_eq!(st.sp % 16, 0);
            assert_eq!(st.sp + st.bytes.len() as u64, top);
            assert_eq!(word(&st, st.sp), nargs as u64);
            for (i, a) in args.iter().enumerate() {
                assert_eq!(string(&st, word(&st, st.sp + 8 + 8 * i as u64)), *a);
            }
            let envp = st.sp + 8 * (nargs as u64 + 2);
            assert_eq!(word(&st, envp - 8), 0);
            assert_eq!(string(&st, word(&st, envp)), b"K=V");
            let mut a = envp + 16;
            let mut keys = Vec::new();
            loop {
                let (k, v) = (word(&st, a), word(&st, a + 8));
                keys.push(k);
                if k == AT_NULL {
                    break;
                }
                if k == AT_RANDOM {
                    assert_eq!(st.bytes[(v - st.sp) as usize], 7);
                }
                if k == AT_PLATFORM {
                    assert_eq!(string(&st, v), b"aarch64");
                }
                a += 16;
            }
            assert_eq!(
                keys,
                [AT_PAGESZ, AT_RANDOM, AT_PLATFORM, AT_EXECFN, AT_NULL]
            );
        }
    }
}
