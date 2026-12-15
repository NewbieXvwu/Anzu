// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest instruction boundaries for asynchronous signals (sigreturn(2)).
use crate::signal::Context;

// The two B instructions link a translated site to its stub and back.
// Verify both before interpreting the interrupted PC as a stub. This works
// across islands, slides and dlopen without a mutable signal-time registry.
fn branch(pc: u64, word: u32) -> Option<u64> {
    let displacement = ((word << 6) as i32) >> 4;
    (word >> 26 == 5).then(|| pc.wrapping_add_signed(i64::from(displacement)))
}

pub(crate) fn recover(
    ctx: &mut Context,
    code: impl Fn(u64) -> Option<u32>,
    data: impl Fn(u64) -> Option<u64>,
    tp: impl Fn() -> u64,
) -> Option<()> {
    let mut end = ctx.pc;
    let after = loop {
        if let Some(target) = branch(end, code(end)?) {
            break target;
        }
        if end - ctx.pc == 24 {
            return None;
        }
        end = end.checked_add(4)?;
    };
    let site = after.checked_sub(4)?;
    let start = branch(site, code(site)?)?;
    if start > ctx.pc || end - start > 24 {
        return None;
    }
    let i = (ctx.pc - start) / 4;
    let last = (end - start) / 4;
    let push = code(start)?;
    let mut result = *ctx;
    let committed = match last {
        5 if push == 0xa9bf_7bf0
            && code(start + 12)? == 0xd63f_0200
            && code(start + 16)? == 0xa8c1_7bf0 =>
        {
            // BLR returns at the pop. Never repeat a completed syscall.
            i >= 4
        }
        6 if push & !31 == 0xf81f_0fe0 && code(start + 20)? == 0xf841_07e0 | (push & 31) => {
            let mrs = code(start + 12)?;
            let rt = (mrs & 31) as usize;
            if mrs & !31 != 0xd53b_d060 || rt >= 31 {
                return None;
            }
            // MRS has overwritten the old destination with the host TSD
            // base. Complete the guest read before entering the handler.
            if i == 4 {
                result.x[rt] = tp();
            }
            i >= 4
        }
        6 if push & !0x7c1f == 0xa9bf_03e0
            && code(start + 20)? == 0xa8c1_03e0 | (push & 0x7c1f) =>
        {
            // The store to the TSD slot is the commit point.
            i >= 5
        }
        2 if push & 0x9f00_0000 == 0x9000_0000 => {
            let rt = (push & 31) as usize;
            let ldr = code(start + 4)?;
            if rt >= 31 || ldr & 0xffc0_03ff != 0xf940_0000 | ((push & 31) * 33) {
                return None;
            }
            if i == 1 {
                let imm = u64::from((ldr >> 10) & 4095) * 8;
                result.x[rt] = data(ctx.x[rt].checked_add(imm)?)?;
            }
            i >= 1
        }
        _ => return None,
    };
    if last > 2 && i > 0 && i < last {
        let r = (push & 31) as usize;
        *result.x.get_mut(r)? = data(ctx.sp)?;
        if push >> 24 == 0xa9 {
            let r2 = ((push >> 10) & 31) as usize;
            *result.x.get_mut(r2)? = data(ctx.sp.checked_add(8)?)?;
        }
        result.sp = ctx.sp.checked_add(16)?;
    }
    result.pc = if committed { after } else { site };
    *ctx = result;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_interruption_boundary() {
        const SITE: u64 = 0x1000;
        const START: u64 = 0x2000;
        let svc = [0xa9bf7bf0, 0x90000010, 0xf9400210, 0xd63f0200, 0xa8c17bf0];
        let read = [
            0xf81f0ff0, 0x90000010, 0xf9400610, 0xd53bd069, 0xf8706929, 0xf84107f0,
        ];
        let write = [
            0xa9bf47f0, 0x90000010, 0xf9400610, 0xd53bd071, 0xf8306a29, 0xa8c147f0,
        ];
        let sysreg = [0x90000009, 0xf9400929];
        for (words, commit, saved) in [
            (&svc[..], 4, Some(30)),
            (&read[..], 4, None),
            (&write[..], 5, Some(17)),
            (&sysreg[..], 1, None),
        ] {
            let end = START + words.len() as u64 * 4;
            let back = 0x14000000 | (((SITE + 4).wrapping_sub(end) >> 2) as u32 & 0x03ffffff);
            for i in 0..=words.len() {
                let mut c = Context {
                    pc: START + 4 * i as u64,
                    sp: 0x8010,
                    ..Default::default()
                };
                c.x[16] = 456;
                c.x[9] = 23;
                if let Some(r) = saved {
                    c.x[r] = 123;
                }
                if i > 0 && i < words.len() && words.len() > 2 {
                    c.sp -= 16;
                    c.x[16] = 99;
                    if let Some(r) = saved {
                        c.x[r] = 999;
                    }
                }
                if words == read && i == 4 {
                    c.x[9] = 0xdead;
                }
                if words == sysreg && i == 1 {
                    c.x[9] = 0x3000;
                }
                let _ = recover(
                    &mut c,
                    |addr| match addr {
                        SITE => Some(0x14000400),
                        a if a == end => Some(back),
                        a if (START..end).contains(&a) => Some(words[((a - START) / 4) as usize]),
                        _ => None,
                    },
                    |a| match a {
                        0x8000 => Some(456),
                        0x8008 => Some(123),
                        0x3010 => Some(23),
                        _ => None,
                    },
                    || 23,
                );
                assert_eq!(
                    c.pc,
                    SITE + if i >= commit { 4 } else { 0 },
                    "{words:x?} {i}"
                );
                assert_eq!((c.sp, c.x[16], c.x[9]), (0x8010, 456, 23));
                if let Some(r) = saved {
                    assert_eq!(c.x[r], 123);
                }
            }
        }
    }
}
