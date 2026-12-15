// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux signals as a guest sees them: numbers (Linux's arm64, asm-generic,
//! and Darwin's differ above the first few), the actions and masks a guest
//! sets, the `rt_sigframe` the kernel builds on the guest stack, and wait
//! statuses. Host-neutral; the Darwin backend delivers.

/// (Linux, Darwin) for every signal both have.
const MAP: &[(u32, u32)] = &[
    (1, 1),   // SIGHUP
    (2, 2),   // SIGINT
    (3, 3),   // SIGQUIT
    (4, 4),   // SIGILL
    (5, 5),   // SIGTRAP
    (6, 6),   // SIGABRT
    (7, 10),  // SIGBUS
    (8, 8),   // SIGFPE
    (9, 9),   // SIGKILL
    (10, 30), // SIGUSR1
    (11, 11), // SIGSEGV
    (12, 31), // SIGUSR2
    (13, 13), // SIGPIPE
    (14, 14), // SIGALRM
    (15, 15), // SIGTERM
    (17, 20), // SIGCHLD
    (18, 19), // SIGCONT
    (19, 17), // SIGSTOP
    (20, 18), // SIGTSTP
    (21, 21), // SIGTTIN
    (22, 22), // SIGTTOU
    (23, 16), // SIGURG
    (24, 24), // SIGXCPU
    (25, 25), // SIGXFSZ
    (26, 26), // SIGVTALRM
    (27, 27), // SIGPROF
    (28, 28), // SIGWINCH
    (29, 23), // SIGIO
    (31, 12), // SIGSYS
];

/// The Darwin signal for a Linux one, if Darwin has it.
pub fn to_darwin(linux: u32) -> Option<u32> {
    MAP.iter().find(|&&(l, _)| l == linux).map(|&(_, d)| d)
}

/// The Linux signal for a Darwin one, if Linux has it.
pub fn to_linux(darwin: u32) -> Option<u32> {
    MAP.iter().find(|&&(_, d)| d == darwin).map(|&(l, _)| l)
}

/// Linux signal numbers the runtime treats specially.
pub mod sig {
    pub const SIGILL: u32 = 4;
    pub const SIGTRAP: u32 = 5;
    pub const SIGBUS: u32 = 7;
    pub const SIGFPE: u32 = 8;
    pub const SIGKILL: u32 = 9;
    pub const SIGSEGV: u32 = 11;
    pub const SIGCHLD: u32 = 17;
    pub const SIGSTOP: u32 = 19;
}

/// Highest Linux signal number.
pub const NSIG: u32 = 64;

/// `sa_handler` values.
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// `sa_flags` bits (asm-generic/signal.h).
pub const SA_SIGINFO: u64 = 0x4;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

/// `ss_flags` values.
pub const SS_ONSTACK: u32 = 1;
pub const SS_DISABLE: u32 = 2;

/// The bit for signal `sig` in a Linux `sigset_t`.
pub const fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

/// Signals no mask can block.
pub const UNBLOCKABLE: u64 = bit(sig::SIGKILL) | bit(sig::SIGSTOP);

/// A guest's `struct sigaction` as the arm64 kernel takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Action {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl Action {
    pub const SIZE: usize = 32;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        Action {
            handler: w(0),
            flags: w(1),
            restorer: w(2),
            mask: w(3),
        }
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        for (i, v) in [self.handler, self.flags, self.restorer, self.mask]
            .into_iter()
            .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Whether the guest runs code for this signal.
    pub fn catches(&self) -> bool {
        self.handler != SIG_DFL && self.handler != SIG_IGN
    }
}

/// A guest's alternate signal stack (`stack_t`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AltStack {
    pub sp: u64,
    pub flags: u32,
    pub size: u64,
}

impl AltStack {
    pub const SIZE: usize = 24;

    pub fn disabled() -> Self {
        AltStack {
            sp: 0,
            flags: SS_DISABLE,
            size: 0,
        }
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        AltStack {
            sp: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            flags: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            size: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        }
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0..8].copy_from_slice(&self.sp.to_le_bytes());
        b[8..12].copy_from_slice(&self.flags.to_le_bytes());
        b[16..24].copy_from_slice(&self.size.to_le_bytes());
        b
    }

    /// Whether `sp` lies on this stack.
    pub fn contains(&self, sp: u64) -> bool {
        self.flags & SS_DISABLE == 0 && sp > self.sp && sp <= self.sp + self.size
    }

    /// The stack as `sigaltstack` reports it with the guest at `sp`.
    pub fn report(&self, sp: u64) -> Self {
        let mut s = *self;
        if self.contains(sp) {
            s.flags |= SS_ONSTACK;
        }
        s
    }
}

/// A guest thread's registers, as a signal frame records them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Context {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// Only the condition flags (bits 31–28) are kept.
    pub pstate: u64,
    pub fpsr: u32,
    pub fpcr: u32,
    pub v: [u128; 32],
}

/// `siginfo_t`, 128 bytes.
pub type SigInfo = [u8; 128];

/// `si_code` values.
pub const SI_USER: i32 = 0;
pub const SI_TKILL: i32 = -6;

/// A `siginfo_t` with the fields every kind shares and, at offset 16, the
/// first two words of the union (`si_pid`/`si_uid` or `si_addr`).
pub fn siginfo(signo: u32, code: i32, words: [u64; 3]) -> SigInfo {
    let mut b = [0; 128];
    b[0..4].copy_from_slice(&signo.to_le_bytes());
    b[8..12].copy_from_slice(&code.to_le_bytes());
    for (i, w) in words.into_iter().enumerate() {
        b[16 + i * 8..24 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

/// A `siginfo_t` for a signal sent by process `pid` as user `uid`.
pub fn siginfo_sent(signo: u32, code: i32, pid: u32, uid: u32) -> SigInfo {
    siginfo(signo, code, [u64::from(pid) | u64::from(uid) << 32, 0, 0])
}

/// A `siginfo_t` for `SIGCHLD`: `status` is the exit code or the (Linux)
/// signal, as `code` says.
pub fn siginfo_child(code: i32, pid: u32, uid: u32, status: i32) -> SigInfo {
    siginfo(
        sig::SIGCHLD,
        code,
        [
            u64::from(pid) | u64::from(uid) << 32,
            status as u32 as u64,
            0,
        ],
    )
}

// Layout of the arm64 rt_sigframe: siginfo, then ucontext, then a frame
// record. Offsets within the ucontext.
const UC: usize = 128;
const UC_STACK: usize = 16;
const UC_SIGMASK: usize = 40;
const UC_MCONTEXT: usize = 176;
const SC_REGS: usize = 8;
const SC_SP: usize = 256;
const SC_PC: usize = 264;
const SC_PSTATE: usize = 272;
const SC_RESERVED: usize = 288;
const UCONTEXT_SIZE: usize = 4560;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 528;

/// Bytes a signal frame takes on the guest stack, frame record included.
pub const FRAME_SIZE: usize = UC + UCONTEXT_SIZE + 16;

/// Where a frame's parts are, as guest addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameAddrs {
    pub frame: u64,
    pub info: u64,
    pub ucontext: u64,
    pub record: u64,
}

/// Where a signal frame goes when the guest is at `sp`.
pub fn frame_at(sp: u64) -> FrameAddrs {
    let frame = (sp - FRAME_SIZE as u64) & !15;
    FrameAddrs {
        frame,
        info: frame,
        ucontext: frame + UC as u64,
        record: frame + (UC + UCONTEXT_SIZE) as u64,
    }
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Writes the frame for a signal interrupting `ctx` into `b`, which stands
/// for guest memory at `addrs.frame`.
pub fn write_frame(
    b: &mut [u8; FRAME_SIZE],
    ctx: &Context,
    info: &SigInfo,
    mask: u64,
    stack: AltStack,
    fault_address: u64,
) {
    b.fill(0);
    put(b, 0, info);
    let uc = UC;
    put(b, uc + UC_STACK, &stack.to_bytes());
    put(b, uc + UC_SIGMASK, &mask.to_le_bytes());
    let sc = uc + UC_MCONTEXT;
    put(b, sc, &fault_address.to_le_bytes());
    for (i, r) in ctx.x.iter().enumerate() {
        put(b, sc + SC_REGS + i * 8, &r.to_le_bytes());
    }
    put(b, sc + SC_SP, &ctx.sp.to_le_bytes());
    put(b, sc + SC_PC, &ctx.pc.to_le_bytes());
    put(b, sc + SC_PSTATE, &(ctx.pstate & 0xf000_0000).to_le_bytes());
    let fp = sc + SC_RESERVED;
    put(b, fp, &FPSIMD_MAGIC.to_le_bytes());
    put(b, fp + 4, &FPSIMD_SIZE.to_le_bytes());
    put(b, fp + 8, &ctx.fpsr.to_le_bytes());
    put(b, fp + 12, &ctx.fpcr.to_le_bytes());
    for (i, v) in ctx.v.iter().enumerate() {
        put(b, fp + 16 + i * 16, &v.to_le_bytes());
    }
    // The terminating record after fpsimd_context stays zero.
    let rec = UC + UCONTEXT_SIZE;
    put(b, rec, &ctx.x[29].to_le_bytes());
    put(b, rec + 8, &ctx.x[30].to_le_bytes());
}

/// The registers and mask a `ucontext` holds (`b` is its 4560 bytes), as
/// `rt_sigreturn` restores them. Vector state is taken from the
/// `fpsimd_context` record if the guest left one; otherwise `fallback`'s.
pub fn read_ucontext(b: &[u8], fallback: &Context) -> (Context, u64) {
    let mut ctx = *fallback;
    let sc = UC_MCONTEXT;
    for (i, r) in ctx.x.iter_mut().enumerate() {
        *r = get64(b, sc + SC_REGS + i * 8);
    }
    ctx.sp = get64(b, sc + SC_SP);
    ctx.pc = get64(b, sc + SC_PC);
    ctx.pstate = get64(b, sc + SC_PSTATE) & 0xf000_0000;
    // Walk the records in __reserved for fpsimd_context.
    let mut at = sc + SC_RESERVED;
    let end = sc + SC_RESERVED + 4096;
    while at + 8 <= end {
        let (magic, size) = (get32(b, at), get32(b, at + 4) as usize);
        if magic == 0 || size < 8 || at + size > end {
            break;
        }
        if magic == FPSIMD_MAGIC && size >= FPSIMD_SIZE as usize {
            ctx.fpsr = get32(b, at + 8);
            ctx.fpcr = get32(b, at + 12);
            for (i, v) in ctx.v.iter_mut().enumerate() {
                *v = u128::from_le_bytes(b[at + 16 + i * 16..at + 32 + i * 16].try_into().unwrap());
            }
        }
        at += size;
    }
    (ctx, get64(b, UC_SIGMASK) & !UNBLOCKABLE)
}

/// Bytes of a `ucontext`.
pub const UCONTEXT_BYTES: usize = UCONTEXT_SIZE;

/// The registers a handler starts with: Linux passes the signal, the
/// siginfo and the ucontext, points `x29` at the frame record and returns
/// to the restorer; every other register keeps its value.
pub fn handler_context(ctx: &Context, addrs: &FrameAddrs, sig: u32, action: &Action) -> Context {
    let mut h = *ctx;
    h.x[0] = sig.into();
    h.x[1] = addrs.info;
    h.x[2] = addrs.ucontext;
    h.x[29] = addrs.record;
    h.x[30] = action.restorer;
    h.sp = addrs.frame;
    h.pc = action.handler;
    h
}

/// A process's signal actions, which all its threads share.
#[derive(Clone, Debug)]
pub struct Actions(pub [Action; NSIG as usize]);

impl Default for Actions {
    fn default() -> Self {
        Actions([Action::default(); NSIG as usize])
    }
}

/// Access to one process's dispositions. Darwin masks local signals before
/// entering, so a handler cannot spin on its own interrupted writer.
#[cfg(any(test, target_vendor = "apple"))]
#[derive(Default)]
pub(crate) struct PublishedActions {
    held: std::sync::atomic::AtomicBool,
    table: std::cell::UnsafeCell<Actions>,
}

#[cfg(any(test, target_vendor = "apple"))]
// SAFETY: the table is only borrowed while holding the exclusive gate.
unsafe impl Sync for PublishedActions {}

#[cfg(any(test, target_vendor = "apple"))]
impl PublishedActions {
    // Callers keep guest transfers and frame construction outside the gate.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut Actions) -> R) -> R {
        use std::sync::atomic::Ordering;
        #[cfg(target_vendor = "apple")]
        let old = crate::darwin::signal::block_all();
        while self.held.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        // SAFETY: the acquire above excludes other access until the release.
        let result = f(unsafe { &mut *self.table.get() });
        self.held.store(false, Ordering::Release);
        #[cfg(target_vendor = "apple")]
        crate::darwin::signal::restore_mask(&old);
        result
    }

    pub(crate) fn select(&self, s: u32, reset: impl FnOnce(Action)) -> Action {
        self.with(|table| {
            let a = *table.get(s);
            if a.catches() && a.flags & SA_RESETHAND != 0 {
                table.set(s, Action::default());
                reset(Action::default());
            }
            a
        })
    }
}

impl Actions {
    pub fn get(&self, sig: u32) -> &Action {
        &self.0[sig as usize - 1]
    }

    pub fn set(&mut self, sig: u32, action: Action) {
        self.0[sig as usize - 1] = action;
    }

    /// The actions a new program starts with after `execve`: caught
    /// signals go back to their default action; ignored ones stay.
    pub fn exec(&mut self) {
        for a in &mut self.0 {
            if a.catches() {
                *a = Action::default();
            }
        }
    }
}

/// One guest thread's signal state: its mask and alternate stack.
#[derive(Clone, Debug)]
pub struct Thread {
    pub mask: u64,
    pub altstack: AltStack,
}

impl Default for Thread {
    fn default() -> Self {
        Thread {
            mask: 0,
            altstack: AltStack::disabled(),
        }
    }
}

impl Thread {
    /// The lowest signal in `pending` that the mask lets through.
    pub fn next(&self, pending: u64) -> Option<u32> {
        let ready = pending & (!self.mask | UNBLOCKABLE);
        (ready != 0).then(|| ready.trailing_zeros() + 1)
    }

    /// Delivers `sig` to this thread at `ctx`: the frame to write (where
    /// and what goes in it is up to the caller) and the handler's
    /// registers. `saved_mask` is the mask the frame restores, the current
    /// one unless a call like `rt_sigsuspend` changed it for its duration.
    pub fn deliver(
        &mut self,
        actions: &mut Actions,
        ctx: &Context,
        sig: u32,
        saved_mask: u64,
    ) -> (FrameAddrs, AltStack, Context) {
        let action = *actions.get(sig);
        if action.flags & SA_RESETHAND != 0 {
            actions.set(sig, Action::default());
        }
        self.deliver_selected(action, ctx, sig, saved_mask)
    }

    pub(crate) fn deliver_selected(
        &mut self,
        action: Action,
        ctx: &Context,
        sig: u32,
        saved_mask: u64,
    ) -> (FrameAddrs, AltStack, Context) {
        let sp = if action.flags & SA_ONSTACK != 0
            && self.altstack.flags & SS_DISABLE == 0
            && !self.altstack.contains(ctx.sp)
        {
            self.altstack.sp + self.altstack.size
        } else {
            ctx.sp
        };
        let addrs = frame_at(sp);
        let stack = self.altstack.report(ctx.sp);
        let handler = handler_context(ctx, &addrs, sig, &action);
        self.mask = saved_mask | action.mask;
        if action.flags & SA_NODEFER == 0 {
            self.mask |= bit(sig);
        }
        self.mask &= !UNBLOCKABLE;
        (addrs, stack, handler)
    }

    /// The thread a new program starts on after `execve` keeps its mask
    /// and loses its alternate stack.
    pub fn exec(&mut self) {
        self.altstack = AltStack::disabled();
    }
}

/// Linux `wait` option bits and their Darwin equivalents.
pub fn wait_options_to_darwin(linux: u64) -> Option<i32> {
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    // __WNOTHREAD, __WALL, __WCLONE: about threads, which Darwin children
    // never are.
    const IGNORED: u64 = 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
    if linux & !(WNOHANG | WUNTRACED | WCONTINUED | IGNORED) != 0 {
        return None;
    }
    let mut d = 0;
    if linux & WNOHANG != 0 {
        d |= 1;
    }
    if linux & WUNTRACED != 0 {
        d |= 2;
    }
    if linux & WCONTINUED != 0 {
        d |= 0x10;
    }
    Some(d)
}

/// A Darwin wait status as Linux encodes it: the layouts match, but signal
/// numbers differ and Linux reports a continued child as `0xffff`.
pub fn wait_status_to_linux(darwin: i32) -> i32 {
    let low = darwin & 0x7f;
    let map = |s: i32| to_linux(s as u32).map_or(s, |l| l as i32);
    match low {
        0 => darwin,
        0x7f => {
            let stop = (darwin >> 8) & 0xff;
            if stop == 19 {
                // Darwin's SIGCONT: WIFCONTINUED.
                0xffff
            } else {
                0x7f | map(stop) << 8
            }
        }
        sig => map(sig) | (darwin & 0x80),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_shot_is_consumed_once_and_frame_uses_selected_action() {
        let table = PublishedActions::default();
        let action = Action {
            handler: 0x5000,
            flags: SA_RESETHAND,
            mask: bit(12),
            ..Action::default()
        };
        table.with(|a| a.set(10, action));
        let barrier = std::sync::Barrier::new(2);
        let take = || {
            barrier.wait();
            table.select(10, |_| {})
        };
        let mut pair = std::thread::scope(|scope| {
            let other = scope.spawn(take);
            [take(), other.join().unwrap()]
        });
        pair.sort_by_key(|a| a.handler);
        assert_eq!(pair, [Action::default(), action]);
        table.with(|a| {
            a.set(
                10,
                Action {
                    handler: 0x6000,
                    ..Action::default()
                },
            )
        });
        let mut thread = Thread::default();
        let ctx = Context {
            sp: 0x400000,
            ..Context::default()
        };
        let (_, _, handler) = thread.deliver_selected(pair[1], &ctx, 10, 0);
        assert_eq!(handler.pc, action.handler);
        assert_eq!(thread.mask, bit(10) | bit(12));
        assert_eq!(table.select(10, |_| {}).handler, 0x6000);
    }

    #[test]
    fn maps_both_ways() {
        assert_eq!(to_darwin(17), Some(20));
        assert_eq!(to_linux(20), Some(17));
        assert_eq!(to_darwin(16), None); // SIGSTKFLT
        assert_eq!(to_linux(29), None); // SIGINFO
        for &(l, d) in MAP {
            assert_eq!(to_linux(to_darwin(l).unwrap()), Some(l));
            assert_eq!(to_darwin(to_linux(d).unwrap()), Some(d));
        }
    }

    fn sample() -> Context {
        let mut c = Context::default();
        for (i, r) in c.x.iter_mut().enumerate() {
            *r = 0x1000 + i as u64;
        }
        c.sp = 0x7000_0000;
        c.pc = 0x4000_1234;
        c.pstate = 0x6000_0000;
        c.fpsr = 0x10;
        c.fpcr = 0x0300_0000;
        for (i, v) in c.v.iter_mut().enumerate() {
            *v = (i as u128) << 64 | 0xabc;
        }
        c
    }

    #[test]
    fn frame_round_trips() {
        let ctx = sample();
        let mut b = [0; FRAME_SIZE];
        let info = siginfo_sent(10, SI_USER, 42, 1000);
        write_frame(
            &mut b,
            &ctx,
            &info,
            0x1234 | UNBLOCKABLE,
            AltStack::disabled(),
            0,
        );
        assert_eq!(&b[..128], &info[..]);
        let (back, mask) = read_ucontext(&b[UC..UC + UCONTEXT_SIZE], &Context::default());
        assert_eq!(back, ctx);
        assert_eq!(mask, 0x1234);
        // The frame record holds the interrupted fp and lr.
        assert_eq!(get64(&b, UC + UCONTEXT_SIZE), ctx.x[29]);
        assert_eq!(get64(&b, UC + UCONTEXT_SIZE + 8), ctx.x[30]);
    }

    #[test]
    fn delivery_follows_the_action() {
        let mut acts = Actions::default();
        let mut st = Thread::default();
        acts.0[9] = Action {
            handler: 0x5000,
            flags: SA_SIGINFO | SA_RESTORER | SA_RESETHAND,
            restorer: 0x6000,
            mask: bit(12),
        };
        assert_eq!(st.next(bit(10) | bit(17)), Some(10));
        let ctx = sample();
        let (addrs, _, h) = st.deliver(&mut acts, &ctx, 10, 0);
        assert_eq!(addrs.frame % 16, 0);
        assert!(addrs.frame + FRAME_SIZE as u64 <= ctx.sp);
        assert_eq!((h.x[0], h.x[1], h.x[2]), (10, addrs.info, addrs.ucontext));
        assert_eq!(
            (h.pc, h.x[30], h.sp, h.x[29]),
            (0x5000, 0x6000, addrs.frame, addrs.record)
        );
        assert_eq!(h.x[5], ctx.x[5]);
        assert_eq!(st.mask, bit(10) | bit(12));
        assert_eq!(*acts.get(10), Action::default());
        assert_eq!(st.next(bit(10) | bit(17)), Some(17));
    }

    #[test]
    fn alternate_stack() {
        let mut st = Thread {
            altstack: AltStack {
                sp: 0x9000_0000,
                flags: 0,
                size: 0x10000,
            },
            ..Thread::default()
        };
        let mut acts = Actions::default();
        acts.0[10] = Action {
            handler: 1 << 20,
            flags: SA_ONSTACK,
            ..Action::default()
        };
        let (addrs, stack, _) = st.deliver(&mut acts, &sample(), 11, 0);
        assert!(addrs.frame > 0x9000_0000 && addrs.frame < 0x9001_0000);
        assert_eq!(stack.flags & SS_ONSTACK, 0);
        assert_eq!(st.altstack.report(addrs.frame).flags, SS_ONSTACK);
    }

    #[test]
    fn wait_statuses() {
        assert_eq!(wait_status_to_linux(3 << 8), 3 << 8);
        assert_eq!(wait_status_to_linux(15), 15); // SIGTERM
        assert_eq!(wait_status_to_linux(10 | 0x80), 7 | 0x80); // SIGBUS, core
        assert_eq!(wait_status_to_linux(0x7f | 18 << 8), 0x7f | 20 << 8); // SIGTSTP
        assert_eq!(wait_status_to_linux(0x7f | 19 << 8), 0xffff);
        assert_eq!(wait_options_to_darwin(1 | 8 | 0x4000_0000), Some(0x11));
        assert_eq!(wait_options_to_darwin(4), None);
    }

    #[test]
    fn exec_keeps_ignored_signals() {
        let mut acts = Actions::default();
        let mut st = Thread::default();
        acts.0[0].handler = SIG_IGN;
        acts.0[1].handler = 0x1234;
        st.mask = bit(3);
        st.altstack.flags = 0;
        acts.exec();
        st.exec();
        assert_eq!(acts.0[0].handler, SIG_IGN);
        assert_eq!(acts.0[1].handler, SIG_DFL);
        assert_eq!(st.mask, bit(3));
        assert_eq!(st.altstack.flags, SS_DISABLE);
    }
}
