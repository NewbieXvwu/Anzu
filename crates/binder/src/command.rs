// SPDX-License-Identifier: GPL-3.0-or-later
//! Commands a thread writes to the driver (`BC_*`), decoded from the write
//! half of `BINDER_WRITE_READ`.

use crate::Error;
use crate::uapi::*;

/// One `BC_*` command with its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Transaction(TransactionData),
    Reply(TransactionData),
    TransactionSg(TransactionDataSg),
    ReplySg(TransactionDataSg),
    FreeBuffer(u64),
    IncRefs(u32),
    Acquire(u32),
    Release(u32),
    DecRefs(u32),
    IncRefsDone(PtrCookie),
    AcquireDone(PtrCookie),
    RegisterLooper,
    EnterLooper,
    ExitLooper,
    RequestDeathNotification(HandleCookie),
    ClearDeathNotification(HandleCookie),
    DeadBinderDone(u64),
    RequestFreezeNotification(HandleCookie),
    ClearFreezeNotification(HandleCookie),
    FreezeNotificationDone(u64),
}

impl Command {
    /// The command's `BC_*` number.
    pub fn code(&self) -> u32 {
        match self {
            Self::Transaction(_) => BC_TRANSACTION,
            Self::Reply(_) => BC_REPLY,
            Self::TransactionSg(_) => BC_TRANSACTION_SG,
            Self::ReplySg(_) => BC_REPLY_SG,
            Self::FreeBuffer(_) => BC_FREE_BUFFER,
            Self::IncRefs(_) => BC_INCREFS,
            Self::Acquire(_) => BC_ACQUIRE,
            Self::Release(_) => BC_RELEASE,
            Self::DecRefs(_) => BC_DECREFS,
            Self::IncRefsDone(_) => BC_INCREFS_DONE,
            Self::AcquireDone(_) => BC_ACQUIRE_DONE,
            Self::RegisterLooper => BC_REGISTER_LOOPER,
            Self::EnterLooper => BC_ENTER_LOOPER,
            Self::ExitLooper => BC_EXIT_LOOPER,
            Self::RequestDeathNotification(_) => BC_REQUEST_DEATH_NOTIFICATION,
            Self::ClearDeathNotification(_) => BC_CLEAR_DEATH_NOTIFICATION,
            Self::DeadBinderDone(_) => BC_DEAD_BINDER_DONE,
            Self::RequestFreezeNotification(_) => BC_REQUEST_FREEZE_NOTIFICATION,
            Self::ClearFreezeNotification(_) => BC_CLEAR_FREEZE_NOTIFICATION,
            Self::FreezeNotificationDone(_) => BC_FREEZE_NOTIFICATION_DONE,
        }
    }

    /// Appends the command, as a thread would write it, to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.code().to_le_bytes());
        match *self {
            Self::Transaction(t) | Self::Reply(t) => out.extend(t.to_vec()),
            Self::TransactionSg(t) | Self::ReplySg(t) => out.extend(t.to_vec()),
            Self::FreeBuffer(v) | Self::DeadBinderDone(v) | Self::FreezeNotificationDone(v) => {
                out.extend_from_slice(&v.to_le_bytes())
            }
            Self::IncRefs(h) | Self::Acquire(h) | Self::Release(h) | Self::DecRefs(h) => {
                out.extend_from_slice(&h.to_le_bytes())
            }
            Self::IncRefsDone(p) | Self::AcquireDone(p) => out.extend(p.to_vec()),
            Self::RequestDeathNotification(h)
            | Self::ClearDeathNotification(h)
            | Self::RequestFreezeNotification(h)
            | Self::ClearFreezeNotification(h) => out.extend(h.to_vec()),
            Self::RegisterLooper | Self::EnterLooper | Self::ExitLooper => {}
        }
    }

    /// Decodes the command at the start of `b` and returns it with its
    /// length. A command or payload that runs past `b` is `Fault`, as the
    /// driver's copy from user memory fails; an unknown command, or one the
    /// driver has never supported (`BC_ATTEMPT_ACQUIRE`, `BC_ACQUIRE_RESULT`),
    /// is `Invalid`.
    pub fn decode(b: &[u8]) -> Result<(Command, usize), Error> {
        let code = u32::from_le_bytes(b.get(..4).ok_or(Error::Fault)?.try_into().unwrap());
        let p = &b[4..];
        fn take<T: Wire>(p: &[u8]) -> Result<T, Error> {
            T::read(p).ok_or(Error::Fault)
        }
        fn u32_(p: &[u8]) -> Result<u32, Error> {
            Ok(u32::from_le_bytes(
                p.get(..4).ok_or(Error::Fault)?.try_into().unwrap(),
            ))
        }
        fn u64_(p: &[u8]) -> Result<u64, Error> {
            Ok(u64::from_le_bytes(
                p.get(..8).ok_or(Error::Fault)?.try_into().unwrap(),
            ))
        }
        let cmd = match code {
            BC_TRANSACTION => Self::Transaction(take(p)?),
            BC_REPLY => Self::Reply(take(p)?),
            BC_TRANSACTION_SG => Self::TransactionSg(take(p)?),
            BC_REPLY_SG => Self::ReplySg(take(p)?),
            BC_FREE_BUFFER => Self::FreeBuffer(u64_(p)?),
            BC_INCREFS => Self::IncRefs(u32_(p)?),
            BC_ACQUIRE => Self::Acquire(u32_(p)?),
            BC_RELEASE => Self::Release(u32_(p)?),
            BC_DECREFS => Self::DecRefs(u32_(p)?),
            BC_INCREFS_DONE => Self::IncRefsDone(take(p)?),
            BC_ACQUIRE_DONE => Self::AcquireDone(take(p)?),
            BC_REGISTER_LOOPER => Self::RegisterLooper,
            BC_ENTER_LOOPER => Self::EnterLooper,
            BC_EXIT_LOOPER => Self::ExitLooper,
            BC_REQUEST_DEATH_NOTIFICATION => Self::RequestDeathNotification(take(p)?),
            BC_CLEAR_DEATH_NOTIFICATION => Self::ClearDeathNotification(take(p)?),
            BC_DEAD_BINDER_DONE => Self::DeadBinderDone(u64_(p)?),
            BC_REQUEST_FREEZE_NOTIFICATION => Self::RequestFreezeNotification(take(p)?),
            BC_CLEAR_FREEZE_NOTIFICATION => Self::ClearFreezeNotification(take(p)?),
            BC_FREEZE_NOTIFICATION_DONE => Self::FreezeNotificationDone(u64_(p)?),
            _ => return Err(Error::Invalid),
        };
        Ok((cmd, 4 + ioc_size(code)))
    }
}

/// The write half of one `BINDER_WRITE_READ`: `buf` is the whole write
/// buffer (`write_size` bytes) and decoding starts at `write_consumed`.
///
/// As in the driver, a command counts as consumed only once it has been
/// carried out: [`next_command`](Self::next_command) decodes the next one and
/// [`commit`](Self::commit) consumes it. When a command fails to decode, or
/// the caller fails to carry it out, [`consumed`](Self::consumed) stays at
/// the end of the last command that succeeded, which is what the driver
/// reports back in `write_consumed` along with the error.
pub struct WriteCursor<'a> {
    buf: &'a [u8],
    consumed: usize,
    pending: usize,
}

impl<'a> WriteCursor<'a> {
    pub fn new(buf: &'a [u8], consumed: u64) -> Result<Self, Error> {
        let consumed = usize::try_from(consumed).map_err(|_| Error::Fault)?;
        if consumed > buf.len() {
            return Err(Error::Fault);
        }
        Ok(Self {
            buf,
            consumed,
            pending: 0,
        })
    }

    /// The next command, or `None` once the buffer is consumed. Calling it
    /// again without [`commit`](Self::commit) decodes the same command.
    pub fn next_command(&mut self) -> Option<Result<Command, Error>> {
        self.pending = 0;
        let rest = &self.buf[self.consumed..];
        if rest.is_empty() {
            return None;
        }
        Some(Command::decode(rest).map(|(cmd, len)| {
            self.pending = len;
            cmd
        }))
    }

    /// Marks the command [`next_command`](Self::next_command) returned as consumed.
    pub fn commit(&mut self) {
        self.consumed += std::mem::take(&mut self.pending);
    }

    /// Bytes consumed so far, for `write_consumed`.
    pub fn consumed(&self) -> u64 {
        self.consumed as u64
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample_transaction(seed: u64) -> TransactionData {
        TransactionData {
            target: seed,
            cookie: seed + 1,
            code: seed as u32 + 2,
            flags: TF_ACCEPT_FDS,
            sender_pid: 3,
            sender_euid: 4,
            data_size: 0x20,
            offsets_size: 8,
            buffer: 0x7000_0000 + seed,
            offsets: 0x7000_1000 + seed,
        }
    }

    pub(crate) fn every_command() -> Vec<Command> {
        let t = sample_transaction(7);
        let sg = TransactionDataSg {
            transaction_data: sample_transaction(9),
            buffers_size: 64,
        };
        let pc = PtrCookie {
            ptr: 0x1111,
            cookie: 0x2222,
        };
        let hc = HandleCookie {
            handle: 5,
            cookie: 0x3333,
        };
        vec![
            Command::Transaction(t),
            Command::Reply(t),
            Command::TransactionSg(sg),
            Command::ReplySg(sg),
            Command::FreeBuffer(0x8000),
            Command::IncRefs(1),
            Command::Acquire(2),
            Command::Release(3),
            Command::DecRefs(4),
            Command::IncRefsDone(pc),
            Command::AcquireDone(pc),
            Command::RegisterLooper,
            Command::EnterLooper,
            Command::ExitLooper,
            Command::RequestDeathNotification(hc),
            Command::ClearDeathNotification(hc),
            Command::DeadBinderDone(0x4444),
            Command::RequestFreezeNotification(hc),
            Command::ClearFreezeNotification(hc),
            Command::FreezeNotificationDone(0x5555),
        ]
    }

    #[test]
    fn every_command_round_trips() {
        let cmds = every_command();
        let mut buf = Vec::new();
        for c in &cmds {
            let before = buf.len();
            c.encode(&mut buf);
            assert_eq!(buf.len() - before, 4 + ioc_size(c.code()), "{c:?}");
        }
        let mut cur = WriteCursor::new(&buf, 0).unwrap();
        let mut got = Vec::new();
        while let Some(c) = cur.next_command() {
            got.push(c.unwrap());
            cur.commit();
        }
        assert_eq!(got, cmds);
        assert_eq!(cur.consumed(), buf.len() as u64);
    }

    #[test]
    fn starts_at_write_consumed() {
        let mut buf = Vec::new();
        Command::EnterLooper.encode(&mut buf);
        Command::IncRefs(9).encode(&mut buf);
        let mut cur = WriteCursor::new(&buf, 4).unwrap();
        assert_eq!(cur.next_command(), Some(Ok(Command::IncRefs(9))));
        assert!(WriteCursor::new(&buf, 13).is_err());
    }

    #[test]
    fn truncated_command_faults_and_keeps_consumed() {
        let mut buf = Vec::new();
        Command::EnterLooper.encode(&mut buf);
        Command::Transaction(sample_transaction(1)).encode(&mut buf);
        buf.truncate(buf.len() - 1);
        let mut cur = WriteCursor::new(&buf, 0).unwrap();
        assert_eq!(cur.next_command(), Some(Ok(Command::EnterLooper)));
        cur.commit();
        assert_eq!(cur.next_command(), Some(Err(Error::Fault)));
        cur.commit();
        assert_eq!(cur.consumed(), 4);

        // Fewer than four bytes cannot even hold the command word.
        let mut cur = WriteCursor::new(&[0x0c, 0x63], 0).unwrap();
        assert_eq!(cur.next_command(), Some(Err(Error::Fault)));
        assert_eq!(cur.consumed(), 0);
    }

    #[test]
    fn unknown_and_unsupported_commands_are_invalid() {
        for code in [BC_ATTEMPT_ACQUIRE, BC_ACQUIRE_RESULT, 0xdead_beef, BR_NOOP] {
            let mut buf = code.to_le_bytes().to_vec();
            buf.extend([0; 16]);
            let mut cur = WriteCursor::new(&buf, 0).unwrap();
            assert_eq!(cur.next_command(), Some(Err(Error::Invalid)), "{code:#x}");
            assert_eq!(cur.consumed(), 0);
        }
    }

    #[test]
    fn a_command_that_fails_to_run_is_not_consumed() {
        let mut buf = Vec::new();
        Command::IncRefs(1).encode(&mut buf);
        Command::IncRefs(2).encode(&mut buf);
        let mut cur = WriteCursor::new(&buf, 0).unwrap();
        cur.next_command();
        cur.commit();
        // The caller rejects the second command and does not commit it.
        assert_eq!(cur.next_command(), Some(Ok(Command::IncRefs(2))));
        assert_eq!(cur.consumed(), 8);
    }
}
