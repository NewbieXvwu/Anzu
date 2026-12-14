// SPDX-License-Identifier: GPL-3.0-or-later
//! Returns the driver writes to a thread (`BR_*`), encoded into the read half
//! of `BINDER_WRITE_READ`.

use crate::Error;
use crate::uapi::*;

/// One `BR_*` return with its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Return {
    Error(i32),
    Ok,
    Transaction(TransactionData),
    TransactionSecCtx(TransactionDataSecctx),
    Reply(TransactionData),
    DeadReply,
    TransactionComplete,
    IncRefs(PtrCookie),
    Acquire(PtrCookie),
    Release(PtrCookie),
    DecRefs(PtrCookie),
    Noop,
    SpawnLooper,
    Finished,
    DeadBinder(u64),
    ClearDeathNotificationDone(u64),
    FailedReply,
    FrozenReply,
    OnewaySpamSuspect,
    TransactionPendingFrozen,
    FrozenBinder(FrozenStateInfo),
    ClearFreezeNotificationDone(u64),
}

impl Return {
    /// The return's `BR_*` number.
    pub fn code(&self) -> u32 {
        match self {
            Self::Error(_) => BR_ERROR,
            Self::Ok => BR_OK,
            Self::Transaction(_) => BR_TRANSACTION,
            Self::TransactionSecCtx(_) => BR_TRANSACTION_SEC_CTX,
            Self::Reply(_) => BR_REPLY,
            Self::DeadReply => BR_DEAD_REPLY,
            Self::TransactionComplete => BR_TRANSACTION_COMPLETE,
            Self::IncRefs(_) => BR_INCREFS,
            Self::Acquire(_) => BR_ACQUIRE,
            Self::Release(_) => BR_RELEASE,
            Self::DecRefs(_) => BR_DECREFS,
            Self::Noop => BR_NOOP,
            Self::SpawnLooper => BR_SPAWN_LOOPER,
            Self::Finished => BR_FINISHED,
            Self::DeadBinder(_) => BR_DEAD_BINDER,
            Self::ClearDeathNotificationDone(_) => BR_CLEAR_DEATH_NOTIFICATION_DONE,
            Self::FailedReply => BR_FAILED_REPLY,
            Self::FrozenReply => BR_FROZEN_REPLY,
            Self::OnewaySpamSuspect => BR_ONEWAY_SPAM_SUSPECT,
            Self::TransactionPendingFrozen => BR_TRANSACTION_PENDING_FROZEN,
            Self::FrozenBinder(_) => BR_FROZEN_BINDER,
            Self::ClearFreezeNotificationDone(_) => BR_CLEAR_FREEZE_NOTIFICATION_DONE,
        }
    }

    /// Encoded length: the code word and its payload.
    pub fn len(&self) -> usize {
        4 + ioc_size(self.code())
    }

    /// Always false: every return has at least its code word.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Writes the return to the start of `b`, which holds at least
    /// [`len`](Self::len) bytes.
    pub fn encode(&self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.code().to_le_bytes());
        let p = &mut b[4..];
        match *self {
            Self::Error(e) => p[..4].copy_from_slice(&e.to_le_bytes()),
            Self::Transaction(t) | Self::Reply(t) => t.encode(p),
            Self::TransactionSecCtx(t) => t.encode(p),
            Self::IncRefs(c) | Self::Acquire(c) | Self::Release(c) | Self::DecRefs(c) => {
                c.encode(p)
            }
            Self::DeadBinder(v)
            | Self::ClearDeathNotificationDone(v)
            | Self::ClearFreezeNotificationDone(v) => p[..8].copy_from_slice(&v.to_le_bytes()),
            Self::FrozenBinder(f) => f.encode(p),
            Self::Ok
            | Self::DeadReply
            | Self::TransactionComplete
            | Self::Noop
            | Self::SpawnLooper
            | Self::Finished
            | Self::FailedReply
            | Self::FrozenReply
            | Self::OnewaySpamSuspect
            | Self::TransactionPendingFrozen => {}
        }
    }

    /// Decodes the return at the start of `b` with its length, as a client
    /// reading its read buffer would.
    pub fn decode(b: &[u8]) -> Result<(Return, usize), Error> {
        let code = u32::from_le_bytes(b.get(..4).ok_or(Error::Fault)?.try_into().unwrap());
        let p = &b[4..];
        if p.len() < ioc_size(code) {
            return Err(Error::Fault);
        }
        let u64_ = || u64::from_le_bytes(p[..8].try_into().unwrap());
        let r = match code {
            BR_ERROR => Self::Error(i32::from_le_bytes(p[..4].try_into().unwrap())),
            BR_OK => Self::Ok,
            BR_TRANSACTION => Self::Transaction(Wire::decode(p)),
            BR_TRANSACTION_SEC_CTX => Self::TransactionSecCtx(Wire::decode(p)),
            BR_REPLY => Self::Reply(Wire::decode(p)),
            BR_DEAD_REPLY => Self::DeadReply,
            BR_TRANSACTION_COMPLETE => Self::TransactionComplete,
            BR_INCREFS => Self::IncRefs(Wire::decode(p)),
            BR_ACQUIRE => Self::Acquire(Wire::decode(p)),
            BR_RELEASE => Self::Release(Wire::decode(p)),
            BR_DECREFS => Self::DecRefs(Wire::decode(p)),
            BR_NOOP => Self::Noop,
            BR_SPAWN_LOOPER => Self::SpawnLooper,
            BR_FINISHED => Self::Finished,
            BR_DEAD_BINDER => Self::DeadBinder(u64_()),
            BR_CLEAR_DEATH_NOTIFICATION_DONE => Self::ClearDeathNotificationDone(u64_()),
            BR_FAILED_REPLY => Self::FailedReply,
            BR_FROZEN_REPLY => Self::FrozenReply,
            BR_ONEWAY_SPAM_SUSPECT => Self::OnewaySpamSuspect,
            BR_TRANSACTION_PENDING_FROZEN => Self::TransactionPendingFrozen,
            BR_FROZEN_BINDER => Self::FrozenBinder(Wire::decode(p)),
            BR_CLEAR_FREEZE_NOTIFICATION_DONE => Self::ClearFreezeNotificationDone(u64_()),
            _ => return Err(Error::Invalid),
        };
        Ok((r, 4 + ioc_size(code)))
    }

    /// Decodes a whole read buffer.
    pub fn decode_all(mut b: &[u8]) -> Result<Vec<Return>, Error> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, len) = Self::decode(b)?;
            out.push(r);
            b = &b[len..];
        }
        Ok(out)
    }
}

/// The room the driver insists on before it takes one more work item off a
/// queue: the largest return (`BR_TRANSACTION_SEC_CTX`) and its code word.
/// A work item that does not fit stays queued for the next read.
pub const WORK_ROOM: usize = 4 + TransactionDataSecctx::SIZE;

/// The read half of one `BINDER_WRITE_READ`: `buf` is the whole read buffer
/// (`read_size` bytes) and writing starts at `read_consumed`.
pub struct ReadBuffer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

/// A return did not fit in what is left of the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl<'a> ReadBuffer<'a> {
    /// Starts a read. Like the driver, a read that starts at offset 0 begins
    /// with `BR_NOOP`, which [`spawn_looper`](Self::spawn_looper) may later
    /// turn into `BR_SPAWN_LOOPER`; a buffer too small for it is `Fault`.
    pub fn new(buf: &'a mut [u8], consumed: u64) -> Result<Self, Error> {
        let pos = usize::try_from(consumed).map_err(|_| Error::Fault)?;
        if pos > buf.len() {
            return Err(Error::Fault);
        }
        let mut rb = Self { buf, pos };
        if pos == 0 {
            rb.push(&Return::Noop).map_err(|_| Error::Fault)?;
        }
        Ok(rb)
    }

    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Whether the driver would take another work item off a queue now.
    pub fn has_room_for_work(&self) -> bool {
        self.remaining() >= WORK_ROOM
    }

    /// Appends `r`, or leaves the buffer as it is if `r` does not fit.
    pub fn push(&mut self, r: &Return) -> Result<(), Full> {
        let len = r.len();
        if len > self.remaining() {
            return Err(Full);
        }
        r.encode(&mut self.buf[self.pos..self.pos + len]);
        self.pos += len;
        Ok(())
    }

    /// Asks userspace for another looper thread. The driver does this by
    /// overwriting the first word of the read buffer, the `BR_NOOP` a fresh
    /// read starts with; libbinder always reads from offset 0.
    pub fn spawn_looper(&mut self) {
        if self.buf.len() >= 4 {
            self.buf[..4].copy_from_slice(&BR_SPAWN_LOOPER.to_le_bytes());
        }
    }

    /// Bytes written up to now, counting what was there before, for `read_consumed`.
    pub fn consumed(&self) -> u64 {
        self.pos as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::tests::sample_transaction;

    fn every_return() -> Vec<Return> {
        let pc = PtrCookie { ptr: 1, cookie: 2 };
        vec![
            Return::Error(-22),
            Return::Ok,
            Return::Transaction(sample_transaction(1)),
            Return::TransactionSecCtx(TransactionDataSecctx {
                transaction_data: sample_transaction(2),
                secctx: 0x9000,
            }),
            Return::Reply(sample_transaction(3)),
            Return::DeadReply,
            Return::TransactionComplete,
            Return::IncRefs(pc),
            Return::Acquire(pc),
            Return::Release(pc),
            Return::DecRefs(pc),
            Return::Noop,
            Return::SpawnLooper,
            Return::Finished,
            Return::DeadBinder(0x10),
            Return::ClearDeathNotificationDone(0x11),
            Return::FailedReply,
            Return::FrozenReply,
            Return::OnewaySpamSuspect,
            Return::TransactionPendingFrozen,
            Return::FrozenBinder(FrozenStateInfo {
                cookie: 7,
                is_frozen: 1,
                reserved: 0,
            }),
            Return::ClearFreezeNotificationDone(0x12),
        ]
    }

    #[test]
    fn every_return_round_trips() {
        let all = every_return();
        let total: usize = all.iter().map(Return::len).sum();
        let mut buf = vec![0u8; total + 4];
        let mut rb = ReadBuffer::new(&mut buf, 0).unwrap();
        for r in &all {
            rb.push(r).unwrap();
        }
        assert_eq!(rb.consumed(), (total + 4) as u64);
        let got = Return::decode_all(&buf).unwrap();
        assert_eq!(got[0], Return::Noop);
        assert_eq!(&got[1..], &all[..]);
    }

    #[test]
    fn a_full_buffer_stops_and_reports_what_fit() {
        let mut buf = vec![0u8; 4 + 4 + 8];
        let mut rb = ReadBuffer::new(&mut buf, 0).unwrap();
        rb.push(&Return::TransactionComplete).unwrap();
        assert_eq!(rb.push(&Return::IncRefs(PtrCookie::default())), Err(Full));
        assert_eq!(rb.push(&Return::Error(1)), Ok(()));
        assert_eq!(rb.consumed(), 16);
        assert!(!rb.has_room_for_work());
        assert_eq!(
            Return::decode_all(&buf).unwrap(),
            [Return::Noop, Return::TransactionComplete, Return::Error(1)]
        );
    }

    #[test]
    fn work_room_is_the_largest_return() {
        let mut buf = vec![0u8; 4 + WORK_ROOM];
        let rb = ReadBuffer::new(&mut buf, 0).unwrap();
        assert!(rb.has_room_for_work());
        let mut buf = vec![0u8; 3 + WORK_ROOM];
        let rb = ReadBuffer::new(&mut buf, 0).unwrap();
        assert!(!rb.has_room_for_work());
    }

    #[test]
    fn read_starts_with_noop_only_at_zero() {
        let mut buf = vec![0u8; 3];
        assert!(matches!(ReadBuffer::new(&mut buf, 0), Err(Error::Fault)));
        let mut buf = vec![0xffu8; 12];
        let mut rb = ReadBuffer::new(&mut buf, 4).unwrap();
        rb.push(&Return::TransactionComplete).unwrap();
        assert_eq!(rb.consumed(), 8);
        assert_eq!(&buf[..4], &[0xff; 4]);
        let mut buf = vec![0u8; 8];
        assert!(matches!(ReadBuffer::new(&mut buf, 9), Err(Error::Fault)));
    }

    #[test]
    fn spawn_looper_replaces_the_leading_noop() {
        let mut buf = vec![0u8; 8];
        let mut rb = ReadBuffer::new(&mut buf, 0).unwrap();
        rb.push(&Return::TransactionComplete).unwrap();
        rb.spawn_looper();
        assert_eq!(rb.consumed(), 8);
        assert_eq!(
            Return::decode_all(&buf).unwrap(),
            [Return::SpawnLooper, Return::TransactionComplete]
        );
    }

    #[test]
    fn decoding_rejects_truncated_and_unknown_returns() {
        let mut b = Vec::new();
        b.extend(BR_DEAD_BINDER.to_le_bytes());
        b.extend([0; 7]);
        assert_eq!(Return::decode(&b), Err(Error::Fault));
        assert_eq!(
            Return::decode(&BC_ENTER_LOOPER.to_le_bytes()),
            Err(Error::Invalid)
        );
    }
}
