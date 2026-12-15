// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::errno::{EAGAIN, EINVAL};
use anzu_abi::uapi::{TFD_NONBLOCK, TFD_TIMER_ABSTIME};
use anzu_runtime::timerfd::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, Itimerspec, TimerFd};
use std::time::Duration;

const LIMIT: u64 = i64::MAX as u64 / 1_000_000_000;
const MAX: Duration = Duration::from_nanos(i64::MAX as u64);

#[test]
fn long_relative_timer_stays_armed() {
    for id in [CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_REALTIME] {
        let timer = TimerFd::new(id, TFD_NONBLOCK).unwrap();
        for (seconds, expected) in [
            (LIMIT - 1, Duration::from_secs(LIMIT - 1)),
            (LIMIT, MAX),
            (i64::MAX as u64, MAX),
        ] {
            let d = Duration::from_secs(seconds);
            timer.settime(0, &Itimerspec::from_durations(d, d)).unwrap();
            let current = timer.gettime().unwrap();
            assert!((1..=LIMIT as i64).contains(&current.it_value.tv_sec));
            assert_eq!(current.it_interval.tv_sec, expected.as_secs() as i64);
            assert_eq!(
                current.it_interval.tv_nsec,
                i64::from(expected.subsec_nanos())
            );
            assert_eq!(timer.read_u64(None), Err(EAGAIN));
        }
        let short = Itimerspec::from_durations(Duration::from_secs(5), Duration::ZERO);
        let old = timer.settime(0, &short).unwrap();
        assert!(old.it_value.tv_sec > 5);
        assert_eq!(old.it_interval.tv_nsec, 854_775_807);
        let current = timer.gettime().unwrap();
        assert!((1..=5).contains(&current.it_value.tv_sec));
        assert_eq!(current.it_interval.tv_sec, 0);
    }
}

#[test]
fn large_absolute_deadline_and_rejected_replacement() {
    for id in [CLOCK_MONOTONIC, CLOCK_REALTIME] {
        let timer = TimerFd::new(id, TFD_NONBLOCK).unwrap();
        let mut spec = Itimerspec::from_durations(
            Duration::from_secs(i64::MAX as u64),
            Duration::from_secs(7),
        );
        timer.settime(TFD_TIMER_ABSTIME, &spec).unwrap();
        spec.it_interval.tv_nsec = 1_000_000_000;
        assert_eq!(timer.settime(0, &spec), Err(EINVAL));
        let current = timer.gettime().unwrap();
        assert!((1..=LIMIT as i64).contains(&current.it_value.tv_sec));
        assert_eq!(current.it_interval.tv_sec, 7);
        assert_eq!(timer.read_u64(None), Err(EAGAIN));
    }
}
