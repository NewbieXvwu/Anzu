// SPDX-License-Identifier: GPL-3.0-or-later
//! Absolute timerfd deadlines use the same clock as clock_gettime(2).
#![cfg(target_os = "linux")]

use anzu_abi::uapi::{TFD_NONBLOCK, TFD_TIMER_ABSTIME};
use anzu_runtime::timerfd::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, Itimerspec, TimerFd};
use std::time::Duration;

#[test]
fn native_clock_sample_is_due_when_armed() {
    for id in [CLOCK_MONOTONIC, CLOCK_BOOTTIME] {
        let timer = TimerFd::new(id, TFD_NONBLOCK).unwrap();
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is writable and clock_gettime does not retain its address.
        assert_eq!(unsafe { libc::clock_gettime(id, &mut ts) }, 0);
        let sample = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
        let spec = Itimerspec::from_durations(sample, Duration::ZERO);
        timer.settime(TFD_TIMER_ABSTIME, &spec).unwrap();
        let left = timer.gettime().unwrap().it_value;
        assert_eq!((left.tv_sec, left.tv_nsec), (0, 0), "clock {id}");
        assert_eq!(timer.read_u64(None), Ok(1));

        let period = Duration::from_millis(10);
        let past = sample.saturating_sub(5 * period);
        timer
            .settime(TFD_TIMER_ABSTIME, &Itimerspec::from_durations(past, period))
            .unwrap();
        assert!(timer.read_u64(None).unwrap() >= 6);
    }
}
