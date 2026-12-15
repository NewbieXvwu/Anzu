// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::timerfd::{CLOCK_MONOTONIC, Itimerspec, TimerFd};
use std::time::Duration;

#[test]
fn long_relative_timer_stays_armed() {
    let t = TimerFd::new(CLOCK_MONOTONIC, 0).unwrap();
    let spec = Itimerspec::from_durations(Duration::from_secs(i64::MAX as u64), Duration::ZERO);
    t.settime(0, &spec).unwrap();
    let sec = t.gettime().unwrap().it_value.tv_sec;
    t.close();
    assert!(
        sec > 0 && sec <= i64::MAX / 1_000_000_000,
        "Linux saturates at KTIME_MAX, got {sec}s"
    );
}
