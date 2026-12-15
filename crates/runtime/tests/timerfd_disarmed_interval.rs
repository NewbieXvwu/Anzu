// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::timerfd::{CLOCK_MONOTONIC, Itimerspec, TimerFd};
use std::time::Duration;

#[test]
fn disarm_retains_explicit_interval() {
    let t = TimerFd::new(CLOCK_MONOTONIC, 0).unwrap();
    let disarmed = Itimerspec::from_durations(Duration::ZERO, Duration::from_secs(3));
    t.settime(0, &disarmed).unwrap();
    let cur = t.gettime().unwrap();
    let old = t.settime(0, &Itimerspec::zero()).unwrap();
    t.close();
    assert_eq!((cur.it_interval.tv_sec, old.it_interval.tv_sec), (3, 3));
}
