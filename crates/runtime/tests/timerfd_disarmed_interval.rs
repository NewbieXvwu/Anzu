// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::errno::EAGAIN;
use anzu_abi::uapi::{TFD_NONBLOCK, TFD_TIMER_ABSTIME};
use anzu_runtime::timerfd::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, Itimerspec, TimerFd};
use std::time::Duration;

#[test]
fn disarm_retains_explicit_interval() {
    for id in [CLOCK_MONOTONIC, CLOCK_BOOTTIME] {
        let timer = TimerFd::new(id, TFD_NONBLOCK).unwrap();
        for flags in [0, TFD_TIMER_ABSTIME] {
            // Begin with a nonzero deadline, then disarm through it_value.
            let armed = Itimerspec::from_durations(Duration::from_secs(60), Duration::ZERO);
            timer.settime(0, &armed).unwrap();
            let disarmed = Itimerspec::from_durations(Duration::ZERO, Duration::from_secs(3));
            timer.settime(flags, &disarmed).unwrap();
            assert_eq!(timer.gettime().unwrap(), disarmed);
            assert_eq!(timer.read_u64(None), Err(EAGAIN));

            let old = timer.settime(0, &Itimerspec::zero()).unwrap();
            assert_eq!(old, disarmed);
            assert_eq!(timer.gettime().unwrap(), Itimerspec::zero());
            assert_eq!(timer.read_u64(None), Err(EAGAIN));
        }
    }
}
