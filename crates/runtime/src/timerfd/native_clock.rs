// SPDX-License-Identifier: GPL-3.0-or-later
//! Native monotonic clock samples for absolute timerfd deadlines.

use super::Clock;
use anzu_abi::errno::EINVAL;
use std::time::Duration;

pub(super) fn read(clock: Clock) -> Result<Duration, i64> {
    // Keep the Apple mapping in sync with darwin::syscall::clock. Its
    // CLOCK_BOOTTIME and CLOCK_BOOTTIME_ALARM use the monotonic clock.
    let id = match clock {
        Clock::Monotonic => libc::CLOCK_MONOTONIC,
        #[cfg(target_vendor = "apple")]
        Clock::Boottime | Clock::BoottimeAlarm => libc::CLOCK_MONOTONIC,
        #[cfg(target_os = "linux")]
        Clock::Boottime | Clock::BoottimeAlarm => libc::CLOCK_BOOTTIME,
        _ => return Err(EINVAL),
    };
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable and clock_gettime does not retain its address.
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Err(EINVAL);
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}
