// SPDX-License-Identifier: GPL-3.0-or-later

//! Deterministic test pattern generation and frame-time percentile helpers.
//!
//! Host-neutral so unit tests run on Linux as well as macOS.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

/// Frame width in pixels.
pub const WIDTH: usize = 1280;
/// Frame height in pixels.
pub const HEIGHT: usize = 720;
/// Bytes per pixel for `BGRA8Unorm`.
pub const BYTES_PER_PIXEL: usize = 4;
/// Tight row stride in bytes (`1280 * 4 = 5120`, 64-byte aligned).
pub const BYTES_PER_ROW: usize = WIDTH * BYTES_PER_PIXEL;
/// Total tight frame buffer size in bytes.
pub const FRAME_BYTES: usize = BYTES_PER_ROW * HEIGHT;
/// Number of timed frames.
pub const NUM_FRAMES: usize = 120;

/// Expected BGRA byte values at pixel `(x, y)` for frame index `frame`.
///
/// Must match the MSL `fill_pattern` kernel in `probe.rs`.
#[inline]
pub const fn expected_bgra(x: usize, y: usize, frame: u32) -> [u8; 4] {
    let fx = x as u32;
    let fy = y as u32;
    let b = fx.wrapping_add(frame.wrapping_mul(7)) as u8;
    let g = fy.wrapping_add(frame.wrapping_mul(13)) as u8;
    let r = (fx ^ fy).wrapping_add(frame.wrapping_mul(3)) as u8;
    [b, g, r, 255]
}

/// Verifies every pixel in a `WIDTH x HEIGHT` BGRA buffer with row stride
/// `bytes_per_row` against [`expected_bgra`] for `frame`.
///
/// Returns `Ok(())` if every pixel matches, or `Err((x, y, got, want))` at the
/// first mismatch.
pub fn verify_frame(
    data: &[u8],
    bytes_per_row: usize,
    frame: u32,
) -> Result<(), (usize, usize, [u8; 4], [u8; 4])> {
    assert!(bytes_per_row >= BYTES_PER_ROW);
    assert!(data.len() >= bytes_per_row * HEIGHT);
    for y in 0..HEIGHT {
        let row = &data[y * bytes_per_row..y * bytes_per_row + BYTES_PER_ROW];
        for (x, px) in row.as_chunks::<4>().0.iter().enumerate() {
            let want = expected_bgra(x, y, frame);
            if *px != want {
                return Err((x, y, *px, want));
            }
        }
    }
    Ok(())
}

/// Summary statistics over a sorted non-empty slice of durations in
/// microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub min_us: u64,
    pub median_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

/// Verifies that a frame's `MTLCommandBuffer` completed without GPU errors.
pub fn check_command_buffer_completion(
    frame: u32,
    completed: bool,
    status_raw: isize,
    error: Option<&str>,
) -> Result<(), String> {
    if completed && error.is_none() {
        return Ok(());
    }
    let detail = error.unwrap_or("none");
    Err(format!(
        "MTLCommandBuffer failed on frame {frame}: status={status_raw}, error={detail}"
    ))
}

/// Formats each per-frame sample with its 0-based frame index outside the
/// timed loop.
pub fn format_frame_samples_us(samples_us: &[u64]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (idx, us) in samples_us.iter().enumerate() {
        let _ = writeln!(out, "  - frame {idx:03}: {us} us");
    }
    out
}

/// Computes min, median, p95, p99, and max over `samples_us`.
pub fn summarize_us(samples_us: &[u64]) -> Summary {
    assert!(!samples_us.is_empty());
    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let pct = |num: usize, den: usize| -> u64 {
        let idx = ((n * num).div_ceil(den)).saturating_sub(1).min(n - 1);
        sorted[idx]
    };
    Summary {
        min_us: sorted[0],
        median_us: pct(50, 100),
        p95_us: pct(95, 100),
        p99_us: pct(99, 100),
        max_us: sorted[n - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_verify_detects_matches_and_mismatches() {
        let stride = BYTES_PER_ROW + 64;
        let mut buf = vec![0u8; stride * HEIGHT];
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let off = y * stride + x * 4;
                buf[off..off + 4].copy_from_slice(&expected_bgra(x, y, 42));
            }
        }
        assert_eq!(verify_frame(&buf, stride, 42), Ok(()));
        buf[10 * stride + 20 * 4] ^= 0x01;
        let err = verify_frame(&buf, stride, 42).unwrap_err();
        assert_eq!((err.0, err.1), (20, 10));
    }

    #[test]
    fn summarize_us_percentiles() {
        let samples: Vec<u64> = (1..=120).rev().collect();
        let s = summarize_us(&samples);
        assert_eq!(s.min_us, 1);
        assert_eq!(s.median_us, 60);
        assert_eq!(s.p95_us, 114);
        assert_eq!(s.p99_us, 119);
        assert_eq!(s.max_us, 120);
    }

    #[test]
    fn command_buffer_status_checks_report_frame_and_error() {
        assert_eq!(check_command_buffer_completion(42, true, 4, None), Ok(()));
        let err_status = check_command_buffer_completion(17, false, 5, None).unwrap_err();
        assert!(err_status.contains("frame 17"));
        assert!(err_status.contains("status=5"));
        let err_msg = check_command_buffer_completion(63, true, 4, Some("GPU Hang")).unwrap_err();
        assert!(err_msg.contains("frame 63"));
        assert!(err_msg.contains("GPU Hang"));
    }

    #[test]
    fn frame_samples_format_all_indexed_entries() {
        let out = format_frame_samples_us(&[100, 250, 375]);
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(
            lines,
            [
                "  - frame 000: 100 us",
                "  - frame 001: 250 us",
                "  - frame 002: 375 us",
            ]
        );
    }
}
