// SPDX-License-Identifier: GPL-3.0-or-later

//! Platform-neutral minigbm linear stride calculations, mismatch compaction,
//! and deterministic byte-pattern verification for `blob-memory-probe`.
//!
//! Minigbm linear stride reference:
//! - ChromiumOS `minigbm` (`virtio_gpu.c`, `drv.c`):
//!   - `drv_stride_from_format` computes raw row bytes `width * bpp` (4 bytes
//!     for `DRM_FORMAT_ABGR8888`/`R8G8B8A8`, 2 bytes for `DRM_FORMAT_RGB565`).
//!   - `virtio_gpu_bo_create_for_modifier` / `virgl` aligns linear resource
//!     strides to 64 bytes (`ALIGN(width * bpp, 64)`), whereas dumb buffers
//!     use raw `width * bpp`.

/// Pixel formats compared between `IOSurfaceGetBytesPerRow` and minigbm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormatKind {
    R8G8B8A8,
    R5G6B5,
}

impl PixelFormatKind {
    /// Human-readable format name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::R8G8B8A8 => "R8G8B8A8",
            Self::R5G6B5 => "R5G6B5",
        }
    }

    /// Bytes per pixel.
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::R8G8B8A8 => 4,
            Self::R5G6B5 => 2,
        }
    }

    /// Raw unaligned row stride (`width * bytes_per_pixel`), matching Linux
    /// `virtio_gpu` dumb buffer pitch (`drivers/gpu/drm/virtio/virtgpu_gem.c`).
    pub const fn dumb_stride(self, width: usize) -> usize {
        width * self.bytes_per_pixel()
    }

    /// Minigbm 64-byte-aligned linear stride (`ALIGN(width * bpp, 64)`),
    /// matching ChromiumOS `minigbm` `virtio_gpu.c` linear allocations.
    pub const fn minigbm_stride(self, width: usize) -> usize {
        align_up(self.dumb_stride(width), 64)
    }
}

/// Aligns `value` up to the next multiple of `alignment` (which must be a
/// non-zero power of two).
pub const fn align_up(value: usize, alignment: usize) -> usize {
    let mask = alignment - 1;
    (value + mask) & !mask
}

/// One mismatch between Darwin's default `IOSurfaceGetBytesPerRow` and a
/// reference stride at a given pixel width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrideSample {
    pub width: usize,
    pub iosurface_bpr: usize,
    pub reference_bpr: usize,
}

/// Summary of comparing `IOSurfaceGetBytesPerRow` against minigbm strides across
/// `1..=max_width`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrideComparisonSummary {
    pub format: PixelFormatKind,
    pub width_min: usize,
    pub width_max: usize,
    /// Observed GCD / inferred alignment of `IOSurfaceGetBytesPerRow` across all
    /// widths (e.g. 16 or 64).
    pub observed_iosurface_alignment: usize,
    /// Number of widths where `IOSurfaceGetBytesPerRow != minigbm_stride(w)`.
    pub minigbm_mismatch_count: usize,
    /// First few representative mismatches against `minigbm_stride(w)`.
    pub minigbm_first_mismatches: Vec<StrideSample>,
    /// Number of widths where `IOSurfaceGetBytesPerRow != dumb_stride(w)`.
    pub dumb_mismatch_count: usize,
    /// First few representative mismatches against `dumb_stride(w)`.
    pub dumb_first_mismatches: Vec<StrideSample>,
    /// Number of tested widths where passing explicit `kIOSurfaceBytesPerRow =
    /// minigbm_stride(w)` succeeded and preserved the exact requested stride.
    pub explicit_minigbm_tested: usize,
    pub explicit_minigbm_accepted: usize,
}

/// Computes greatest common divisor of two positive integers.
const fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Summarizes observed `(width, iosurface_bpr)` pairs for `format`.
pub fn summarize_strides(
    format: PixelFormatKind,
    observed: &[(usize, usize)],
    explicit_minigbm_tested: usize,
    explicit_minigbm_accepted: usize,
) -> StrideComparisonSummary {
    let width_min = observed.first().map_or(0, |&(w, _)| w);
    let width_max = observed.last().map_or(0, |&(w, _)| w);

    let mut align_gcd = 0usize;
    let mut minigbm_mismatch_count = 0usize;
    let mut minigbm_first_mismatches = Vec::new();
    let mut dumb_mismatch_count = 0usize;
    let mut dumb_first_mismatches = Vec::new();

    for &(width, iosurface_bpr) in observed {
        align_gcd = if align_gcd == 0 {
            iosurface_bpr
        } else {
            gcd(align_gcd, iosurface_bpr)
        };

        let mg = format.minigbm_stride(width);
        if iosurface_bpr != mg {
            minigbm_mismatch_count += 1;
            if minigbm_first_mismatches.len() < 8 {
                minigbm_first_mismatches.push(StrideSample {
                    width,
                    iosurface_bpr,
                    reference_bpr: mg,
                });
            }
        }

        let dumb = format.dumb_stride(width);
        if iosurface_bpr != dumb {
            dumb_mismatch_count += 1;
            if dumb_first_mismatches.len() < 8 {
                dumb_first_mismatches.push(StrideSample {
                    width,
                    iosurface_bpr,
                    reference_bpr: dumb,
                });
            }
        }
    }

    StrideComparisonSummary {
        format,
        width_min,
        width_max,
        observed_iosurface_alignment: align_gcd,
        minigbm_mismatch_count,
        minigbm_first_mismatches,
        dumb_mismatch_count,
        dumb_first_mismatches,
        explicit_minigbm_tested,
        explicit_minigbm_accepted,
    }
}

/// Deterministic byte value at `offset` for a given `seed`.
///
/// Uses an affine mix over `offset` and `seed` so every 4-byte pixel and page
/// has a unique, non-repeating signature that catches stale reads, wrong
/// offsets, or partial flushes immediately.
pub const fn pattern_byte(offset: usize, seed: u8) -> u8 {
    let x = (offset as u32)
        .wrapping_mul(37)
        .wrapping_add((offset as u32) >> 7)
        .wrapping_add((seed as u32).wrapping_mul(131))
        ^ ((offset as u32) >> 13);
    (x & 0xff) as u8
}

/// Fills `buf` with [`pattern_byte`] for `seed`.
pub fn fill_pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = pattern_byte(i, seed);
    }
}

/// Verifies `buf` matches [`pattern_byte`] for `seed` byte-for-byte.
///
/// Returns `Ok(())` on an exact match or `Err((offset, got, expected))` at the
/// first mismatching byte.
pub fn verify_pattern(buf: &[u8], seed: u8) -> Result<(), (usize, u8, u8)> {
    for (i, &got) in buf.iter().enumerate() {
        let want = pattern_byte(i, seed);
        if got != want {
            return Err((i, got, want));
        }
    }
    Ok(())
}

/// Computes the deterministic BGRA pixel bytes written by the Metal compute
/// kernel to a `BGRA8Unorm` texture for pixel `(x, y)` with `seed`.
///
/// Must match `SHADER_SOURCE` in `probe.rs` identically.
pub const fn gpu_texture_pixel(x: u32, y: u32, seed: u32) -> [u8; 4] {
    let r = (x.wrapping_mul(3).wrapping_add(seed.wrapping_mul(17))) as u8;
    let g = (y.wrapping_mul(5).wrapping_add(seed.wrapping_mul(29))) as u8;
    let b = ((x ^ y).wrapping_add(seed.wrapping_mul(43))) as u8;
    let a = ((x.wrapping_add(y)).wrapping_add(seed.wrapping_mul(61)) | 1) as u8;
    [b, g, r, a]
}

/// Verifies a tightly packed (or strided) `width x height` RGBA8 image buffer
/// against [`gpu_texture_pixel`].
pub fn verify_gpu_texture(
    buf: &[u8],
    width: usize,
    height: usize,
    bytes_per_row: usize,
    seed: u32,
) -> Result<(), (usize, usize, [u8; 4], [u8; 4])> {
    for y in 0..height {
        let row_off = y * bytes_per_row;
        for x in 0..width {
            let off = row_off + x * 4;
            let got = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
            let want = gpu_texture_pixel(x as u32, y as u32, seed);
            if got != want {
                return Err((x, y, got, want));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minigbm_and_dumb_strides_match_spec_across_edges() {
        // R8G8B8A8 (4 bpp): 64-byte alignment = 16 pixels.
        assert_eq!(PixelFormatKind::R8G8B8A8.dumb_stride(1), 4);
        assert_eq!(PixelFormatKind::R8G8B8A8.minigbm_stride(1), 64);
        assert_eq!(PixelFormatKind::R8G8B8A8.minigbm_stride(16), 64);
        assert_eq!(PixelFormatKind::R8G8B8A8.minigbm_stride(17), 128);
        assert_eq!(PixelFormatKind::R8G8B8A8.dumb_stride(1080), 4320);
        assert_eq!(PixelFormatKind::R8G8B8A8.minigbm_stride(1080), 4352);
        assert_eq!(PixelFormatKind::R8G8B8A8.minigbm_stride(4096), 16384);

        // R5G6B5 (2 bpp): 64-byte alignment = 32 pixels.
        assert_eq!(PixelFormatKind::R5G6B5.dumb_stride(1), 2);
        assert_eq!(PixelFormatKind::R5G6B5.minigbm_stride(1), 64);
        assert_eq!(PixelFormatKind::R5G6B5.minigbm_stride(32), 64);
        assert_eq!(PixelFormatKind::R5G6B5.minigbm_stride(33), 128);
        assert_eq!(PixelFormatKind::R5G6B5.dumb_stride(1080), 2160);
        assert_eq!(PixelFormatKind::R5G6B5.minigbm_stride(1080), 2176);
        assert_eq!(PixelFormatKind::R5G6B5.minigbm_stride(4096), 8192);
    }

    #[test]
    fn summarize_strides_counts_mismatches_and_infers_alignment() {
        // Simulate 16-byte Darwin IOSurface alignment for widths 1..=64 on RGBA8.
        let observed: Vec<(usize, usize)> = (1..=64).map(|w| (w, align_up(w * 4, 16))).collect();
        let summary = summarize_strides(PixelFormatKind::R8G8B8A8, &observed, 8, 8);
        assert_eq!(summary.observed_iosurface_alignment, 16);
        // Every multiple of 16 pixels matches 64-byte alignment (4 out of 64); 60 differ.
        assert_eq!(summary.minigbm_mismatch_count, 48);
        // Every multiple of 4 pixels matches 16-byte alignment (16 out of 64); 48 differ.
        assert_eq!(summary.dumb_mismatch_count, 48);
        assert_eq!(summary.minigbm_first_mismatches.len(), 8);
        assert_eq!(
            summary.minigbm_first_mismatches[0],
            StrideSample {
                width: 1,
                iosurface_bpr: 16,
                reference_bpr: 64,
            }
        );
    }

    #[test]
    fn pattern_fill_and_verify_detects_single_byte_corruption() {
        let mut buf = vec![0u8; 4096];
        fill_pattern(&mut buf, 7);
        assert_eq!(verify_pattern(&buf, 7), Ok(()));
        assert!(verify_pattern(&buf, 8).is_err());

        buf[1234] ^= 0x01;
        let err = verify_pattern(&buf, 7).unwrap_err();
        assert_eq!(err.0, 1234);
        assert_ne!(err.1, err.2);
    }

    #[test]
    fn gpu_texture_verifier_checks_strided_rows() {
        let width = 8;
        let height = 4;
        let bpr = 64; // padded stride > width * 4
        let mut buf = vec![0u8; bpr * height];
        for y in 0..height {
            for x in 0..width {
                let px = gpu_texture_pixel(x as u32, y as u32, 3);
                let off = y * bpr + x * 4;
                buf[off..off + 4].copy_from_slice(&px);
            }
        }
        assert_eq!(verify_gpu_texture(&buf, width, height, bpr, 3), Ok(()));
        buf[2 * bpr + 5 * 4 + 1] ^= 0xff;
        let (mx, my, _, _) = verify_gpu_texture(&buf, width, height, bpr, 3).unwrap_err();
        assert_eq!((mx, my), (5, 2));
    }
}
