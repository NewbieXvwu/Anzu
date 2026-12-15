// SPDX-License-Identifier: GPL-3.0-or-later

//! Platform-neutral report model and deterministic Markdown formatter for
//! `blob-memory-probe` (`#266`).

use std::fmt::Write as _;

use crate::layout::StrideComparisonSummary;

/// Pass/fail result for one aliasing or coherence check in Q1 / Q2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub id: String,
    pub category: String,
    pub passed: bool,
    pub detail: String,
}

/// Summary of Q4 allocation/aliasing latency and `memcpy` bandwidth measurements.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchmarkReport {
    pub surface_count: usize,
    pub surface_width: usize,
    pub surface_height: usize,
    pub surface_bytes: usize,
    pub surfaces_succeeded: usize,
    pub total_lifecycle_ms: f64,
    pub median_lifecycle_us: f64,
    pub p95_lifecycle_us: f64,
    pub memcpy_iterations: usize,
    pub memcpy_bytes_per_iter: usize,
    pub orig_write_gib_s: f64,
    pub alias_write_gib_s: f64,
    pub orig_read_gib_s: f64,
    pub alias_read_gib_s: f64,
}

/// Full report produced by `blob-memory-probe`.
#[derive(Clone, Debug, PartialEq)]
pub struct BlobProbeReport {
    pub device_name: String,
    pub has_unified_memory: bool,
    pub page_size: usize,
    pub checks: Vec<CheckResult>,
    pub lock_notes: Vec<String>,
    pub stride_comparisons: Vec<StrideComparisonSummary>,
    pub benchmark: Option<BenchmarkReport>,
}

/// Computes percentile `p` (`0.0..=1.0`) from a slice of microsecond samples.
pub fn percentile_us(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx]
}

/// Formats `report` as a deterministic, diffable Markdown document with
/// explicit `PASS` / `FAIL` lines for every Q1 and Q2 check.
pub fn format_report(report: &BlobProbeReport) -> String {
    let mut out = String::new();
    let passed = report.checks.iter().filter(|c| c.passed).count();
    let total = report.checks.len();

    let _ = writeln!(out, "# Darwin Blob Memory Probe Report\n");
    let _ = writeln!(out, "- Metal device: `{}`", report.device_name);
    let _ = writeln!(
        out,
        "- Unified memory: `{}`",
        if report.has_unified_memory {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(out, "- Host page size: `{}` bytes", report.page_size);
    let _ = writeln!(out, "- Alias/coherence checks passed: `{passed}/{total}`\n");

    let _ = writeln!(out, "## Q1 & Q2: Alias and CPU/GPU Coherence Checks\n");
    let _ = writeln!(out, "| Result | Category | Check | Detail |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for c in &report.checks {
        let status = if c.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "| **{status}** | `{}` | `{}` | {} |",
            c.category, c.id, c.detail
        );
    }

    if !report.lock_notes.is_empty() {
        let _ = writeln!(out, "\n### Locking and Synchronisation Observations\n");
        for note in &report.lock_notes {
            let _ = writeln!(out, "- {note}");
        }
    }

    let _ = writeln!(
        out,
        "\n## Q3: Linear Layout (`IOSurfaceGetBytesPerRow` vs minigbm)\n"
    );
    let _ = writeln!(
        out,
        "Stride mismatches are informational (not failures) and inform whether M6 must pass an explicit stride or align allocations.\n"
    );
    for sc in &report.stride_comparisons {
        let _ = writeln!(
            out,
            "### `{}` ({} bpp, widths {}..={})\n",
            sc.format.name(),
            sc.format.bytes_per_pixel(),
            sc.width_min,
            sc.width_max
        );
        let _ = writeln!(
            out,
            "- Observed default `IOSurfaceGetBytesPerRow` alignment GCD: `{}` bytes",
            sc.observed_iosurface_alignment
        );
        let _ = writeln!(
            out,
            "- Differs from minigbm 64B linear stride (`ALIGN(w*bpp, 64)`): `{}` widths",
            sc.minigbm_mismatch_count
        );
        if !sc.minigbm_first_mismatches.is_empty() {
            let samples: Vec<String> = sc
                .minigbm_first_mismatches
                .iter()
                .map(|m| format!("w={}: {} vs {}", m.width, m.iosurface_bpr, m.reference_bpr))
                .collect();
            let _ = writeln!(out, "  - First mismatches: {}", samples.join(", "));
        }
        let _ = writeln!(
            out,
            "- Differs from raw dumb stride (`w*bpp`): `{}` widths",
            sc.dumb_mismatch_count
        );
        if !sc.dumb_first_mismatches.is_empty() {
            let samples: Vec<String> = sc
                .dumb_first_mismatches
                .iter()
                .map(|m| format!("w={}: {} vs {}", m.width, m.iosurface_bpr, m.reference_bpr))
                .collect();
            let _ = writeln!(out, "  - First mismatches: {}", samples.join(", "));
        }
        let _ = writeln!(
            out,
            "- Explicit `kIOSurfaceBytesPerRow = minigbm_stride(w)` accepted verbatim: `{}/{}` sample widths\n",
            sc.explicit_minigbm_accepted, sc.explicit_minigbm_tested
        );
    }

    let _ = writeln!(out, "## Q4: Allocation, Aliasing, and `memcpy` Cost\n");
    if let Some(b) = &report.benchmark {
        let _ = writeln!(
            out,
            "- Lifecycle (`{}x{}` RGBA, {} bytes, {} sequential create + `mach_vm_remap` + unmap + release): `{}/{}` succeeded",
            b.surface_width,
            b.surface_height,
            b.surface_bytes,
            b.surface_count,
            b.surfaces_succeeded,
            b.surface_count
        );
        let _ = writeln!(
            out,
            "  - Total: `{:.2} ms`, median: `{:.1} us/surface`, p95: `{:.1} us/surface`",
            b.total_lifecycle_ms, b.median_lifecycle_us, b.p95_lifecycle_us
        );
        let _ = writeln!(
            out,
            "- CPU `memcpy` throughput ({} iterations x {} bytes):",
            b.memcpy_iterations, b.memcpy_bytes_per_iter
        );
        let _ = writeln!(
            out,
            "  - Write: original `{:.2} GiB/s` vs alias `{:.2} GiB/s`",
            b.orig_write_gib_s, b.alias_write_gib_s
        );
        let _ = writeln!(
            out,
            "  - Read:  original `{:.2} GiB/s` vs alias `{:.2} GiB/s`",
            b.orig_read_gib_s, b.alias_read_gib_s
        );
    } else {
        let _ = writeln!(
            out,
            "- (benchmark skipped: prerequisite IOSurface alias unavailable)"
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{PixelFormatKind, align_up, summarize_strides};

    #[test]
    fn percentile_and_markdown_formatter_are_deterministic() {
        assert_eq!(percentile_us(&[], 0.5), 0.0);
        assert_eq!(percentile_us(&[30.0, 10.0, 20.0, 40.0, 50.0], 0.5), 30.0);
        assert_eq!(percentile_us(&[30.0, 10.0, 20.0, 40.0, 50.0], 0.95), 50.0);

        let rgba_obs: Vec<(usize, usize)> = (1..=32).map(|w| (w, align_up(w * 4, 16))).collect();
        let report = BlobProbeReport {
            device_name: "Apple M4".into(),
            has_unified_memory: true,
            page_size: 16384,
            checks: vec![
                CheckResult {
                    id: "iosurface_unlocked_cpu_to_gpu_blit".into(),
                    category: "Q1/IOSurface".into(),
                    passed: true,
                    detail: "262144 bytes matched".into(),
                },
                CheckResult {
                    id: "mtlheap_alias_remap".into(),
                    category: "Q2/MTLHeap".into(),
                    passed: false,
                    detail: "mach_vm_remap returned kr=2".into(),
                },
            ],
            lock_notes: vec![
                "Unlocked IOSurface alias writes visible after command buffer commit".into(),
            ],
            stride_comparisons: vec![summarize_strides(
                PixelFormatKind::R8G8B8A8,
                &rgba_obs,
                4,
                4,
            )],
            benchmark: Some(BenchmarkReport {
                surface_count: 256,
                surface_width: 1080,
                surface_height: 2400,
                surface_bytes: 1080 * 2400 * 4,
                surfaces_succeeded: 256,
                total_lifecycle_ms: 42.5,
                median_lifecycle_us: 150.0,
                p95_lifecycle_us: 210.0,
                memcpy_iterations: 64,
                memcpy_bytes_per_iter: 1080 * 2400 * 4,
                orig_write_gib_s: 28.4,
                alias_write_gib_s: 28.1,
                orig_read_gib_s: 31.0,
                alias_read_gib_s: 30.8,
            }),
        };

        let md1 = format_report(&report);
        let md2 = format_report(&report);
        assert_eq!(md1, md2);
        assert!(md1.contains("Alias/coherence checks passed: `1/2`"));
        assert!(
            md1.contains("| **PASS** | `Q1/IOSurface` | `iosurface_unlocked_cpu_to_gpu_blit` |")
        );
        assert!(md1.contains("| **FAIL** | `Q2/MTLHeap` | `mtlheap_alias_remap` |"));
        assert!(
            md1.contains("Observed default `IOSurfaceGetBytesPerRow` alignment GCD: `16` bytes")
        );
        assert!(md1.contains("original `28.40 GiB/s` vs alias `28.10 GiB/s`"));
    }
}
