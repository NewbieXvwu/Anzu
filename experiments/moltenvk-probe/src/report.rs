// SPDX-License-Identifier: GPL-3.0-or-later

//! Platform-neutral report model, gfxstream required-feature matrix, and
//! deterministic Markdown/text formatter for `moltenvk-probe`.
//!
//! The required/recommended extension and feature table is derived from
//! `google/gfxstream` revision `d047a57228332d995d36600792fa9ccc26cf8ae6`:
//! - `host/vulkan/VkCommonOperations.cpp`
//! - `host/vulkan/VkDecoderGlobalState.cpp`
//!
//! Also incorporates Android Vulkan 1.3 / HWUI / ANGLE format requirements (`docs/graphics.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::spirv::{CLEAR_COLOR_RGBA, TRIANGLE_COLOR_RGBA};

/// Pinned `google/gfxstream` revision from which the required-feature list is derived.
pub const GFXSTREAM_REVISION: &str = "d047a57228332d995d36600792fa9ccc26cf8ae6";

/// Pinned MoltenVK release tag (matches `#233`).
pub const MOLTENVK_TAG: &str = "v1.4.2";

/// Pinned MoltenVK release SHA-256 (`MoltenVK-macos.tar`, matches `#233`).
pub const MOLTENVK_SHA256: &str =
    "f95765a6229cb7b915990a2890ce12ebe36a730b021545d3d52ae69ce4c4024e";

/// Category of a requirement checked against the MoltenVK device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequirementKind {
    InstanceExtension,
    DeviceExtension,
    Feature,
    Format,
}

impl RequirementKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InstanceExtension => "instance_ext",
            Self::DeviceExtension => "device_ext",
            Self::Feature => "feature",
            Self::Format => "format",
        }
    }
}

/// Requirement entry sourced from gfxstream's host Vulkan decoder or Android guest encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequirementSpec {
    pub name: &'static str,
    pub kind: RequirementKind,
    /// `true` when required for `gfxstream_guest_angle` on macOS/MoltenVK;
    /// `false` when optional/fallback-capable.
    pub required: bool,
    /// Upstream file/location or doc reference explaining why it is needed.
    pub source: &'static str,
}

/// Complete list of extensions, features, and formats checked against MoltenVK.
///
/// Sourced from `google/gfxstream` `@ d047a57228332d995d36600792fa9ccc26cf8ae6`
/// (`host/vulkan/VkCommonOperations.cpp`, `host/vulkan/VkDecoderGlobalState.cpp`)
/// and `docs/graphics.md`.
pub const REQUIREMENTS: &[RequirementSpec] = &[
    // Instance extensions
    RequirementSpec {
        name: "VK_KHR_portability_enumeration",
        kind: RequirementKind::InstanceExtension,
        required: true,
        source: "VkCommonOperations.cpp:840 (MoltenVK enumeration)",
    },
    RequirementSpec {
        name: "VK_KHR_get_physical_device_properties2",
        kind: RequirementKind::InstanceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:1235 (properties2 queries)",
    },
    RequirementSpec {
        name: "VK_KHR_external_memory_capabilities",
        kind: RequirementKind::InstanceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:8175 (external memory)",
    },
    RequirementSpec {
        name: "VK_KHR_external_semaphore_capabilities",
        kind: RequirementKind::InstanceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:8179 (external semaphore)",
    },
    RequirementSpec {
        name: "VK_KHR_external_fence_capabilities",
        kind: RequirementKind::InstanceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:8183 (external fence)",
    },
    RequirementSpec {
        name: "VK_KHR_surface",
        kind: RequirementKind::InstanceExtension,
        required: false,
        source: "VkCommonOperations.cpp:817 (optional surface support)",
    },
    RequirementSpec {
        name: "VK_EXT_metal_surface",
        kind: RequirementKind::InstanceExtension,
        required: false,
        source: "Apple Metal surface extension",
    },
    RequirementSpec {
        name: "VK_MVK_macos_surface",
        kind: RequirementKind::InstanceExtension,
        required: false,
        source: "VkCommonOperations.cpp:839 (legacy macOS surface)",
    },
    // Device extensions
    RequirementSpec {
        name: "VK_KHR_portability_subset",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:843, VkDecoderGlobalState.cpp:8137",
    },
    RequirementSpec {
        name: "VK_EXT_metal_objects",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:844,1054 (MTLTexture/IOSurface export)",
    },
    RequirementSpec {
        name: "VK_EXT_external_memory_metal",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkCommonOperations.cpp:845,1055 (Apple external memory)",
    },
    RequirementSpec {
        name: "VK_KHR_external_memory",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:823, VkDecoderGlobalState.cpp:8103",
    },
    RequirementSpec {
        name: "VK_KHR_external_semaphore",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:8105",
    },
    RequirementSpec {
        name: "VK_KHR_external_fence",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkDecoderGlobalState.cpp:179",
    },
    RequirementSpec {
        name: "VK_KHR_dedicated_allocation",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:821",
    },
    RequirementSpec {
        name: "VK_KHR_get_memory_requirements2",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:822, VkDecoderGlobalState.cpp:4574",
    },
    RequirementSpec {
        name: "VK_KHR_sampler_ycbcr_conversion",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:1189,1373 (Android YUV/AHB)",
    },
    RequirementSpec {
        name: "VK_KHR_timeline_semaphore",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkDecoderGlobalState.cpp:3013 (Vulkan 1.2 timeline sync)",
    },
    RequirementSpec {
        name: "VK_EXT_descriptor_indexing",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "Vulkan 1.2 / ANGLE / HWUI descriptor indexing",
    },
    RequirementSpec {
        name: "VK_EXT_external_memory_host",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkCommonOperations.cpp:1121, VkDecoderGlobalState.cpp:5529",
    },
    RequirementSpec {
        name: "VK_EXT_private_data",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkCommonOperations.cpp:1224 (Vulkan 1.3 privateData)",
    },
    RequirementSpec {
        name: "VK_EXT_robustness2",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkCommonOperations.cpp:1232,1385 (ANGLE robustness2)",
    },
    RequirementSpec {
        name: "VK_KHR_driver_properties",
        kind: RequirementKind::DeviceExtension,
        required: true,
        source: "VkCommonOperations.cpp:1118 (Vulkan 1.2 driver properties)",
    },
    RequirementSpec {
        name: "VK_KHR_swapchain",
        kind: RequirementKind::DeviceExtension,
        required: false,
        source: "VkCommonOperations.cpp:1364",
    },
    // Core / Vulkan 1.1–1.3 features
    RequirementSpec {
        name: "api_version >= 1.3",
        kind: RequirementKind::Feature,
        required: true,
        source: "docs/graphics.md (Android Vulkan APEX declares 1.3)",
    },
    RequirementSpec {
        name: "samplerYcbcrConversion",
        kind: RequirementKind::Feature,
        required: true,
        source: "VkCommonOperations.cpp:1240,1413",
    },
    RequirementSpec {
        name: "timelineSemaphore",
        kind: RequirementKind::Feature,
        required: true,
        source: "VkDecoderGlobalState.cpp:3023 (Vulkan 1.2)",
    },
    RequirementSpec {
        name: "descriptorBindingPartiallyBound",
        kind: RequirementKind::Feature,
        required: true,
        source: "Vulkan 1.2 descriptor indexing (ANGLE/HWUI)",
    },
    RequirementSpec {
        name: "runtimeDescriptorArray",
        kind: RequirementKind::Feature,
        required: true,
        source: "Vulkan 1.2 descriptor indexing (ANGLE/HWUI)",
    },
    RequirementSpec {
        name: "shaderSampledImageArrayNonUniformIndexing",
        kind: RequirementKind::Feature,
        required: true,
        source: "Vulkan 1.2 descriptor indexing (ANGLE/HWUI)",
    },
    RequirementSpec {
        name: "bufferDeviceAddress",
        kind: RequirementKind::Feature,
        required: false,
        source: "Vulkan 1.2 bufferDeviceAddress",
    },
    RequirementSpec {
        name: "synchronization2",
        kind: RequirementKind::Feature,
        required: true,
        source: "Vulkan 1.3 synchronization2",
    },
    RequirementSpec {
        name: "dynamicRendering",
        kind: RequirementKind::Feature,
        required: true,
        source: "Vulkan 1.3 dynamicRendering",
    },
    RequirementSpec {
        name: "privateData",
        kind: RequirementKind::Feature,
        required: false,
        source: "Vulkan 1.3 privateData",
    },
    RequirementSpec {
        name: "robustBufferAccess2",
        kind: RequirementKind::Feature,
        required: false,
        source: "VkCommonOperations.cpp:1455 (VK_EXT_robustness2)",
    },
    RequirementSpec {
        name: "robustImageAccess2",
        kind: RequirementKind::Feature,
        required: false,
        source: "VkCommonOperations.cpp:1455 (VK_EXT_robustness2)",
    },
    // Formats (optimal tiling sampled/renderable)
    RequirementSpec {
        name: "VK_FORMAT_R8G8B8A8_UNORM",
        kind: RequirementKind::Format,
        required: true,
        source: "HWUI/ANGLE primary RGBA color format",
    },
    RequirementSpec {
        name: "VK_FORMAT_B8G8R8A8_UNORM",
        kind: RequirementKind::Format,
        required: true,
        source: "HWUI/ANGLE/compositor BGRA format",
    },
    RequirementSpec {
        name: "VK_FORMAT_R5G6B5_UNORM_PACK16",
        kind: RequirementKind::Format,
        required: true,
        source: "Android RGB565 surface format",
    },
    RequirementSpec {
        name: "VK_FORMAT_A2B10G10R10_UNORM_PACK32",
        kind: RequirementKind::Format,
        required: true,
        source: "Android RGBA_1010102 wide-color format",
    },
    RequirementSpec {
        name: "VK_FORMAT_R16G16B16A16_SFLOAT",
        kind: RequirementKind::Format,
        required: true,
        source: "Android RGBA_FP16 HDR format",
    },
    RequirementSpec {
        name: "VK_FORMAT_ETC2_R8G8B8_UNORM_BLOCK",
        kind: RequirementKind::Format,
        required: true,
        source: "Android ETC2 compressed textures",
    },
    RequirementSpec {
        name: "VK_FORMAT_ASTC_4x4_UNORM_BLOCK",
        kind: RequirementKind::Format,
        required: true,
        source: "Android ASTC compressed textures",
    },
    RequirementSpec {
        name: "VK_FORMAT_D24_UNORM_S8_UINT",
        kind: RequirementKind::Format,
        required: false,
        source: "ANGLE/HWUI packed 24/8 depth-stencil (Metal often lacks D24)",
    },
    RequirementSpec {
        name: "VK_FORMAT_D32_SFLOAT_S8_UINT",
        kind: RequirementKind::Format,
        required: true,
        source: "ANGLE/HWUI 32F+S8 depth-stencil fallback",
    },
];

/// Extension name and specification version reported by Vulkan.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExtensionEntry {
    pub name: String,
    pub spec_version: u32,
}

/// Physical device memory heap summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryHeapInfo {
    pub index: u32,
    pub size_bytes: u64,
    pub flags: String,
}

/// Physical device memory type summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryTypeInfo {
    pub index: u32,
    pub heap_index: u32,
    pub property_flags: String,
}

/// Optimal-tiling feature summary for one Vulkan format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatSupportInfo {
    pub name: String,
    pub sampled_image: bool,
    pub color_attachment: bool,
    pub depth_stencil_attachment: bool,
    pub blit_src: bool,
    pub blit_dst: bool,
    pub transfer_src: bool,
    pub transfer_dst: bool,
    pub raw_optimal_features: u32,
}

impl FormatSupportInfo {
    /// Returns whether the format has any optimal-tiling support (sampled or
    /// attachment).
    pub const fn is_supported(&self) -> bool {
        self.sampled_image || self.color_attachment || self.depth_stencil_attachment
    }
}

/// Snapshot of `VkPhysicalDevicePortabilitySubsetFeaturesKHR`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortabilitySubsetFeatures {
    pub constant_alpha_color_blend_factors: bool,
    pub events: bool,
    pub image_view_format_reinterpretation: bool,
    pub image_view_format_swizzle: bool,
    pub image_view2_d_on3_d_image: bool,
    pub multisample_array_image: bool,
    pub mutable_comparison_samplers: bool,
    pub point_polygons: bool,
    pub sampler_mip_lod_bias: bool,
    pub separate_stencil_mask_ref: bool,
    pub shader_sample_rate_interpolation_functions: bool,
    pub tessellation_isolines: bool,
    pub tessellation_point_mode: bool,
    pub triangle_fans: bool,
    pub vertex_attribute_access_beyond_stride: bool,
}

/// Result of checking one entry in [`REQUIREMENTS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequirementResult {
    pub spec: RequirementSpec,
    pub supported: bool,
}

/// Result of the offscreen triangle render + readback smoke test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriangleReadbackResult {
    pub width: u32,
    pub height: u32,
    pub corner_rgba: [u8; 4],
    pub center_rgba: [u8; 4],
    pub passed: bool,
    pub detail: String,
}

/// Complete capability and smoke-test report emitted by `moltenvk-probe`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    pub moltenvk_path: String,
    pub device_name: String,
    pub device_type: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub api_version: (u32, u32, u32),
    pub driver_version_raw: u32,
    pub driver_name: String,
    pub driver_info: String,
    pub instance_extensions: Vec<ExtensionEntry>,
    pub device_extensions: Vec<ExtensionEntry>,
    pub memory_heaps: Vec<MemoryHeapInfo>,
    pub memory_types: Vec<MemoryTypeInfo>,
    pub formats: Vec<FormatSupportInfo>,
    pub portability_subset: Option<PortabilitySubsetFeatures>,
    pub requirements: Vec<RequirementResult>,
    pub triangle_readback: TriangleReadbackResult,
}

/// Evaluates [`REQUIREMENTS`] against discovered instance/device extensions,
/// boolean feature map, and format support entries.
pub fn evaluate_requirements(
    instance_exts: &[ExtensionEntry],
    device_exts: &[ExtensionEntry],
    feature_flags: &BTreeMap<String, bool>,
    formats: &[FormatSupportInfo],
) -> Vec<RequirementResult> {
    let inst_set: BTreeSet<&str> = instance_exts.iter().map(|e| e.name.as_str()).collect();
    let dev_set: BTreeSet<&str> = device_exts.iter().map(|e| e.name.as_str()).collect();
    let fmt_map: BTreeMap<&str, &FormatSupportInfo> =
        formats.iter().map(|f| (f.name.as_str(), f)).collect();

    REQUIREMENTS
        .iter()
        .map(|&spec| {
            let supported = match spec.kind {
                RequirementKind::InstanceExtension => inst_set.contains(spec.name),
                RequirementKind::DeviceExtension => dev_set.contains(spec.name),
                RequirementKind::Feature => feature_flags.get(spec.name).copied().unwrap_or(false),
                RequirementKind::Format => fmt_map
                    .get(spec.name)
                    .is_some_and(|info| info.is_supported()),
            };
            RequirementResult { spec, supported }
        })
        .collect()
}

/// Checks whether corner and center pixels match the expected clear and
/// triangle fill colors within `+/- 2` per 8-bit channel.
pub fn verify_triangle_pixels(corner: [u8; 4], center: [u8; 4]) -> bool {
    let close = |actual: [u8; 4], expected: [u8; 4]| -> bool {
        actual
            .iter()
            .zip(expected.iter())
            .all(|(&a, &e)| a.abs_diff(e) <= 2)
    };
    close(corner, CLEAR_COLOR_RGBA) && close(center, TRIANGLE_COLOR_RGBA)
}

/// Formats `report` as a deterministic, diffable Markdown document.
pub fn format_report(report: &ProbeReport) -> String {
    let mut out = String::new();
    let (maj, min, patch) = report.api_version;

    let _ = writeln!(out, "# MoltenVK Capability Probe Report\n");
    let _ = writeln!(
        out,
        "- MoltenVK pin: `{MOLTENVK_TAG}` (`{MOLTENVK_SHA256}`)"
    );
    let _ = writeln!(
        out,
        "- gfxstream requirement baseline: `{GFXSTREAM_REVISION}`"
    );
    let _ = writeln!(out, "- Loaded library: `{}`", report.moltenvk_path);
    let _ = writeln!(
        out,
        "- Device: `{}` ({}, vendor `0x{:04x}`, device `0x{:04x}`)",
        report.device_name, report.device_type, report.vendor_id, report.device_id
    );
    let _ = writeln!(out, "- Vulkan API version: `{maj}.{min}.{patch}`");
    let _ = writeln!(
        out,
        "- Driver: `{}` (`{}`, raw `0x{:08x}`)",
        report.driver_name, report.driver_info, report.driver_version_raw
    );

    let missing_required: Vec<&RequirementResult> = report
        .requirements
        .iter()
        .filter(|r| r.spec.required && !r.supported)
        .collect();
    let _ = writeln!(
        out,
        "- Missing required items: `{}`",
        missing_required.len()
    );
    for m in &missing_required {
        let _ = writeln!(
            out,
            "  - MISSING [{}] `{}` ({})",
            m.spec.kind.as_str(),
            m.spec.name,
            m.spec.source
        );
    }

    let _ = writeln!(
        out,
        "- Offscreen triangle readback ({}x{}): **{}** (corner `#{:02x}{:02x}{:02x}{:02x}`, center `#{:02x}{:02x}{:02x}{:02x}` — {})\n",
        report.triangle_readback.width,
        report.triangle_readback.height,
        if report.triangle_readback.passed {
            "PASS"
        } else {
            "FAIL"
        },
        report.triangle_readback.corner_rgba[0],
        report.triangle_readback.corner_rgba[1],
        report.triangle_readback.corner_rgba[2],
        report.triangle_readback.corner_rgba[3],
        report.triangle_readback.center_rgba[0],
        report.triangle_readback.center_rgba[1],
        report.triangle_readback.center_rgba[2],
        report.triangle_readback.center_rgba[3],
        report.triangle_readback.detail,
    );

    let _ = writeln!(out, "## Required & Recommended Matrix\n");
    let _ = writeln!(out, "| Kind | Name | Tier | Status | Reference |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for r in &report.requirements {
        let tier = if r.spec.required {
            "required"
        } else {
            "optional"
        };
        let status = if r.supported {
            "ok"
        } else if r.spec.required {
            "MISSING"
        } else {
            "absent"
        };
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} | {} |",
            r.spec.kind.as_str(),
            r.spec.name,
            tier,
            status,
            r.spec.source
        );
    }

    let _ = writeln!(out, "\n## Memory Heaps & Types\n");
    for h in &report.memory_heaps {
        let _ = writeln!(
            out,
            "- Heap {}: {} MiB ({} bytes) [{}]",
            h.index,
            h.size_bytes / (1024 * 1024),
            h.size_bytes,
            h.flags
        );
    }
    for t in &report.memory_types {
        let _ = writeln!(
            out,
            "- Type {} (heap {}): [{}]",
            t.index, t.heap_index, t.property_flags
        );
    }

    let _ = writeln!(out, "\n## Format Support (Optimal Tiling)\n");
    let _ = writeln!(
        out,
        "| Format | Sampled | Color | DepthStencil | BlitSrc | BlitDst | XferSrc | XferDst | Raw |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );
    let yn = |b: bool| if b { "yes" } else { "no" };
    for f in &report.formats {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | `0x{:08x}` |",
            f.name,
            yn(f.sampled_image),
            yn(f.color_attachment),
            yn(f.depth_stencil_attachment),
            yn(f.blit_src),
            yn(f.blit_dst),
            yn(f.transfer_src),
            yn(f.transfer_dst),
            f.raw_optimal_features
        );
    }

    let _ = writeln!(out, "\n## VkPhysicalDevicePortabilitySubsetFeaturesKHR\n");
    if let Some(p) = report.portability_subset {
        let fields = [
            (
                "constantAlphaColorBlendFactors",
                p.constant_alpha_color_blend_factors,
            ),
            ("events", p.events),
            (
                "imageViewFormatReinterpretation",
                p.image_view_format_reinterpretation,
            ),
            ("imageViewFormatSwizzle", p.image_view_format_swizzle),
            ("imageView2DOn3DImage", p.image_view2_d_on3_d_image),
            ("multisampleArrayImage", p.multisample_array_image),
            ("mutableComparisonSamplers", p.mutable_comparison_samplers),
            ("pointPolygons", p.point_polygons),
            ("samplerMipLodBias", p.sampler_mip_lod_bias),
            ("separateStencilMaskRef", p.separate_stencil_mask_ref),
            (
                "shaderSampleRateInterpolationFunctions",
                p.shader_sample_rate_interpolation_functions,
            ),
            ("tessellationIsolines", p.tessellation_isolines),
            ("tessellationPointMode", p.tessellation_point_mode),
            ("triangleFans", p.triangle_fans),
            (
                "vertexAttributeAccessBeyondStride",
                p.vertex_attribute_access_beyond_stride,
            ),
        ];
        for (name, val) in fields {
            let _ = writeln!(out, "- `{name}`: {}", yn(val));
        }
    } else {
        let _ = writeln!(out, "- (not exposed)");
    }

    let mut sorted_dev = report.device_extensions.clone();
    sorted_dev.sort();
    let _ = writeln!(out, "\n## Device Extensions ({})\n", sorted_dev.len());
    for ext in &sorted_dev {
        let _ = writeln!(out, "- `{}` v{}", ext.name, ext.spec_version);
    }

    let mut sorted_inst = report.instance_extensions.clone();
    sorted_inst.sort();
    let _ = writeln!(out, "\n## Instance Extensions ({})\n", sorted_inst.len());
    for ext in &sorted_inst {
        let _ = writeln!(out, "- `{}` v{}", ext.name, ext.spec_version);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirement_table_has_unique_names_and_required_coverage() {
        let mut seen = BTreeSet::new();
        for spec in REQUIREMENTS {
            assert!(
                seen.insert((spec.kind.as_str(), spec.name)),
                "duplicate requirement: {:?}",
                spec
            );
            assert!(!spec.source.is_empty(), "empty source for {}", spec.name);
        }
        // Verify key gfxstream & Android format/feature requirements are present.
        for must_have in [
            "VK_KHR_portability_enumeration",
            "VK_KHR_portability_subset",
            "VK_EXT_metal_objects",
            "VK_KHR_external_memory",
            "VK_KHR_external_semaphore",
            "VK_KHR_timeline_semaphore",
            "VK_EXT_descriptor_indexing",
            "timelineSemaphore",
            "VK_FORMAT_R8G8B8A8_UNORM",
            "VK_FORMAT_B8G8R8A8_UNORM",
            "VK_FORMAT_R5G6B5_UNORM_PACK16",
            "VK_FORMAT_A2B10G10R10_UNORM_PACK32",
            "VK_FORMAT_R16G16B16A16_SFLOAT",
            "VK_FORMAT_ETC2_R8G8B8_UNORM_BLOCK",
            "VK_FORMAT_ASTC_4x4_UNORM_BLOCK",
            "VK_FORMAT_D32_SFLOAT_S8_UINT",
        ] {
            assert!(
                REQUIREMENTS.iter().any(|r| r.name == must_have),
                "missing requirement {must_have}"
            );
        }
    }

    #[test]
    fn report_formatter_is_deterministic_and_flags_missing_items() {
        let inst = vec![ExtensionEntry {
            name: "VK_KHR_portability_enumeration".into(),
            spec_version: 1,
        }];
        let dev = vec![
            ExtensionEntry {
                name: "VK_KHR_portability_subset".into(),
                spec_version: 1,
            },
            ExtensionEntry {
                name: "VK_EXT_metal_objects".into(),
                spec_version: 2,
            },
        ];
        let mut feats = BTreeMap::new();
        feats.insert("api_version >= 1.3".into(), true);
        feats.insert("timelineSemaphore".into(), true);
        let formats = vec![FormatSupportInfo {
            name: "VK_FORMAT_R8G8B8A8_UNORM".into(),
            sampled_image: true,
            color_attachment: true,
            depth_stencil_attachment: false,
            blit_src: true,
            blit_dst: true,
            transfer_src: true,
            transfer_dst: true,
            raw_optimal_features: 0x0000_0001,
        }];
        let requirements = evaluate_requirements(&inst, &dev, &feats, &formats);
        let report = ProbeReport {
            moltenvk_path: "/tmp/libMoltenVK.dylib".into(),
            device_name: "Apple Paravirtual device".into(),
            device_type: "VIRTUAL_GPU".into(),
            vendor_id: 0x106b,
            device_id: 0x0001,
            api_version: (1, 4, 304),
            driver_version_raw: 0x0001_0402,
            driver_name: "MoltenVK".into(),
            driver_info: "1.4.2".into(),
            instance_extensions: inst,
            device_extensions: dev,
            memory_heaps: vec![MemoryHeapInfo {
                index: 0,
                size_bytes: 4 * 1024 * 1024 * 1024,
                flags: "DEVICE_LOCAL".into(),
            }],
            memory_types: vec![MemoryTypeInfo {
                index: 0,
                heap_index: 0,
                property_flags: "DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT".into(),
            }],
            formats,
            portability_subset: Some(PortabilitySubsetFeatures {
                events: true,
                triangle_fans: false,
                ..PortabilitySubsetFeatures::default()
            }),
            requirements,
            triangle_readback: TriangleReadbackResult {
                width: 64,
                height: 64,
                corner_rgba: CLEAR_COLOR_RGBA,
                center_rgba: TRIANGLE_COLOR_RGBA,
                passed: true,
                detail: "ok".into(),
            },
        };

        let md1 = format_report(&report);
        let md2 = format_report(&report);
        assert_eq!(md1, md2);
        assert!(md1.contains("Apple Paravirtual device"));
        assert!(md1.contains("MISSING [device_ext] `VK_KHR_external_memory`"));
        assert!(md1.contains("| `VK_FORMAT_R8G8B8A8_UNORM` | yes | yes |"));
        assert!(md1.contains("- `events`: yes"));
        assert!(md1.contains("- `triangleFans`: no"));
        assert!(md1.contains("**PASS**"));
        // Device extensions are sorted alphabetically even if input wasn't.
        let pos_metal = md1.find("- `VK_EXT_metal_objects` v2").unwrap();
        let pos_port = md1.find("- `VK_KHR_portability_subset` v1").unwrap();
        assert!(pos_metal < pos_port);
    }

    #[test]
    fn triangle_pixel_verifier_checks_corner_and_center_with_tolerance() {
        assert!(verify_triangle_pixels(
            CLEAR_COLOR_RGBA,
            TRIANGLE_COLOR_RGBA
        ));
        assert!(verify_triangle_pixels(
            [0x11, 0x1f, 0x31, 0xfe],
            [0xdf, 0x41, 0x1f, 0xff]
        ));
        assert!(!verify_triangle_pixels([0, 0, 0, 255], TRIANGLE_COLOR_RGBA));
        assert!(!verify_triangle_pixels(CLEAR_COLOR_RGBA, CLEAR_COLOR_RGBA));
        assert!(!verify_triangle_pixels(
            TRIANGLE_COLOR_RGBA,
            CLEAR_COLOR_RGBA
        ));
    }
}
