// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS Vulkan/MoltenVK capability probe and offscreen triangle readback test.
//!
//! Loads a pinned `libMoltenVK.dylib` directly via `ash::Entry::load_from`,
//! inspects instance/device extensions, Vulkan 1.1–1.3 features,
//! `VK_KHR_portability_subset` features, memory heaps/types, and format
//! support, then renders a 64x64 offscreen triangle and reads back pixels to
//! verify Metal-backed execution.

#![cfg(target_os = "macos")]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::path::Path;

use ash::vk;

use crate::report::{
    ExtensionEntry, FormatSupportInfo, MemoryHeapInfo, MemoryTypeInfo, PortabilitySubsetFeatures,
    ProbeReport, TriangleReadbackResult, evaluate_requirements, verify_triangle_pixels,
};
use crate::spirv::{
    CLEAR_COLOR_RGBA, TRIANGLE_COLOR_RGBA, fragment_shader_words, vertex_shader_words,
};

const RENDER_WIDTH: u32 = 64;
const RENDER_HEIGHT: u32 = 64;

/// Formats queried via `vkGetPhysicalDeviceFormatProperties`.
const QUERIED_FORMATS: &[(&str, vk::Format)] = &[
    ("VK_FORMAT_R8G8B8A8_UNORM", vk::Format::R8G8B8A8_UNORM),
    ("VK_FORMAT_R8G8B8A8_SRGB", vk::Format::R8G8B8A8_SRGB),
    ("VK_FORMAT_B8G8R8A8_UNORM", vk::Format::B8G8R8A8_UNORM),
    ("VK_FORMAT_B8G8R8A8_SRGB", vk::Format::B8G8R8A8_SRGB),
    (
        "VK_FORMAT_R5G6B5_UNORM_PACK16",
        vk::Format::R5G6B5_UNORM_PACK16,
    ),
    (
        "VK_FORMAT_A2B10G10R10_UNORM_PACK32",
        vk::Format::A2B10G10R10_UNORM_PACK32,
    ),
    (
        "VK_FORMAT_R16G16B16A16_SFLOAT",
        vk::Format::R16G16B16A16_SFLOAT,
    ),
    ("VK_FORMAT_R8_UNORM", vk::Format::R8_UNORM),
    ("VK_FORMAT_R8G8_UNORM", vk::Format::R8G8_UNORM),
    (
        "VK_FORMAT_ETC2_R8G8B8_UNORM_BLOCK",
        vk::Format::ETC2_R8G8B8_UNORM_BLOCK,
    ),
    (
        "VK_FORMAT_ETC2_R8G8B8A8_UNORM_BLOCK",
        vk::Format::ETC2_R8G8B8A8_UNORM_BLOCK,
    ),
    (
        "VK_FORMAT_ASTC_4x4_UNORM_BLOCK",
        vk::Format::ASTC_4X4_UNORM_BLOCK,
    ),
    (
        "VK_FORMAT_ASTC_8x8_UNORM_BLOCK",
        vk::Format::ASTC_8X8_UNORM_BLOCK,
    ),
    ("VK_FORMAT_D16_UNORM", vk::Format::D16_UNORM),
    ("VK_FORMAT_D32_SFLOAT", vk::Format::D32_SFLOAT),
    ("VK_FORMAT_D24_UNORM_S8_UINT", vk::Format::D24_UNORM_S8_UINT),
    (
        "VK_FORMAT_D32_SFLOAT_S8_UINT",
        vk::Format::D32_SFLOAT_S8_UINT,
    ),
    (
        "VK_FORMAT_G8_B8R8_2PLANE_420_UNORM",
        vk::Format::G8_B8R8_2PLANE_420_UNORM,
    ),
];

fn c_char_array_to_string(buf: &[std::ffi::c_char]) -> String {
    let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..nul].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn device_type_name(ty: vk::PhysicalDeviceType) -> &'static str {
    match ty {
        vk::PhysicalDeviceType::INTEGRATED_GPU => "INTEGRATED_GPU",
        vk::PhysicalDeviceType::DISCRETE_GPU => "DISCRETE_GPU",
        vk::PhysicalDeviceType::VIRTUAL_GPU => "VIRTUAL_GPU",
        vk::PhysicalDeviceType::CPU => "CPU",
        _ => "OTHER",
    }
}

fn format_heap_flags(flags: vk::MemoryHeapFlags) -> String {
    let mut parts = Vec::new();
    if flags.contains(vk::MemoryHeapFlags::DEVICE_LOCAL) {
        parts.push("DEVICE_LOCAL");
    }
    if flags.contains(vk::MemoryHeapFlags::MULTI_INSTANCE) {
        parts.push("MULTI_INSTANCE");
    }
    if parts.is_empty() {
        "NONE".to_owned()
    } else {
        parts.join(" | ")
    }
}

fn format_memory_property_flags(flags: vk::MemoryPropertyFlags) -> String {
    let mut parts = Vec::new();
    if flags.contains(vk::MemoryPropertyFlags::DEVICE_LOCAL) {
        parts.push("DEVICE_LOCAL");
    }
    if flags.contains(vk::MemoryPropertyFlags::HOST_VISIBLE) {
        parts.push("HOST_VISIBLE");
    }
    if flags.contains(vk::MemoryPropertyFlags::HOST_COHERENT) {
        parts.push("HOST_COHERENT");
    }
    if flags.contains(vk::MemoryPropertyFlags::HOST_CACHED) {
        parts.push("HOST_CACHED");
    }
    if flags.contains(vk::MemoryPropertyFlags::LAZILY_ALLOCATED) {
        parts.push("LAZILY_ALLOCATED");
    }
    if flags.contains(vk::MemoryPropertyFlags::PROTECTED) {
        parts.push("PROTECTED");
    }
    if parts.is_empty() {
        "NONE".to_owned()
    } else {
        parts.join(" | ")
    }
}

fn find_memory_type(
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    type_bits: u32,
    required: vk::MemoryPropertyFlags,
) -> Option<u32> {
    (0..mem_props.memory_type_count).find(|&i| {
        (type_bits & (1u32 << i)) != 0
            && mem_props.memory_types[i as usize]
                .property_flags
                .contains(required)
    })
}

/// Runs the full capability query and offscreen triangle render probe against
/// the `libMoltenVK.dylib` located at `moltenvk_path`.
pub fn run_probe(moltenvk_path: &Path) -> Result<ProbeReport, String> {
    // SAFETY: `moltenvk_path` points to a Vulkan ICD dynamic library
    // (`libMoltenVK.dylib`). The `Entry` outlives all Vulkan handles created
    // from it within this function.
    let entry = unsafe { ash::Entry::load_from(moltenvk_path) }.map_err(|e| {
        format!(
            "failed to load MoltenVK from {}: {e}",
            moltenvk_path.display()
        )
    })?;

    // SAFETY: `enumerate_instance_extension_properties` has no preconditions
    // beyond a valid `Entry`.
    let raw_inst_exts = unsafe { entry.enumerate_instance_extension_properties(None) }
        .map_err(|e| format!("vkEnumerateInstanceExtensionProperties failed: {e}"))?;
    let mut instance_extensions: Vec<ExtensionEntry> = raw_inst_exts
        .iter()
        .map(|ext| ExtensionEntry {
            name: c_char_array_to_string(&ext.extension_name),
            spec_version: ext.spec_version,
        })
        .collect();
    instance_extensions.sort();

    let inst_ext_names: BTreeSet<&str> = instance_extensions
        .iter()
        .map(|e| e.name.as_str())
        .collect();

    // SAFETY: `try_enumerate_instance_version` is safe to invoke on a valid `Entry`.
    let instance_api_version = unsafe { entry.try_enumerate_instance_version() }
        .map_err(|e| format!("vkEnumerateInstanceVersion failed: {e}"))?
        .unwrap_or(vk::API_VERSION_1_0);

    let app_name = CString::new("anzu-moltenvk-probe").expect("static string has no NUL");
    let app_info = vk::ApplicationInfo::default()
        .application_name(&app_name)
        .application_version(1)
        .engine_name(&app_name)
        .engine_version(1)
        .api_version(instance_api_version);

    let mut enabled_inst_cstrings: Vec<CString> = Vec::new();
    let mut inst_flags = vk::InstanceCreateFlags::empty();
    if inst_ext_names.contains("VK_KHR_portability_enumeration") {
        enabled_inst_cstrings.push(
            CString::new("VK_KHR_portability_enumeration").expect("static string has no NUL"),
        );
        inst_flags |= vk::InstanceCreateFlags::ENUMERATE_PORTABILITY_KHR;
    }
    if inst_ext_names.contains("VK_KHR_get_physical_device_properties2") {
        enabled_inst_cstrings.push(
            CString::new("VK_KHR_get_physical_device_properties2")
                .expect("static string has no NUL"),
        );
    }
    let enabled_inst_ptrs: Vec<*const std::ffi::c_char> =
        enabled_inst_cstrings.iter().map(|s| s.as_ptr()).collect();

    let inst_info = vk::InstanceCreateInfo::default()
        .application_info(&app_info)
        .flags(inst_flags)
        .enabled_extension_names(&enabled_inst_ptrs);

    // SAFETY: `inst_info` references stack-allocated structures valid for the call.
    let instance = unsafe { entry.create_instance(&inst_info, None) }
        .map_err(|e| format!("vkCreateInstance failed: {e}"))?;

    drop(inst_ext_names);
    let result = run_probe_with_instance(&instance, moltenvk_path, instance_extensions);

    // SAFETY: All child handles created inside `run_probe_with_instance` have
    // already been destroyed before `destroy_instance`.
    unsafe { instance.destroy_instance(None) };

    result
}

fn run_probe_with_instance(
    instance: &ash::Instance,
    moltenvk_path: &Path,
    instance_extensions: Vec<ExtensionEntry>,
) -> Result<ProbeReport, String> {
    let inst_ext_names: BTreeSet<&str> = instance_extensions
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    // SAFETY: `instance` is valid.
    let pdevices = unsafe { instance.enumerate_physical_devices() }
        .map_err(|e| format!("vkEnumeratePhysicalDevices failed: {e}"))?;
    let pdevice = *pdevices
        .first()
        .ok_or_else(|| "MoltenVK exposed zero Vulkan physical devices".to_owned())?;

    // SAFETY: `pdevice` was returned by `instance`.
    let raw_dev_exts = unsafe { instance.enumerate_device_extension_properties(pdevice) }
        .map_err(|e| format!("vkEnumerateDeviceExtensionProperties failed: {e}"))?;
    let mut device_extensions: Vec<ExtensionEntry> = raw_dev_exts
        .iter()
        .map(|ext| ExtensionEntry {
            name: c_char_array_to_string(&ext.extension_name),
            spec_version: ext.spec_version,
        })
        .collect();
    device_extensions.sort();
    let dev_ext_names: BTreeSet<&str> = device_extensions.iter().map(|e| e.name.as_str()).collect();

    // Query base properties first to check the device API version.
    // SAFETY: `pdevice` is valid.
    let base_props = unsafe { instance.get_physical_device_properties(pdevice) };
    let api_maj = vk::api_version_major(base_props.api_version);
    let api_min = vk::api_version_minor(base_props.api_version);
    let api_patch = vk::api_version_patch(base_props.api_version);

    let has_props2 = api_maj > 1
        || (api_maj == 1 && api_min >= 1)
        || inst_ext_names.contains("VK_KHR_get_physical_device_properties2");
    let has_driver_props = (api_maj > 1 || (api_maj == 1 && api_min >= 2))
        || dev_ext_names.contains("VK_KHR_driver_properties");

    let mut driver_name = String::from("(unavailable)");
    let mut driver_info = String::from("(unavailable)");
    if has_props2 && has_driver_props {
        let mut driver_props = vk::PhysicalDeviceDriverProperties::default();
        let mut props2 = vk::PhysicalDeviceProperties2::default().push_next(&mut driver_props);
        // SAFETY: `props2` and its chained `driver_props` live on the stack for the call.
        unsafe { instance.get_physical_device_properties2(pdevice, &mut props2) };
        driver_name = c_char_array_to_string(&driver_props.driver_name);
        driver_info = c_char_array_to_string(&driver_props.driver_info);
    }

    // Query features via vkGetPhysicalDeviceFeatures2 when available.
    let has_v12 = api_maj > 1 || (api_maj == 1 && api_min >= 2);
    let has_v13 = api_maj > 1 || (api_maj == 1 && api_min >= 3);
    let has_portability_subset = dev_ext_names.contains("VK_KHR_portability_subset");
    let has_robustness2 = dev_ext_names.contains("VK_EXT_robustness2");

    let mut v11_feats = vk::PhysicalDeviceVulkan11Features::default();
    let mut v12_feats = vk::PhysicalDeviceVulkan12Features::default();
    let mut v13_feats = vk::PhysicalDeviceVulkan13Features::default();
    let mut ycbcr_feats = vk::PhysicalDeviceSamplerYcbcrConversionFeatures::default();
    let mut robustness2_feats = vk::PhysicalDeviceRobustness2FeaturesEXT::default();
    let mut portability_feats = vk::PhysicalDevicePortabilitySubsetFeaturesKHR::default();

    if has_props2 {
        let mut features2 = vk::PhysicalDeviceFeatures2::default();
        if has_v12 {
            features2 = features2.push_next(&mut v11_feats);
            features2 = features2.push_next(&mut v12_feats);
        } else {
            features2 = features2.push_next(&mut ycbcr_feats);
        }
        if has_v13 {
            features2 = features2.push_next(&mut v13_feats);
        }
        if has_robustness2 {
            features2 = features2.push_next(&mut robustness2_feats);
        }
        if has_portability_subset {
            features2 = features2.push_next(&mut portability_feats);
        }
        // SAFETY: All chained structs outlive the `get_physical_device_features2` call.
        unsafe { instance.get_physical_device_features2(pdevice, &mut features2) };
    }

    let mut feature_flags = BTreeMap::new();
    feature_flags.insert(
        "api_version >= 1.3".to_owned(),
        api_maj > 1 || (api_maj == 1 && api_min >= 3),
    );
    let sampler_ycbcr = if has_v12 {
        v11_feats.sampler_ycbcr_conversion == vk::TRUE
    } else {
        ycbcr_feats.sampler_ycbcr_conversion == vk::TRUE
    };
    feature_flags.insert("samplerYcbcrConversion".to_owned(), sampler_ycbcr);
    feature_flags.insert(
        "timelineSemaphore".to_owned(),
        has_v12 && v12_feats.timeline_semaphore == vk::TRUE,
    );
    feature_flags.insert(
        "descriptorBindingPartiallyBound".to_owned(),
        has_v12 && v12_feats.descriptor_binding_partially_bound == vk::TRUE,
    );
    feature_flags.insert(
        "runtimeDescriptorArray".to_owned(),
        has_v12 && v12_feats.runtime_descriptor_array == vk::TRUE,
    );
    feature_flags.insert(
        "shaderSampledImageArrayNonUniformIndexing".to_owned(),
        has_v12 && v12_feats.shader_sampled_image_array_non_uniform_indexing == vk::TRUE,
    );
    feature_flags.insert(
        "bufferDeviceAddress".to_owned(),
        has_v12 && v12_feats.buffer_device_address == vk::TRUE,
    );
    feature_flags.insert(
        "synchronization2".to_owned(),
        has_v13 && v13_feats.synchronization2 == vk::TRUE,
    );
    feature_flags.insert(
        "dynamicRendering".to_owned(),
        has_v13 && v13_feats.dynamic_rendering == vk::TRUE,
    );
    feature_flags.insert(
        "privateData".to_owned(),
        has_v13 && v13_feats.private_data == vk::TRUE,
    );
    feature_flags.insert(
        "robustBufferAccess2".to_owned(),
        has_robustness2 && robustness2_feats.robust_buffer_access2 == vk::TRUE,
    );
    feature_flags.insert(
        "robustImageAccess2".to_owned(),
        has_robustness2 && robustness2_feats.robust_image_access2 == vk::TRUE,
    );

    let portability_subset = has_portability_subset.then_some(PortabilitySubsetFeatures {
        constant_alpha_color_blend_factors: portability_feats.constant_alpha_color_blend_factors
            == vk::TRUE,
        events: portability_feats.events == vk::TRUE,
        image_view_format_reinterpretation: portability_feats.image_view_format_reinterpretation
            == vk::TRUE,
        image_view_format_swizzle: portability_feats.image_view_format_swizzle == vk::TRUE,
        image_view2_d_on3_d_image: portability_feats.image_view2_d_on3_d_image == vk::TRUE,
        multisample_array_image: portability_feats.multisample_array_image == vk::TRUE,
        mutable_comparison_samplers: portability_feats.mutable_comparison_samplers == vk::TRUE,
        point_polygons: portability_feats.point_polygons == vk::TRUE,
        sampler_mip_lod_bias: portability_feats.sampler_mip_lod_bias == vk::TRUE,
        separate_stencil_mask_ref: portability_feats.separate_stencil_mask_ref == vk::TRUE,
        shader_sample_rate_interpolation_functions: portability_feats
            .shader_sample_rate_interpolation_functions
            == vk::TRUE,
        tessellation_isolines: portability_feats.tessellation_isolines == vk::TRUE,
        tessellation_point_mode: portability_feats.tessellation_point_mode == vk::TRUE,
        triangle_fans: portability_feats.triangle_fans == vk::TRUE,
        vertex_attribute_access_beyond_stride: portability_feats
            .vertex_attribute_access_beyond_stride
            == vk::TRUE,
    });

    // Memory heaps and types.
    // SAFETY: `pdevice` is valid.
    let mem_props = unsafe { instance.get_physical_device_memory_properties(pdevice) };
    let memory_heaps: Vec<MemoryHeapInfo> = (0..mem_props.memory_heap_count)
        .map(|i| {
            let h = mem_props.memory_heaps[i as usize];
            MemoryHeapInfo {
                index: i,
                size_bytes: h.size,
                flags: format_heap_flags(h.flags),
            }
        })
        .collect();
    let memory_types: Vec<MemoryTypeInfo> = (0..mem_props.memory_type_count)
        .map(|i| {
            let t = mem_props.memory_types[i as usize];
            MemoryTypeInfo {
                index: i,
                heap_index: t.heap_index,
                property_flags: format_memory_property_flags(t.property_flags),
            }
        })
        .collect();

    // Format support matrix.
    let formats: Vec<FormatSupportInfo> = QUERIED_FORMATS
        .iter()
        .map(|&(name, fmt)| {
            // SAFETY: `pdevice` is valid.
            let props = unsafe { instance.get_physical_device_format_properties(pdevice, fmt) };
            let opt = props.optimal_tiling_features;
            FormatSupportInfo {
                name: name.to_owned(),
                sampled_image: opt.contains(vk::FormatFeatureFlags::SAMPLED_IMAGE),
                color_attachment: opt.contains(vk::FormatFeatureFlags::COLOR_ATTACHMENT),
                depth_stencil_attachment: opt
                    .contains(vk::FormatFeatureFlags::DEPTH_STENCIL_ATTACHMENT),
                blit_src: opt.contains(vk::FormatFeatureFlags::BLIT_SRC),
                blit_dst: opt.contains(vk::FormatFeatureFlags::BLIT_DST),
                transfer_src: opt.contains(vk::FormatFeatureFlags::TRANSFER_SRC),
                transfer_dst: opt.contains(vk::FormatFeatureFlags::TRANSFER_DST),
                raw_optimal_features: opt.as_raw(),
            }
        })
        .collect();

    let requirements = evaluate_requirements(
        &instance_extensions,
        &device_extensions,
        &feature_flags,
        &formats,
    );

    let triangle_readback =
        match run_triangle_readback(instance, pdevice, &mem_props, has_portability_subset) {
            Ok(res) => res,
            Err(err) => TriangleReadbackResult {
                width: RENDER_WIDTH,
                height: RENDER_HEIGHT,
                corner_rgba: [0, 0, 0, 0],
                center_rgba: [0, 0, 0, 0],
                passed: false,
                detail: err,
            },
        };

    Ok(ProbeReport {
        moltenvk_path: moltenvk_path.display().to_string(),
        device_name: c_char_array_to_string(&base_props.device_name),
        device_type: device_type_name(base_props.device_type).to_owned(),
        vendor_id: base_props.vendor_id,
        device_id: base_props.device_id,
        api_version: (api_maj, api_min, api_patch),
        driver_version_raw: base_props.driver_version,
        driver_name,
        driver_info,
        instance_extensions,
        device_extensions,
        memory_heaps,
        memory_types,
        formats,
        portability_subset,
        requirements,
        triangle_readback,
    })
}

/// Renders a solid-color triangle into a 64x64 `VK_FORMAT_R8G8B8A8_UNORM`
/// offscreen image, copies it into a host-visible staging buffer, and verifies
/// the corner and center pixels.
fn run_triangle_readback(
    instance: &ash::Instance,
    pdevice: vk::PhysicalDevice,
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    enable_portability_subset: bool,
) -> Result<TriangleReadbackResult, String> {
    // SAFETY: `pdevice` is valid.
    let queue_families = unsafe { instance.get_physical_device_queue_family_properties(pdevice) };
    let queue_family_index = queue_families
        .iter()
        .enumerate()
        .find(|(_, q)| q.queue_count > 0 && q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
        .map(|(idx, _)| idx as u32)
        .ok_or_else(|| "no graphics-capable queue family found".to_owned())?;

    let queue_priorities = [1.0f32];
    let queue_info = vk::DeviceQueueCreateInfo::default()
        .queue_family_index(queue_family_index)
        .queue_priorities(&queue_priorities);

    let mut enabled_dev_cstrings: Vec<CString> = Vec::new();
    if enable_portability_subset {
        // Vulkan spec VUID-VkDeviceCreateInfo-pProperties-04451 requires enabling
        // VK_KHR_portability_subset whenever the physical device advertises it.
        enabled_dev_cstrings
            .push(CString::new("VK_KHR_portability_subset").expect("static string has no NUL"));
    }
    let enabled_dev_ptrs: Vec<*const std::ffi::c_char> =
        enabled_dev_cstrings.iter().map(|s| s.as_ptr()).collect();

    let queue_infos = [queue_info];
    let dev_info = vk::DeviceCreateInfo::default()
        .queue_create_infos(&queue_infos)
        .enabled_extension_names(&enabled_dev_ptrs);

    // SAFETY: `pdevice` and `dev_info` are valid.
    let device = unsafe { instance.create_device(pdevice, &dev_info, None) }
        .map_err(|e| format!("vkCreateDevice failed: {e}"))?;

    let outcome = execute_triangle_pass(&device, queue_family_index, mem_props);

    // SAFETY: All resources allocated inside `execute_triangle_pass` are
    // destroyed before returning, and we wait for idle before destroying device.
    unsafe {
        let _ = device.device_wait_idle();
        device.destroy_device(None);
    }

    outcome
}

fn execute_triangle_pass(
    device: &ash::Device,
    queue_family_index: u32,
    mem_props: &vk::PhysicalDeviceMemoryProperties,
) -> Result<TriangleReadbackResult, String> {
    // SAFETY: `queue_family_index` was validated with `queue_count > 0`.
    let queue = unsafe { device.get_device_queue(queue_family_index, 0) };

    // 1. Offscreen color image (64x64 RGBA8).
    let image_info = vk::ImageCreateInfo::default()
        .image_type(vk::ImageType::TYPE_2D)
        .format(vk::Format::R8G8B8A8_UNORM)
        .extent(vk::Extent3D {
            width: RENDER_WIDTH,
            height: RENDER_HEIGHT,
            depth: 1,
        })
        .mip_levels(1)
        .array_layers(1)
        .samples(vk::SampleCountFlags::TYPE_1)
        .tiling(vk::ImageTiling::OPTIMAL)
        .usage(vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::TRANSFER_SRC)
        .sharing_mode(vk::SharingMode::EXCLUSIVE)
        .initial_layout(vk::ImageLayout::UNDEFINED);
    // SAFETY: `device` and `image_info` are valid.
    let image = unsafe { device.create_image(&image_info, None) }
        .map_err(|e| format!("vkCreateImage failed: {e}"))?;

    // Track handles for guaranteed cleanup on any error path.
    struct Cleanup<'a> {
        device: &'a ash::Device,
        image: vk::Image,
        image_mem: vk::DeviceMemory,
        image_view: vk::ImageView,
        staging_buf: vk::Buffer,
        staging_mem: vk::DeviceMemory,
        vertex_buf: vk::Buffer,
        vertex_mem: vk::DeviceMemory,
        render_pass: vk::RenderPass,
        framebuffer: vk::Framebuffer,
        vert_mod: vk::ShaderModule,
        frag_mod: vk::ShaderModule,
        pipeline_layout: vk::PipelineLayout,
        pipeline: vk::Pipeline,
        cmd_pool: vk::CommandPool,
        fence: vk::Fence,
    }

    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            // SAFETY: Every non-null handle was created from `self.device` and
            // is destroyed in reverse dependency order after waiting for idle.
            unsafe {
                let _ = self.device.device_wait_idle();
                if self.fence != vk::Fence::null() {
                    self.device.destroy_fence(self.fence, None);
                }
                if self.cmd_pool != vk::CommandPool::null() {
                    self.device.destroy_command_pool(self.cmd_pool, None);
                }
                if self.pipeline != vk::Pipeline::null() {
                    self.device.destroy_pipeline(self.pipeline, None);
                }
                if self.pipeline_layout != vk::PipelineLayout::null() {
                    self.device
                        .destroy_pipeline_layout(self.pipeline_layout, None);
                }
                if self.frag_mod != vk::ShaderModule::null() {
                    self.device.destroy_shader_module(self.frag_mod, None);
                }
                if self.vert_mod != vk::ShaderModule::null() {
                    self.device.destroy_shader_module(self.vert_mod, None);
                }
                if self.framebuffer != vk::Framebuffer::null() {
                    self.device.destroy_framebuffer(self.framebuffer, None);
                }
                if self.render_pass != vk::RenderPass::null() {
                    self.device.destroy_render_pass(self.render_pass, None);
                }
                if self.vertex_buf != vk::Buffer::null() {
                    self.device.destroy_buffer(self.vertex_buf, None);
                }
                if self.vertex_mem != vk::DeviceMemory::null() {
                    self.device.free_memory(self.vertex_mem, None);
                }
                if self.staging_buf != vk::Buffer::null() {
                    self.device.destroy_buffer(self.staging_buf, None);
                }
                if self.staging_mem != vk::DeviceMemory::null() {
                    self.device.free_memory(self.staging_mem, None);
                }
                if self.image_view != vk::ImageView::null() {
                    self.device.destroy_image_view(self.image_view, None);
                }
                if self.image != vk::Image::null() {
                    self.device.destroy_image(self.image, None);
                }
                if self.image_mem != vk::DeviceMemory::null() {
                    self.device.free_memory(self.image_mem, None);
                }
            }
        }
    }

    let mut handles = Cleanup {
        device,
        image,
        image_mem: vk::DeviceMemory::null(),
        image_view: vk::ImageView::null(),
        staging_buf: vk::Buffer::null(),
        staging_mem: vk::DeviceMemory::null(),
        vertex_buf: vk::Buffer::null(),
        vertex_mem: vk::DeviceMemory::null(),
        render_pass: vk::RenderPass::null(),
        framebuffer: vk::Framebuffer::null(),
        vert_mod: vk::ShaderModule::null(),
        frag_mod: vk::ShaderModule::null(),
        pipeline_layout: vk::PipelineLayout::null(),
        pipeline: vk::Pipeline::null(),
        cmd_pool: vk::CommandPool::null(),
        fence: vk::Fence::null(),
    };

    // SAFETY: `handles.image` is valid.
    let img_reqs = unsafe { device.get_image_memory_requirements(handles.image) };
    let img_mem_type = find_memory_type(
        mem_props,
        img_reqs.memory_type_bits,
        vk::MemoryPropertyFlags::DEVICE_LOCAL,
    )
    .or_else(|| {
        find_memory_type(
            mem_props,
            img_reqs.memory_type_bits,
            vk::MemoryPropertyFlags::empty(),
        )
    })
    .ok_or_else(|| "no compatible memory type for color image".to_owned())?;
    let img_alloc = vk::MemoryAllocateInfo::default()
        .allocation_size(img_reqs.size)
        .memory_type_index(img_mem_type);
    // SAFETY: `img_alloc` specifies a valid memory type and size.
    handles.image_mem = unsafe { device.allocate_memory(&img_alloc, None) }
        .map_err(|e| format!("vkAllocateMemory (image) failed: {e}"))?;
    // SAFETY: `handles.image` and `handles.image_mem` are valid and unbound.
    unsafe { device.bind_image_memory(handles.image, handles.image_mem, 0) }
        .map_err(|e| format!("vkBindImageMemory failed: {e}"))?;

    let view_info = vk::ImageViewCreateInfo::default()
        .image(handles.image)
        .view_type(vk::ImageViewType::TYPE_2D)
        .format(vk::Format::R8G8B8A8_UNORM)
        .subresource_range(vk::ImageSubresourceRange {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        });
    // SAFETY: `handles.image` is bound and valid.
    handles.image_view = unsafe { device.create_image_view(&view_info, None) }
        .map_err(|e| format!("vkCreateImageView failed: {e}"))?;

    // 2. Host-visible staging buffer for readback.
    let staging_bytes = u64::from(RENDER_WIDTH) * u64::from(RENDER_HEIGHT) * 4;
    let staging_info = vk::BufferCreateInfo::default()
        .size(staging_bytes)
        .usage(vk::BufferUsageFlags::TRANSFER_DST)
        .sharing_mode(vk::SharingMode::EXCLUSIVE);
    // SAFETY: `staging_info` is valid.
    handles.staging_buf = unsafe { device.create_buffer(&staging_info, None) }
        .map_err(|e| format!("vkCreateBuffer (staging) failed: {e}"))?;
    // SAFETY: `handles.staging_buf` is valid.
    let stg_reqs = unsafe { device.get_buffer_memory_requirements(handles.staging_buf) };
    let host_flags = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
    let stg_mem_type = find_memory_type(mem_props, stg_reqs.memory_type_bits, host_flags)
        .ok_or_else(|| "no HOST_VISIBLE | HOST_COHERENT memory type for staging".to_owned())?;
    let stg_alloc = vk::MemoryAllocateInfo::default()
        .allocation_size(stg_reqs.size)
        .memory_type_index(stg_mem_type);
    // SAFETY: `stg_alloc` is valid.
    handles.staging_mem = unsafe { device.allocate_memory(&stg_alloc, None) }
        .map_err(|e| format!("vkAllocateMemory (staging) failed: {e}"))?;
    // SAFETY: `handles.staging_buf` and `handles.staging_mem` are valid.
    unsafe { device.bind_buffer_memory(handles.staging_buf, handles.staging_mem, 0) }
        .map_err(|e| format!("vkBindBufferMemory (staging) failed: {e}"))?;

    // 3. Vertex buffer (centered triangle covering (32, 32) and missing (0, 0)).
    let vertices: [[f32; 2]; 3] = [[-0.6, -0.6], [0.6, -0.6], [0.0, 0.6]];
    let vertex_bytes = std::mem::size_of_val(&vertices) as u64;
    let vb_info = vk::BufferCreateInfo::default()
        .size(vertex_bytes)
        .usage(vk::BufferUsageFlags::VERTEX_BUFFER)
        .sharing_mode(vk::SharingMode::EXCLUSIVE);
    // SAFETY: `vb_info` is valid.
    handles.vertex_buf = unsafe { device.create_buffer(&vb_info, None) }
        .map_err(|e| format!("vkCreateBuffer (vertex) failed: {e}"))?;
    // SAFETY: `handles.vertex_buf` is valid.
    let vb_reqs = unsafe { device.get_buffer_memory_requirements(handles.vertex_buf) };
    let vb_mem_type = find_memory_type(mem_props, vb_reqs.memory_type_bits, host_flags)
        .ok_or_else(|| {
            "no HOST_VISIBLE | HOST_COHERENT memory type for vertex buffer".to_owned()
        })?;
    let vb_alloc = vk::MemoryAllocateInfo::default()
        .allocation_size(vb_reqs.size)
        .memory_type_index(vb_mem_type);
    // SAFETY: `vb_alloc` is valid.
    handles.vertex_mem = unsafe { device.allocate_memory(&vb_alloc, None) }
        .map_err(|e| format!("vkAllocateMemory (vertex) failed: {e}"))?;
    // SAFETY: `handles.vertex_buf` and `handles.vertex_mem` are valid.
    unsafe { device.bind_buffer_memory(handles.vertex_buf, handles.vertex_mem, 0) }
        .map_err(|e| format!("vkBindBufferMemory (vertex) failed: {e}"))?;
    // SAFETY: `handles.vertex_mem` is HOST_VISIBLE | HOST_COHERENT and large
    // enough for `vertex_bytes`.
    unsafe {
        let ptr = device
            .map_memory(
                handles.vertex_mem,
                0,
                vertex_bytes,
                vk::MemoryMapFlags::empty(),
            )
            .map_err(|e| format!("vkMapMemory (vertex) failed: {e}"))?;
        std::ptr::copy_nonoverlapping(
            vertices.as_ptr().cast::<u8>(),
            ptr.cast::<u8>(),
            vertex_bytes as usize,
        );
        device.unmap_memory(handles.vertex_mem);
    }

    // 4. Render pass and framebuffer.
    let attachments = [vk::AttachmentDescription::default()
        .format(vk::Format::R8G8B8A8_UNORM)
        .samples(vk::SampleCountFlags::TYPE_1)
        .load_op(vk::AttachmentLoadOp::CLEAR)
        .store_op(vk::AttachmentStoreOp::STORE)
        .stencil_load_op(vk::AttachmentLoadOp::DONT_CARE)
        .stencil_store_op(vk::AttachmentStoreOp::DONT_CARE)
        .initial_layout(vk::ImageLayout::UNDEFINED)
        .final_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)];
    let color_refs = [vk::AttachmentReference {
        attachment: 0,
        layout: vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL,
    }];
    let subpasses = [vk::SubpassDescription::default()
        .pipeline_bind_point(vk::PipelineBindPoint::GRAPHICS)
        .color_attachments(&color_refs)];
    let dependencies = [vk::SubpassDependency::default()
        .src_subpass(vk::SUBPASS_EXTERNAL)
        .dst_subpass(0)
        .src_stage_mask(vk::PipelineStageFlags::TOP_OF_PIPE)
        .dst_stage_mask(vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT)
        .dst_access_mask(vk::AccessFlags::COLOR_ATTACHMENT_WRITE)];
    let rp_info = vk::RenderPassCreateInfo::default()
        .attachments(&attachments)
        .subpasses(&subpasses)
        .dependencies(&dependencies);
    // SAFETY: `rp_info` is valid.
    handles.render_pass = unsafe { device.create_render_pass(&rp_info, None) }
        .map_err(|e| format!("vkCreateRenderPass failed: {e}"))?;

    let fb_attachments = [handles.image_view];
    let fb_info = vk::FramebufferCreateInfo::default()
        .render_pass(handles.render_pass)
        .attachments(&fb_attachments)
        .width(RENDER_WIDTH)
        .height(RENDER_HEIGHT)
        .layers(1);
    // SAFETY: `fb_info` references valid render pass and image view.
    handles.framebuffer = unsafe { device.create_framebuffer(&fb_info, None) }
        .map_err(|e| format!("vkCreateFramebuffer failed: {e}"))?;

    // 5. Shaders and graphics pipeline.
    let vert_words = vertex_shader_words();
    let frag_words = fragment_shader_words();
    let vert_info = vk::ShaderModuleCreateInfo::default().code(&vert_words);
    let frag_info = vk::ShaderModuleCreateInfo::default().code(&frag_words);
    // SAFETY: SPIR-V modules are valid SPIR-V 1.0 binaries verified by unit tests.
    handles.vert_mod = unsafe { device.create_shader_module(&vert_info, None) }
        .map_err(|e| format!("vkCreateShaderModule (vert) failed: {e}"))?;
    handles.frag_mod = unsafe { device.create_shader_module(&frag_info, None) }
        .map_err(|e| format!("vkCreateShaderModule (frag) failed: {e}"))?;

    let entry_main = c"main";
    let stages = [
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::VERTEX)
            .module(handles.vert_mod)
            .name(entry_main),
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::FRAGMENT)
            .module(handles.frag_mod)
            .name(entry_main),
    ];

    let binding_descs = [vk::VertexInputBindingDescription {
        binding: 0,
        stride: std::mem::size_of::<[f32; 2]>() as u32,
        input_rate: vk::VertexInputRate::VERTEX,
    }];
    let attr_descs = [vk::VertexInputAttributeDescription {
        location: 0,
        binding: 0,
        format: vk::Format::R32G32_SFLOAT,
        offset: 0,
    }];
    let vertex_input = vk::PipelineVertexInputStateCreateInfo::default()
        .vertex_binding_descriptions(&binding_descs)
        .vertex_attribute_descriptions(&attr_descs);
    let input_assembly = vk::PipelineInputAssemblyStateCreateInfo::default()
        .topology(vk::PrimitiveTopology::TRIANGLE_LIST);
    let viewports = [vk::Viewport {
        x: 0.0,
        y: 0.0,
        width: RENDER_WIDTH as f32,
        height: RENDER_HEIGHT as f32,
        min_depth: 0.0,
        max_depth: 1.0,
    }];
    let scissors = [vk::Rect2D {
        offset: vk::Offset2D { x: 0, y: 0 },
        extent: vk::Extent2D {
            width: RENDER_WIDTH,
            height: RENDER_HEIGHT,
        },
    }];
    let viewport_state = vk::PipelineViewportStateCreateInfo::default()
        .viewports(&viewports)
        .scissors(&scissors);
    let rasterizer = vk::PipelineRasterizationStateCreateInfo::default()
        .polygon_mode(vk::PolygonMode::FILL)
        .cull_mode(vk::CullModeFlags::NONE)
        .front_face(vk::FrontFace::COUNTER_CLOCKWISE)
        .line_width(1.0);
    let multisampling = vk::PipelineMultisampleStateCreateInfo::default()
        .rasterization_samples(vk::SampleCountFlags::TYPE_1);
    let blend_attachments = [vk::PipelineColorBlendAttachmentState::default()
        .color_write_mask(vk::ColorComponentFlags::RGBA)];
    let color_blending =
        vk::PipelineColorBlendStateCreateInfo::default().attachments(&blend_attachments);

    let layout_info = vk::PipelineLayoutCreateInfo::default();
    // SAFETY: `layout_info` is valid.
    handles.pipeline_layout = unsafe { device.create_pipeline_layout(&layout_info, None) }
        .map_err(|e| format!("vkCreatePipelineLayout failed: {e}"))?;

    let pipeline_info = vk::GraphicsPipelineCreateInfo::default()
        .stages(&stages)
        .vertex_input_state(&vertex_input)
        .input_assembly_state(&input_assembly)
        .viewport_state(&viewport_state)
        .rasterization_state(&rasterizer)
        .multisample_state(&multisampling)
        .color_blend_state(&color_blending)
        .layout(handles.pipeline_layout)
        .render_pass(handles.render_pass)
        .subpass(0);
    // SAFETY: All pipeline stage structures and handles are valid.
    let pipelines = unsafe {
        device.create_graphics_pipelines(vk::PipelineCache::null(), &[pipeline_info], None)
    }
    .map_err(|(_, e)| format!("vkCreateGraphicsPipelines failed: {e}"))?;
    handles.pipeline = pipelines[0];

    // 6. Command buffer record, submit, and wait.
    let pool_info = vk::CommandPoolCreateInfo::default()
        .queue_family_index(queue_family_index)
        .flags(vk::CommandPoolCreateFlags::TRANSIENT);
    // SAFETY: `pool_info` is valid.
    handles.cmd_pool = unsafe { device.create_command_pool(&pool_info, None) }
        .map_err(|e| format!("vkCreateCommandPool failed: {e}"))?;
    let alloc_info = vk::CommandBufferAllocateInfo::default()
        .command_pool(handles.cmd_pool)
        .level(vk::CommandBufferLevel::PRIMARY)
        .command_buffer_count(1);
    // SAFETY: `alloc_info` is valid.
    let cmd = unsafe { device.allocate_command_buffers(&alloc_info) }
        .map_err(|e| format!("vkAllocateCommandBuffers failed: {e}"))?[0];

    let clear_values = [vk::ClearValue {
        color: vk::ClearColorValue {
            float32: [
                f32::from(CLEAR_COLOR_RGBA[0]) / 255.0,
                f32::from(CLEAR_COLOR_RGBA[1]) / 255.0,
                f32::from(CLEAR_COLOR_RGBA[2]) / 255.0,
                f32::from(CLEAR_COLOR_RGBA[3]) / 255.0,
            ],
        },
    }];
    let begin_info =
        vk::CommandBufferBeginInfo::default().flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
    let rp_begin = vk::RenderPassBeginInfo::default()
        .render_pass(handles.render_pass)
        .framebuffer(handles.framebuffer)
        .render_area(vk::Rect2D {
            offset: vk::Offset2D { x: 0, y: 0 },
            extent: vk::Extent2D {
                width: RENDER_WIDTH,
                height: RENDER_HEIGHT,
            },
        })
        .clear_values(&clear_values);

    let to_transfer = vk::ImageMemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::COLOR_ATTACHMENT_WRITE)
        .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
        .old_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
        .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .image(handles.image)
        .subresource_range(vk::ImageSubresourceRange {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        });

    let copy_region = vk::BufferImageCopy::default()
        .buffer_offset(0)
        .buffer_row_length(0)
        .buffer_image_height(0)
        .image_subresource(vk::ImageSubresourceLayers {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            mip_level: 0,
            base_array_layer: 0,
            layer_count: 1,
        })
        .image_offset(vk::Offset3D { x: 0, y: 0, z: 0 })
        .image_extent(vk::Extent3D {
            width: RENDER_WIDTH,
            height: RENDER_HEIGHT,
            depth: 1,
        });

    let to_host = vk::BufferMemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
        .dst_access_mask(vk::AccessFlags::HOST_READ)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .buffer(handles.staging_buf)
        .offset(0)
        .size(staging_bytes);

    // SAFETY: Command buffer recording uses valid handles owned by `handles`.
    unsafe {
        device
            .begin_command_buffer(cmd, &begin_info)
            .map_err(|e| format!("vkBeginCommandBuffer failed: {e}"))?;
        device.cmd_begin_render_pass(cmd, &rp_begin, vk::SubpassContents::INLINE);
        device.cmd_bind_pipeline(cmd, vk::PipelineBindPoint::GRAPHICS, handles.pipeline);
        device.cmd_bind_vertex_buffers(cmd, 0, &[handles.vertex_buf], &[0]);
        device.cmd_draw(cmd, 3, 1, 0, 0);
        device.cmd_end_render_pass(cmd);
        device.cmd_pipeline_barrier(
            cmd,
            vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT,
            vk::PipelineStageFlags::TRANSFER,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[to_transfer],
        );
        device.cmd_copy_image_to_buffer(
            cmd,
            handles.image,
            vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
            handles.staging_buf,
            &[copy_region],
        );
        device.cmd_pipeline_barrier(
            cmd,
            vk::PipelineStageFlags::TRANSFER,
            vk::PipelineStageFlags::HOST,
            vk::DependencyFlags::empty(),
            &[],
            &[to_host],
            &[],
        );
        device
            .end_command_buffer(cmd)
            .map_err(|e| format!("vkEndCommandBuffer failed: {e}"))?;
    }

    let fence_info = vk::FenceCreateInfo::default();
    // SAFETY: `fence_info` is valid.
    handles.fence = unsafe { device.create_fence(&fence_info, None) }
        .map_err(|e| format!("vkCreateFence failed: {e}"))?;
    let cmds = [cmd];
    let submit = vk::SubmitInfo::default().command_buffers(&cmds);
    // SAFETY: `queue`, `submit`, and `handles.fence` are valid.
    unsafe {
        device
            .queue_submit(queue, &[submit], handles.fence)
            .map_err(|e| format!("vkQueueSubmit failed: {e}"))?;
        device
            .wait_for_fences(&[handles.fence], true, 10_000_000_000)
            .map_err(|e| format!("vkWaitForFences failed: {e}"))?;
    }

    // 7. Read back corner (0, 0) and center (32, 32).
    let mut pixels = vec![0u8; staging_bytes as usize];
    // SAFETY: The fence completed and `handles.staging_mem` is HOST_VISIBLE | HOST_COHERENT.
    unsafe {
        let ptr = device
            .map_memory(
                handles.staging_mem,
                0,
                staging_bytes,
                vk::MemoryMapFlags::empty(),
            )
            .map_err(|e| format!("vkMapMemory (staging) failed: {e}"))?;
        std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), pixels.as_mut_ptr(), pixels.len());
        device.unmap_memory(handles.staging_mem);
    }

    let pixel_at = |x: u32, y: u32| -> [u8; 4] {
        let off = ((y * RENDER_WIDTH + x) * 4) as usize;
        [
            pixels[off],
            pixels[off + 1],
            pixels[off + 2],
            pixels[off + 3],
        ]
    };
    let corner_rgba = pixel_at(0, 0);
    let center_rgba = pixel_at(RENDER_WIDTH / 2, RENDER_HEIGHT / 2);
    let passed = verify_triangle_pixels(corner_rgba, center_rgba);
    let detail = if passed {
        "corner matches clear color and center matches triangle fill".to_owned()
    } else {
        format!(
            "pixel mismatch: expected corner {:02x?}, center {:02x?}; got corner {:02x?}, center {:02x?}",
            CLEAR_COLOR_RGBA, TRIANGLE_COLOR_RGBA, corner_rgba, center_rgba
        )
    };

    Ok(TriangleReadbackResult {
        width: RENDER_WIDTH,
        height: RENDER_HEIGHT,
        corner_rgba,
        center_rgba,
        passed,
        detail,
    })
}
