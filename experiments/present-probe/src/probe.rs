// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS Metal + IOSurface + `CAMetalLayer` presentation probe implementation.

use std::ffi::c_void;
use std::ptr::{NonNull, null_mut};
use std::time::Instant;

use objc2::rc::autoreleasepool;
use objc2::runtime::ProtocolObject;
use objc2_core_foundation::{
    CFBoolean, CFDictionary, CFNumber, CFRetained, CFString, CFType, CGSize,
};
use objc2_foundation::NSString;
use objc2_io_surface::{
    IOSurfaceLockOptions, IOSurfaceRef, kIOSurfaceAllocSize, kIOSurfaceBytesPerElement,
    kIOSurfaceBytesPerRow, kIOSurfaceHeight, kIOSurfacePixelFormat, kIOSurfaceWidth,
};
use objc2_metal::{
    MTLBlitCommandEncoder, MTLCommandBuffer, MTLCommandBufferStatus, MTLCommandEncoder,
    MTLCommandQueue, MTLComputeCommandEncoder, MTLCreateSystemDefaultDevice, MTLDevice,
    MTLGPUFamily, MTLLibrary, MTLOrigin, MTLPixelFormat, MTLRegion, MTLResource, MTLSize,
    MTLStorageMode, MTLTexture, MTLTextureDescriptor, MTLTextureUsage,
};
use objc2_quartz_core::{CAMetalDrawable, CAMetalLayer};

use crate::stats::{
    BYTES_PER_PIXEL, BYTES_PER_ROW, FRAME_BYTES, HEIGHT, NUM_FRAMES, WIDTH,
    check_command_buffer_completion, format_frame_samples_us, summarize_us, verify_frame,
};

/// `kCVPixelFormatType_32BGRA` (`'BGRA'`).
const PIXEL_FORMAT_BGRA: i32 = 0x4247_5241;

/// Compute shader writing the deterministic per-frame BGRA pattern that
/// `stats::expected_bgra` verifies on the CPU.
const SHADER_SOURCE: &str = r#"
#include <metal_stdlib>
using namespace metal;

kernel void fill_pattern(
    texture2d<float, access::write> out [[texture(0)]],
    constant uint &frame [[buffer(0)]],
    uint2 gid [[thread_position_in_grid]])
{
    if (gid.x >= out.get_width() || gid.y >= out.get_height()) {
        return;
    }
    uchar b = uchar((gid.x + frame * 7u) & 0xffu);
    uchar g = uchar((gid.y + frame * 13u) & 0xffu);
    uchar r = uchar(((gid.x ^ gid.y) + frame * 3u) & 0xffu);
    out.write(float4(float(r) / 255.0f, float(g) / 255.0f, float(b) / 255.0f, 1.0f), gid);
}
"#;

fn create_bgra_iosurface() -> CFRetained<IOSurfaceRef> {
    let width = CFNumber::new_i32(WIDTH as i32);
    let height = CFNumber::new_i32(HEIGHT as i32);
    let bpe = CFNumber::new_i32(BYTES_PER_PIXEL as i32);
    let bpr = CFNumber::new_i32(BYTES_PER_ROW as i32);
    let alloc_size = CFNumber::new_i32(FRAME_BYTES as i32);
    let pixel_format = CFNumber::new_i32(PIXEL_FORMAT_BGRA);
    let is_global = CFBoolean::new(true);

    // `kIOSurfaceIsGlobal` is deprecated in macOS headers but still needed on
    // macOS for `IOSurfaceLookup(id)` to resolve surfaces by numeric ID.
    #[allow(deprecated)]
    let keys: [&CFString; 7] = unsafe {
        [
            kIOSurfaceWidth,
            kIOSurfaceHeight,
            kIOSurfaceBytesPerElement,
            kIOSurfaceBytesPerRow,
            kIOSurfaceAllocSize,
            kIOSurfacePixelFormat,
            objc2_io_surface::kIOSurfaceIsGlobal,
        ]
    };
    let vals: [&CFType; 7] = [
        width.as_ref(),
        height.as_ref(),
        bpe.as_ref(),
        bpr.as_ref(),
        alloc_size.as_ref(),
        pixel_format.as_ref(),
        is_global.as_ref(),
    ];

    let dict = CFDictionary::<CFString, CFType>::from_slices(&keys, &vals);
    let props: &CFDictionary = dict.as_opaque();
    // SAFETY: `props` is a valid CFDictionary populated with IOSurface keys.
    unsafe { IOSurfaceRef::new(props) }.expect("IOSurfaceCreate returned null")
}

fn gpu_families(device: &ProtocolObject<dyn MTLDevice>) -> Vec<&'static str> {
    let candidates: &[(&str, MTLGPUFamily)] = &[
        ("apple7", MTLGPUFamily::Apple7),
        ("apple8", MTLGPUFamily::Apple8),
        ("apple9", MTLGPUFamily::Apple9),
        ("apple10", MTLGPUFamily::Apple10),
        ("mac2", MTLGPUFamily::Mac2),
        ("metal3", MTLGPUFamily::Metal3),
        ("metal4", MTLGPUFamily::Metal4),
    ];
    candidates
        .iter()
        .filter_map(|&(name, fam)| device.supportsFamily(fam).then_some(name))
        .collect()
}

fn verify_iosurface_readback(surface: &IOSurfaceRef, frame: u32, label: &str) {
    // SAFETY: `surface` is a valid IOSurfaceRef; we lock read-only before
    // reading its base address and unlock before returning.
    let kr = unsafe { surface.lock(IOSurfaceLockOptions::ReadOnly, null_mut()) };
    assert_eq!(kr, 0, "{label}: IOSurfaceLock failed ({kr})");
    let stride = surface.bytes_per_row();
    let ptr = surface.base_address().as_ptr().cast::<u8>();
    // SAFETY: the surface is locked and holds at least `stride * HEIGHT` bytes.
    let slice = unsafe { std::slice::from_raw_parts(ptr, stride * HEIGHT) };
    let res = verify_frame(slice, stride, frame);
    // SAFETY: matches the `IOSurfaceRef::lock` call above.
    let ukr = unsafe { surface.unlock(IOSurfaceLockOptions::ReadOnly, null_mut()) };
    assert_eq!(ukr, 0, "{label}: IOSurfaceUnlock failed ({ukr})");
    if let Err((x, y, got, want)) = res {
        panic!(
            "{label}: pixel mismatch at ({x}, {y}) on frame {frame}: got {got:?}, want {want:?}"
        );
    }
}

fn verify_drawable_readback(tex: &ProtocolObject<dyn MTLTexture>, frame: u32) {
    let mut buf = vec![0u8; FRAME_BYTES];
    let region = MTLRegion {
        origin: MTLOrigin { x: 0, y: 0, z: 0 },
        size: MTLSize {
            width: WIDTH,
            height: HEIGHT,
            depth: 1,
        },
    };
    let dst = NonNull::new(buf.as_mut_ptr().cast::<c_void>()).unwrap();
    // SAFETY: `buf` is `BYTES_PER_ROW * HEIGHT` writable bytes matching `region`.
    unsafe {
        tex.getBytes_bytesPerRow_fromRegion_mipmapLevel(dst, BYTES_PER_ROW, region, 0);
    }
    if let Err((x, y, got, want)) = verify_frame(&buf, BYTES_PER_ROW, frame) {
        panic!(
            "CAMetalLayer drawable readback mismatch at ({x}, {y}) on frame {frame}: \
             got {got:?}, want {want:?}"
        );
    }
}

pub fn run() {
    let device = MTLCreateSystemDefaultDevice().expect("no Metal device available");
    let dev_name = device.name().to_string();
    let families = gpu_families(&device);

    // 1. Create a 1280x720 BGRA IOSurface and verify `IOSurfaceLookup` round-trip.
    let surface = create_bgra_iosurface();
    let surface_id = surface.id();
    assert_ne!(surface_id, 0, "IOSurfaceGetID returned 0");
    let looked_up = IOSurfaceRef::lookup(surface_id)
        .unwrap_or_else(|| panic!("IOSurfaceLookup({surface_id}) returned null"));
    assert_eq!(looked_up.id(), surface_id, "IOSurfaceLookup ID mismatch");
    assert_eq!(looked_up.width(), WIDTH, "IOSurface width mismatch");
    assert_eq!(looked_up.height(), HEIGHT, "IOSurface height mismatch");
    assert_eq!(
        looked_up.bytes_per_row(),
        surface.bytes_per_row(),
        "IOSurface bytesPerRow mismatch"
    );

    // 2. Wrap the looked-up IOSurface as an MTLTexture (the cross-API handle a
    //    gfxstream ColorBuffer will hand to the presenter).
    let desc = unsafe {
        MTLTextureDescriptor::texture2DDescriptorWithPixelFormat_width_height_mipmapped(
            MTLPixelFormat::BGRA8Unorm,
            WIDTH,
            HEIGHT,
            false,
        )
    };
    desc.setUsage(MTLTextureUsage::ShaderWrite | MTLTextureUsage::ShaderRead);
    desc.setStorageMode(MTLStorageMode::Shared);

    let src_tex = device
        .newTextureWithDescriptor_iosurface_plane(&desc, &looked_up, 0)
        .expect("newTextureWithDescriptor:iosurface:plane: returned nil");

    // 3. Compile the compute shader that writes the known BGRA pattern on the GPU.
    let src_ns = NSString::from_str(SHADER_SOURCE);
    let library = device
        .newLibraryWithSource_options_error(&src_ns, None)
        .expect("Metal shader compilation failed");
    let fn_name = NSString::from_str("fill_pattern");
    let kernel = library
        .newFunctionWithName(&fn_name)
        .expect("fill_pattern kernel not found");
    let pipeline = device
        .newComputePipelineStateWithFunction_error(&kernel)
        .expect("compute pipeline creation failed");

    let queue = device
        .newCommandQueue()
        .expect("MTLDevice.newCommandQueue returned nil");

    // 4. Create a detached CAMetalLayer (not attached to any NSWindow).
    let layer = CAMetalLayer::new();
    layer.setDevice(Some(&device));
    layer.setPixelFormat(MTLPixelFormat::BGRA8Unorm);
    layer.setDrawableSize(CGSize {
        width: WIDTH as f64,
        height: HEIGHT as f64,
    });
    layer.setFramebufferOnly(false);
    layer.setDisplaySyncEnabled(false);

    let tg_size = MTLSize {
        width: 16,
        height: 16,
        depth: 1,
    };
    let grid_groups = MTLSize {
        width: WIDTH.div_ceil(16),
        height: HEIGHT.div_ceil(16),
        depth: 1,
    };
    let origin = MTLOrigin { x: 0, y: 0, z: 0 };
    let copy_size = MTLSize {
        width: WIDTH,
        height: HEIGHT,
        depth: 1,
    };

    // 5. Run 120 frames: fill IOSurface texture on GPU -> blit into CAMetalLayer
    //    drawable -> wait -> verify full CPU readback on first and last frames.
    let mut times_us = Vec::with_capacity(NUM_FRAMES);
    for frame in 0..NUM_FRAMES as u32 {
        autoreleasepool(|_| {
            let t0 = Instant::now();
            let drawable = layer.nextDrawable().unwrap_or_else(|| {
                panic!("CAMetalLayer.nextDrawable returned nil on frame {frame}")
            });
            let dst_tex = drawable.texture();

            let cmd = queue
                .commandBuffer()
                .expect("MTLCommandQueue.commandBuffer returned nil");

            // Compute pass: fill IOSurface-backed MTLTexture.
            {
                let enc = cmd
                    .computeCommandEncoder()
                    .expect("computeCommandEncoder returned nil");
                enc.setComputePipelineState(&pipeline);
                // SAFETY: `src_tex` is bound at index 0 and `frame` is a 4-byte u32.
                unsafe {
                    enc.setTexture_atIndex(Some(&src_tex), 0);
                    let frame_ptr = NonNull::from(&frame).cast::<c_void>();
                    enc.setBytes_length_atIndex(frame_ptr, std::mem::size_of::<u32>(), 0);
                }
                enc.dispatchThreadgroups_threadsPerThreadgroup(grid_groups, tg_size);
                enc.endEncoding();
            }

            // Blit pass: copy IOSurface texture into CAMetalLayer drawable texture.
            let verify_this = frame == 0 || frame as usize == NUM_FRAMES - 1;
            {
                let blit = cmd
                    .blitCommandEncoder()
                    .expect("blitCommandEncoder returned nil");
                // SAFETY: both textures are 1280x720 BGRA8Unorm with valid slice/level 0.
                unsafe {
                    blit.copyFromTexture_sourceSlice_sourceLevel_sourceOrigin_sourceSize_toTexture_destinationSlice_destinationLevel_destinationOrigin(
                        &src_tex, 0, 0, origin, copy_size, &dst_tex, 0, 0, origin,
                    );
                }
                if verify_this && dst_tex.storageMode() == MTLStorageMode::Managed {
                    let res: &ProtocolObject<dyn MTLResource> = ProtocolObject::from_ref(&*dst_tex);
                    blit.synchronizeResource(res);
                }
                blit.endEncoding();
            }

            cmd.commit();
            cmd.waitUntilCompleted();
            let elapsed_us = t0.elapsed().as_micros() as u64;
            let status = cmd.status();
            let error = cmd.error().map(|e| e.localizedDescription().to_string());
            if let Err(msg) = check_command_buffer_completion(
                frame,
                status == MTLCommandBufferStatus::Completed,
                status.0 as isize,
                error.as_deref(),
            ) {
                panic!("{msg}");
            }
            times_us.push(elapsed_us);

            if verify_this {
                // Verify original IOSurface, looked-up IOSurface, and drawable texture.
                verify_iosurface_readback(&surface, frame, "IOSurface (original)");
                verify_iosurface_readback(&looked_up, frame, "IOSurface (IOSurfaceLookup)");
                verify_drawable_readback(&dst_tex, frame);
            }
        });
    }

    let stats = summarize_us(&times_us);
    println!("### present-probe ({WIDTH}x{HEIGHT} BGRA, {NUM_FRAMES} frames)");
    println!();
    println!("- **Metal device**: `{dev_name}`");
    println!(
        "- **GPU families**: `{}`",
        if families.is_empty() {
            "none".to_owned()
        } else {
            families.join(", ")
        }
    );
    println!("- **IOSurfaceLookup round-trip**: ok (id `{surface_id}`)");
    println!(
        "- **CPU readback (IOSurface + CAMetalLayer drawable)**: ok (frames 0 and {})",
        NUM_FRAMES - 1
    );
    println!(
        "- **Frame time (us)**: min={} median={} ({:.3} ms) p95={} p99={} ({:.3} ms) max={}",
        stats.min_us,
        stats.median_us,
        stats.median_us as f64 / 1000.0,
        stats.p95_us,
        stats.p99_us,
        stats.p99_us as f64 / 1000.0,
        stats.max_us,
    );
    println!("- **Per-frame timings ({NUM_FRAMES} frames)**:");
    print!("{}", format_frame_samples_us(&times_us));
}
