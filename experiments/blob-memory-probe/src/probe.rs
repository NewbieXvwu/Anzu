// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS Metal, IOSurface, and `mach_vm_remap` blob-memory probe (`#266`).

#![cfg(target_os = "macos")]

use std::ffi::c_void;
use std::ptr::{NonNull, null_mut};
use std::time::Instant;

use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm::{mach_vm_allocate, mach_vm_deallocate, mach_vm_remap};
use mach2::vm_inherit::VM_INHERIT_NONE;
use mach2::vm_statistics::VM_FLAGS_ANYWHERE;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::ProtocolObject;
use objc2_core_foundation::{CFDictionary, CFNumber, CFRetained, CFString, CFType};
use objc2_foundation::NSString;
use objc2_io_surface::{
    IOSurfaceLockOptions, IOSurfaceRef, kIOSurfaceAllocSize, kIOSurfaceBytesPerElement,
    kIOSurfaceBytesPerRow, kIOSurfaceHeight, kIOSurfacePixelFormat, kIOSurfaceWidth,
};
use objc2_metal::{
    MTLBlitCommandEncoder, MTLBuffer, MTLCPUCacheMode, MTLCommandBuffer, MTLCommandBufferStatus,
    MTLCommandEncoder, MTLCommandQueue, MTLComputeCommandEncoder, MTLComputePipelineState,
    MTLCreateSystemDefaultDevice, MTLDevice, MTLHeap, MTLHeapDescriptor, MTLLibrary, MTLOrigin,
    MTLPixelFormat, MTLResourceOptions, MTLSize, MTLStorageMode, MTLTextureDescriptor,
    MTLTextureUsage,
};

use crate::layout::{
    PixelFormatKind, StrideComparisonSummary, align_up, fill_pattern, summarize_strides,
    verify_gpu_texture, verify_pattern,
};
use crate::report::{BenchmarkReport, BlobProbeReport, CheckResult, percentile_us};

/// `kCVPixelFormatType_32BGRA` (`'BGRA'`).
const PIXEL_FORMAT_BGRA: i32 = 0x4247_5241;

const TEX_WIDTH: usize = 256;
const TEX_HEIGHT: usize = 256;
const TEX_BPR: usize = TEX_WIDTH * 4;
const TEX_BYTES: usize = TEX_BPR * TEX_HEIGHT; // 256 KiB (multiple of 16 KiB page size)

const BUF_BYTES: usize = 256 * 1024; // 256 KiB (16 pages on Apple Silicon)

const BENCH_COUNT: usize = 256;
const BENCH_WIDTH: usize = 1080;
const BENCH_HEIGHT: usize = 2400;
const MEMCPY_ITERS: usize = 64;

/// Metal compute kernels used for GPU-side read/write verification.
const SHADER_SOURCE: &str = r#"
#include <metal_stdlib>
using namespace metal;

kernel void sample_texture_to_buf(
    texture2d<float, access::read> src [[texture(0)]],
    device uchar *dst [[buffer(0)]],
    constant uint &bpr [[buffer(1)]],
    uint2 gid [[thread_position_in_grid]])
{
    if (gid.x >= src.get_width() || gid.y >= src.get_height()) {
        return;
    }
    float4 c = src.read(gid);
    uint off = gid.y * bpr + gid.x * 4u;
    // BGRA8Unorm stores channels in memory as [B, G, R, A].
    dst[off + 0u] = uchar(clamp(round(c.b * 255.0f), 0.0f, 255.0f));
    dst[off + 1u] = uchar(clamp(round(c.g * 255.0f), 0.0f, 255.0f));
    dst[off + 2u] = uchar(clamp(round(c.r * 255.0f), 0.0f, 255.0f));
    dst[off + 3u] = uchar(clamp(round(c.a * 255.0f), 0.0f, 255.0f));
}

kernel void fill_texture_pattern(
    texture2d<float, access::write> out [[texture(0)]],
    constant uint &seed [[buffer(0)]],
    uint2 gid [[thread_position_in_grid]])
{
    if (gid.x >= out.get_width() || gid.y >= out.get_height()) {
        return;
    }
    uchar r = uchar((gid.x * 3u + seed * 17u) & 0xffu);
    uchar g = uchar((gid.y * 5u + seed * 29u) & 0xffu);
    uchar b = uchar(((gid.x ^ gid.y) + seed * 43u) & 0xffu);
    uchar a = uchar((((gid.x + gid.y) + seed * 61u) | 1u) & 0xffu);
    out.write(float4(float(r)/255.0f, float(g)/255.0f, float(b)/255.0f, float(a)/255.0f), gid);
}

kernel void copy_buf_shader(
    const device uchar *src [[buffer(0)]],
    device uchar *dst [[buffer(1)]],
    constant uint &len [[buffer(2)]],
    uint tid [[thread_position_in_grid]])
{
    if (tid < len) {
        dst[tid] = src[tid];
    }
}

kernel void fill_buf_pattern(
    device uchar *dst [[buffer(0)]],
    constant uint &len [[buffer(1)]],
    constant uint &seed [[buffer(2)]],
    uint tid [[thread_position_in_grid]])
{
    if (tid < len) {
        uint x = (tid * 37u + (tid >> 7u) + seed * 131u) ^ (tid >> 13u);
        dst[tid] = uchar(x & 0xffu);
    }
}
"#;

/// RAII wrapper around a `mach_vm_remap(copy = false)` shared virtual alias.
struct VmAlias {
    addr: u64,
    size: u64,
    offset_in_page: usize,
}

impl VmAlias {
    fn create(src_ptr: *const u8, len: usize, page_size: usize) -> Result<Self, i32> {
        let raw_addr = src_ptr as usize;
        let page_base = raw_addr & !(page_size - 1);
        let offset_in_page = raw_addr - page_base;
        let map_size = align_up(offset_in_page + len, page_size) as u64;
        let mut dst_addr: u64 = 0;
        let mut cur_prot = 0;
        let mut max_prot = 0;
        // SAFETY: `page_base..page_base+map_size` is a live mapping owned by
        // the current process; `copy = 0` requests a shared alias of the
        // underlying VM object.
        let kr = unsafe {
            mach_vm_remap(
                mach_task_self(),
                &mut dst_addr,
                map_size,
                0,
                VM_FLAGS_ANYWHERE,
                mach_task_self(),
                page_base as u64,
                0,
                &mut cur_prot,
                &mut max_prot,
                VM_INHERIT_NONE,
            )
        };
        if kr != KERN_SUCCESS {
            return Err(kr);
        }
        Ok(Self {
            addr: dst_addr,
            size: map_size,
            offset_in_page,
        })
    }

    fn as_mut_ptr(&self) -> *mut u8 {
        (self.addr as usize + self.offset_in_page) as *mut u8
    }

    fn as_ptr(&self) -> *const u8 {
        self.as_mut_ptr().cast_const()
    }
}

impl Drop for VmAlias {
    fn drop(&mut self) {
        // SAFETY: `self.addr..self.addr+self.size` was mapped by `mach_vm_remap`.
        unsafe {
            let _ = mach_vm_deallocate(mach_task_self(), self.addr, self.size);
        }
    }
}

/// RAII wrapper around a page-aligned `mach_vm_allocate` region.
struct VmAlloc {
    addr: u64,
    size: u64,
}

impl VmAlloc {
    fn new(size: usize, page_size: usize) -> Result<Self, i32> {
        let alloc_size = align_up(size, page_size) as u64;
        let mut addr: u64 = 0;
        // SAFETY: Allocates fresh anonymous pages in our own task.
        let kr =
            unsafe { mach_vm_allocate(mach_task_self(), &mut addr, alloc_size, VM_FLAGS_ANYWHERE) };
        if kr != KERN_SUCCESS {
            return Err(kr);
        }
        Ok(Self {
            addr,
            size: alloc_size,
        })
    }

    fn as_mut_ptr(&self) -> *mut u8 {
        self.addr as *mut u8
    }
}

impl Drop for VmAlloc {
    fn drop(&mut self) {
        // SAFETY: `self.addr..self.addr+self.size` was allocated by `mach_vm_allocate`.
        unsafe {
            let _ = mach_vm_deallocate(mach_task_self(), self.addr, self.size);
        }
    }
}

fn host_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 16384 }
}

fn create_iosurface(
    width: usize,
    height: usize,
    bpe: usize,
    explicit_bpr: Option<usize>,
    pixel_format: Option<i32>,
) -> Option<CFRetained<IOSurfaceRef>> {
    let w_num = CFNumber::new_i32(width as i32);
    let h_num = CFNumber::new_i32(height as i32);
    let bpe_num = CFNumber::new_i32(bpe as i32);
    let bpr_num = explicit_bpr.map(|b| CFNumber::new_i32(b as i32));
    let alloc_num = explicit_bpr.map(|b| CFNumber::new_i32((b * height) as i32));
    let pf_num = pixel_format.map(CFNumber::new_i32);

    let mut keys: Vec<&CFString> = Vec::with_capacity(6);
    let mut vals: Vec<&CFType> = Vec::with_capacity(6);
    // SAFETY: External CFStringRef constants provided by IOSurface.framework.
    unsafe {
        keys.push(kIOSurfaceWidth);
        vals.push(w_num.as_ref());
        keys.push(kIOSurfaceHeight);
        vals.push(h_num.as_ref());
        keys.push(kIOSurfaceBytesPerElement);
        vals.push(bpe_num.as_ref());
        if let Some(ref bpr) = bpr_num {
            keys.push(kIOSurfaceBytesPerRow);
            vals.push(bpr.as_ref());
        }
        if let Some(ref alloc) = alloc_num {
            keys.push(kIOSurfaceAllocSize);
            vals.push(alloc.as_ref());
        }
        if let Some(ref pf) = pf_num {
            keys.push(kIOSurfacePixelFormat);
            vals.push(pf.as_ref());
        }
    }

    let dict = CFDictionary::<CFString, CFType>::from_slices(&keys, &vals);
    let props: &CFDictionary = dict.as_opaque();
    // SAFETY: `props` is a valid CFDictionary containing IOSurface keys.
    unsafe { IOSurfaceRef::new(props) }
}

struct Pipelines {
    sample_tex: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
    fill_tex: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
    copy_buf: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
    fill_buf: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
}

fn build_pipelines(device: &ProtocolObject<dyn MTLDevice>) -> Result<Pipelines, String> {
    let src_ns = NSString::from_str(SHADER_SOURCE);
    let lib = device
        .newLibraryWithSource_options_error(&src_ns, None)
        .map_err(|e| format!("Metal shader compilation failed: {e}"))?;

    let make =
        |name: &str| -> Result<Retained<ProtocolObject<dyn MTLComputePipelineState>>, String> {
            let fn_name = NSString::from_str(name);
            let func = lib
                .newFunctionWithName(&fn_name)
                .ok_or_else(|| format!("Metal kernel `{name}` not found"))?;
            device
                .newComputePipelineStateWithFunction_error(&func)
                .map_err(|e| format!("pipeline creation for `{name}` failed: {e}"))
        };

    Ok(Pipelines {
        sample_tex: make("sample_texture_to_buf")?,
        fill_tex: make("fill_texture_pattern")?,
        copy_buf: make("copy_buf_shader")?,
        fill_buf: make("fill_buf_pattern")?,
    })
}

fn wait_cmd(cmd: &ProtocolObject<dyn MTLCommandBuffer>, label: &str) -> Result<(), String> {
    cmd.commit();
    cmd.waitUntilCompleted();
    if cmd.status() != MTLCommandBufferStatus::Completed {
        return Err(format!("{label}: command buffer status {:?}", cmd.status()));
    }
    Ok(())
}

/// Q1: Tests aliasing an `IOSurface` base address (both unlocked and locked)
/// and verifying bidirectional CPU alias <-> Metal texture coherence.
fn run_q1_iosurface(
    device: &ProtocolObject<dyn MTLDevice>,
    queue: &ProtocolObject<dyn MTLCommandQueue>,
    pipes: &Pipelines,
    page_size: usize,
    checks: &mut Vec<CheckResult>,
    lock_notes: &mut Vec<String>,
) {
    for &(mode_name, lock_for_remap_and_cpu) in &[("unlocked", false), ("locked", true)] {
        let category = format!("Q1/IOSurface({mode_name})");
        let surface = match create_iosurface(
            TEX_WIDTH,
            TEX_HEIGHT,
            4,
            Some(TEX_BPR),
            Some(PIXEL_FORMAT_BGRA),
        ) {
            Some(s) => s,
            None => {
                checks.push(CheckResult {
                    id: format!("iosurface_{mode_name}_create"),
                    category,
                    passed: false,
                    detail: "IOSurfaceCreate returned null".into(),
                });
                continue;
            }
        };

        let bpr = surface.bytes_per_row();
        let alloc_size = surface.alloc_size();
        // Wrap the 'BGRA' IOSurface as a matching BGRA8Unorm MTLTexture (proven
        // on both Apple Silicon and Apple Paravirtual GPU in present-probe).
        // SAFETY: Valid descriptor parameters.
        let desc = unsafe {
            MTLTextureDescriptor::texture2DDescriptorWithPixelFormat_width_height_mipmapped(
                MTLPixelFormat::BGRA8Unorm,
                TEX_WIDTH,
                TEX_HEIGHT,
                false,
            )
        };
        desc.setUsage(MTLTextureUsage::ShaderRead | MTLTextureUsage::ShaderWrite);
        desc.setStorageMode(MTLStorageMode::Shared);
        let tex = match device.newTextureWithDescriptor_iosurface_plane(&desc, &surface, 0) {
            Some(t) => t,
            None => {
                checks.push(CheckResult {
                    id: format!("iosurface_{mode_name}_mtl_texture"),
                    category,
                    passed: false,
                    detail: "newTextureWithDescriptor:iosurface:plane: returned nil".into(),
                });
                continue;
            }
        };

        if lock_for_remap_and_cpu {
            // SAFETY: Matching unlock below.
            let kr = unsafe { surface.lock(IOSurfaceLockOptions::empty(), null_mut()) };
            if kr != 0 {
                checks.push(CheckResult {
                    id: format!("iosurface_{mode_name}_lock"),
                    category,
                    passed: false,
                    detail: format!("IOSurfaceLock failed with kr={kr}"),
                });
                continue;
            }
        }

        let base_ptr = surface.base_address().as_ptr().cast::<u8>();
        let alias = match VmAlias::create(base_ptr, alloc_size.max(TEX_BYTES), page_size) {
            Ok(a) => {
                checks.push(CheckResult {
                    id: format!("iosurface_{mode_name}_mach_vm_remap"),
                    category: category.clone(),
                    passed: true,
                    detail: format!(
                        "aliased base={base_ptr:p} -> {:p} (alloc_size={alloc_size}, bpr={bpr})",
                        a.as_ptr()
                    ),
                });
                a
            }
            Err(kr) => {
                if lock_for_remap_and_cpu {
                    // SAFETY: Matches lock above.
                    unsafe {
                        let _ = surface.unlock(IOSurfaceLockOptions::empty(), null_mut());
                    }
                }
                checks.push(CheckResult {
                    id: format!("iosurface_{mode_name}_mach_vm_remap"),
                    category,
                    passed: false,
                    detail: format!("mach_vm_remap failed with kern_return_t={kr}"),
                });
                continue;
            }
        };

        if lock_for_remap_and_cpu {
            // SAFETY: Matches lock above; unlock before GPU work.
            unsafe {
                let _ = surface.unlock(IOSurfaceLockOptions::empty(), null_mut());
            }
        }

        let Some(staging) =
            device.newBufferWithLength_options(TEX_BYTES, MTLResourceOptions::StorageModeShared)
        else {
            checks.push(CheckResult {
                id: format!("iosurface_{mode_name}_staging"),
                category,
                passed: false,
                detail: "failed to allocate staging MTLBuffer".into(),
            });
            continue;
        };

        // 1a. CPU write through alias -> GPU blit from MTLTexture -> staging buffer.
        let seed_blit: u8 = if lock_for_remap_and_cpu { 11 } else { 1 };
        if lock_for_remap_and_cpu {
            // SAFETY: Matched with unlock right after CPU write.
            unsafe {
                let _ = surface.lock(IOSurfaceLockOptions::empty(), null_mut());
            }
        }
        // SAFETY: `alias` maps at least `TEX_BYTES` writable bytes.
        let alias_slice = unsafe { std::slice::from_raw_parts_mut(alias.as_mut_ptr(), TEX_BYTES) };
        fill_pattern(alias_slice, seed_blit);
        if lock_for_remap_and_cpu {
            // SAFETY: Matches lock above.
            unsafe {
                let _ = surface.unlock(IOSurfaceLockOptions::empty(), null_mut());
            }
        }

        let blit_res = autoreleasepool(|_| -> Result<(), String> {
            let cmd = queue
                .commandBuffer()
                .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
            {
                let blit = cmd
                    .blitCommandEncoder()
                    .ok_or_else(|| "blitCommandEncoder returned nil".to_owned())?;
                // SAFETY: `tex` is 256x256 RGBA8 and `staging` has `TEX_BYTES` capacity.
                unsafe {
                    blit.copyFromTexture_sourceSlice_sourceLevel_sourceOrigin_sourceSize_toBuffer_destinationOffset_destinationBytesPerRow_destinationBytesPerImage(
                        &tex,
                        0,
                        0,
                        MTLOrigin { x: 0, y: 0, z: 0 },
                        MTLSize {
                            width: TEX_WIDTH,
                            height: TEX_HEIGHT,
                            depth: 1,
                        },
                        &staging,
                        0,
                        TEX_BPR,
                        TEX_BYTES,
                    );
                }
                blit.endEncoding();
            }
            wait_cmd(&cmd, "iosurface blit")?;
            // SAFETY: `staging` is StorageModeShared and command completed.
            let got = unsafe {
                std::slice::from_raw_parts(staging.contents().as_ptr().cast::<u8>(), TEX_BYTES)
            };
            verify_pattern(got, seed_blit).map_err(|(off, g, w)| {
                format!("byte mismatch at {off}: got 0x{g:02x}, want 0x{w:02x}")
            })
        });
        checks.push(CheckResult {
            id: format!("iosurface_{mode_name}_cpu_alias_to_gpu_blit"),
            category: category.clone(),
            passed: blit_res.is_ok(),
            detail: match blit_res {
                Ok(()) => format!("{TEX_BYTES} bytes matched byte-for-byte"),
                Err(e) => e,
            },
        });

        // 1b. CPU write through alias -> GPU compute shader texture read -> staging buffer.
        let seed_sample: u8 = if lock_for_remap_and_cpu { 12 } else { 2 };
        if lock_for_remap_and_cpu {
            // SAFETY: Matched with unlock right after CPU write.
            unsafe {
                let _ = surface.lock(IOSurfaceLockOptions::empty(), null_mut());
            }
        }
        // SAFETY: `alias` maps at least `TEX_BYTES` writable bytes.
        let alias_slice = unsafe { std::slice::from_raw_parts_mut(alias.as_mut_ptr(), TEX_BYTES) };
        fill_pattern(alias_slice, seed_sample);
        if lock_for_remap_and_cpu {
            // SAFETY: Matches lock above.
            unsafe {
                let _ = surface.unlock(IOSurfaceLockOptions::empty(), null_mut());
            }
        }

        let sample_res = autoreleasepool(|_| -> Result<(), String> {
            let cmd = queue
                .commandBuffer()
                .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
            {
                let enc = cmd
                    .computeCommandEncoder()
                    .ok_or_else(|| "computeCommandEncoder returned nil".to_owned())?;
                enc.setComputePipelineState(&pipes.sample_tex);
                let bpr_u32 = TEX_BPR as u32;
                // SAFETY: Shader bindings match `sample_texture_to_buf`.
                unsafe {
                    enc.setTexture_atIndex(Some(&tex), 0);
                    enc.setBuffer_offset_atIndex(Some(&staging), 0, 0);
                    enc.setBytes_length_atIndex(
                        NonNull::from(&bpr_u32).cast::<c_void>(),
                        std::mem::size_of::<u32>(),
                        1,
                    );
                }
                let tg = MTLSize {
                    width: 16,
                    height: 16,
                    depth: 1,
                };
                let groups = MTLSize {
                    width: TEX_WIDTH.div_ceil(16),
                    height: TEX_HEIGHT.div_ceil(16),
                    depth: 1,
                };
                enc.dispatchThreadgroups_threadsPerThreadgroup(groups, tg);
                enc.endEncoding();
            }
            wait_cmd(&cmd, "iosurface shader read")?;
            // SAFETY: `staging` is StorageModeShared and command completed.
            let got = unsafe {
                std::slice::from_raw_parts(staging.contents().as_ptr().cast::<u8>(), TEX_BYTES)
            };
            verify_pattern(got, seed_sample).map_err(|(off, g, w)| {
                format!("byte mismatch at {off}: got 0x{g:02x}, want 0x{w:02x}")
            })
        });
        checks.push(CheckResult {
            id: format!("iosurface_{mode_name}_cpu_alias_to_gpu_shader"),
            category: category.clone(),
            passed: sample_res.is_ok(),
            detail: match sample_res {
                Ok(()) => format!("{TEX_BYTES} bytes matched byte-for-byte via shader read"),
                Err(e) => e,
            },
        });

        // 1c. GPU write to MTLTexture -> CPU read through alias.
        let gpu_seed: u32 = if lock_for_remap_and_cpu { 23 } else { 3 };
        let gpu_write_res = autoreleasepool(|_| -> Result<(), String> {
            let cmd = queue
                .commandBuffer()
                .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
            {
                let enc = cmd
                    .computeCommandEncoder()
                    .ok_or_else(|| "computeCommandEncoder returned nil".to_owned())?;
                enc.setComputePipelineState(&pipes.fill_tex);
                // SAFETY: Shader bindings match `fill_texture_pattern`.
                unsafe {
                    enc.setTexture_atIndex(Some(&tex), 0);
                    enc.setBytes_length_atIndex(
                        NonNull::from(&gpu_seed).cast::<c_void>(),
                        std::mem::size_of::<u32>(),
                        0,
                    );
                }
                let tg = MTLSize {
                    width: 16,
                    height: 16,
                    depth: 1,
                };
                let groups = MTLSize {
                    width: TEX_WIDTH.div_ceil(16),
                    height: TEX_HEIGHT.div_ceil(16),
                    depth: 1,
                };
                enc.dispatchThreadgroups_threadsPerThreadgroup(groups, tg);
                enc.endEncoding();
            }
            wait_cmd(&cmd, "iosurface gpu write")
        });

        let gpu_to_cpu_res = gpu_write_res.and_then(|()| {
            if lock_for_remap_and_cpu {
                // SAFETY: Matched with unlock right after read.
                unsafe {
                    let _ = surface.lock(IOSurfaceLockOptions::ReadOnly, null_mut());
                }
            }
            // SAFETY: `alias` maps at least `bpr * TEX_HEIGHT` readable bytes.
            let got = unsafe { std::slice::from_raw_parts(alias.as_ptr(), bpr * TEX_HEIGHT) };
            let res = verify_gpu_texture(got, TEX_WIDTH, TEX_HEIGHT, bpr, gpu_seed).map_err(
                |(x, y, g, w)| format!("pixel mismatch at ({x}, {y}): got {g:?}, want {w:?}"),
            );
            if lock_for_remap_and_cpu {
                // SAFETY: Matches lock above.
                unsafe {
                    let _ = surface.unlock(IOSurfaceLockOptions::ReadOnly, null_mut());
                }
            }
            res
        });

        checks.push(CheckResult {
            id: format!("iosurface_{mode_name}_gpu_to_cpu_alias"),
            category,
            passed: gpu_to_cpu_res.is_ok(),
            detail: match gpu_to_cpu_res {
                Ok(()) => format!("{TEX_WIDTH}x{TEX_HEIGHT} pixels matched byte-for-byte"),
                Err(e) => e,
            },
        });
    }

    let unlocked_all_ok = checks
        .iter()
        .filter(|c| c.category == "Q1/IOSurface(unlocked)")
        .all(|c| c.passed);
    let locked_all_ok = checks
        .iter()
        .filter(|c| c.category == "Q1/IOSurface(locked)")
        .all(|c| c.passed);
    lock_notes.push(format!(
        "IOSurface unlocked alias path: {} (command buffer commit + waitUntilCompleted only, no IOSurfaceLock).",
        if unlocked_all_ok { "PASS" } else { "FAIL" }
    ));
    lock_notes.push(format!(
        "IOSurface locked alias path: {} (IOSurfaceLock/Unlock bracketing remap and CPU access + command buffer completion).",
        if locked_all_ok { "PASS" } else { "FAIL" }
    ));
}

/// Shared helper for Q2: verifies `mach_vm_remap` aliasing and bidirectional
/// CPU alias <-> GPU blit/shader coherence for any `StorageModeShared`
/// `MTLBuffer`.
#[allow(clippy::too_many_arguments)]
fn verify_mtl_buffer_backing(
    device: &ProtocolObject<dyn MTLDevice>,
    queue: &ProtocolObject<dyn MTLCommandQueue>,
    pipes: &Pipelines,
    page_size: usize,
    category: &str,
    prefix: &str,
    backing_ptr: *const u8,
    len: usize,
    buf: &ProtocolObject<dyn MTLBuffer>,
    checks: &mut Vec<CheckResult>,
) {
    let alias = match VmAlias::create(backing_ptr, len, page_size) {
        Ok(a) => {
            checks.push(CheckResult {
                id: format!("{prefix}_mach_vm_remap"),
                category: category.to_owned(),
                passed: true,
                detail: format!(
                    "aliased base={backing_ptr:p} -> {:p} ({len} bytes)",
                    a.as_ptr()
                ),
            });
            a
        }
        Err(kr) => {
            checks.push(CheckResult {
                id: format!("{prefix}_mach_vm_remap"),
                category: category.to_owned(),
                passed: false,
                detail: format!("mach_vm_remap failed with kern_return_t={kr}"),
            });
            return;
        }
    };

    let Some(staging) =
        device.newBufferWithLength_options(len, MTLResourceOptions::StorageModeShared)
    else {
        checks.push(CheckResult {
            id: format!("{prefix}_staging"),
            category: category.to_owned(),
            passed: false,
            detail: "failed to allocate staging MTLBuffer".into(),
        });
        return;
    };

    // 1. CPU alias write -> GPU blit copy -> staging buffer.
    let seed_blit: u8 = 31;
    // SAFETY: `alias` maps `len` writable bytes.
    let alias_mut = unsafe { std::slice::from_raw_parts_mut(alias.as_mut_ptr(), len) };
    fill_pattern(alias_mut, seed_blit);

    let blit_res = autoreleasepool(|_| -> Result<(), String> {
        let cmd = queue
            .commandBuffer()
            .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
        {
            let blit = cmd
                .blitCommandEncoder()
                .ok_or_else(|| "blitCommandEncoder returned nil".to_owned())?;
            // SAFETY: Both buffers are `len` bytes.
            unsafe {
                blit.copyFromBuffer_sourceOffset_toBuffer_destinationOffset_size(
                    buf, 0, &staging, 0, len,
                );
            }
            blit.endEncoding();
        }
        wait_cmd(&cmd, "buffer blit")?;
        // SAFETY: `staging` is StorageModeShared and command completed.
        let got =
            unsafe { std::slice::from_raw_parts(staging.contents().as_ptr().cast::<u8>(), len) };
        verify_pattern(got, seed_blit)
            .map_err(|(off, g, w)| format!("byte mismatch at {off}: got 0x{g:02x}, want 0x{w:02x}"))
    });
    checks.push(CheckResult {
        id: format!("{prefix}_cpu_alias_to_gpu_blit"),
        category: category.to_owned(),
        passed: blit_res.is_ok(),
        detail: match blit_res {
            Ok(()) => format!("{len} bytes matched byte-for-byte"),
            Err(e) => e,
        },
    });

    // 2. CPU alias write -> GPU shader read -> staging buffer.
    let seed_shader: u8 = 32;
    // SAFETY: `alias` maps `len` writable bytes.
    let alias_mut = unsafe { std::slice::from_raw_parts_mut(alias.as_mut_ptr(), len) };
    fill_pattern(alias_mut, seed_shader);

    let shader_res = autoreleasepool(|_| -> Result<(), String> {
        let cmd = queue
            .commandBuffer()
            .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
        {
            let enc = cmd
                .computeCommandEncoder()
                .ok_or_else(|| "computeCommandEncoder returned nil".to_owned())?;
            enc.setComputePipelineState(&pipes.copy_buf);
            let len_u32 = len as u32;
            // SAFETY: Bindings match `copy_buf_shader`.
            unsafe {
                enc.setBuffer_offset_atIndex(Some(buf), 0, 0);
                enc.setBuffer_offset_atIndex(Some(&staging), 0, 1);
                enc.setBytes_length_atIndex(
                    NonNull::from(&len_u32).cast::<c_void>(),
                    std::mem::size_of::<u32>(),
                    2,
                );
            }
            let tg = MTLSize {
                width: 256,
                height: 1,
                depth: 1,
            };
            let groups = MTLSize {
                width: len.div_ceil(256),
                height: 1,
                depth: 1,
            };
            enc.dispatchThreadgroups_threadsPerThreadgroup(groups, tg);
            enc.endEncoding();
        }
        wait_cmd(&cmd, "buffer shader copy")?;
        // SAFETY: `staging` is StorageModeShared and command completed.
        let got =
            unsafe { std::slice::from_raw_parts(staging.contents().as_ptr().cast::<u8>(), len) };
        verify_pattern(got, seed_shader)
            .map_err(|(off, g, w)| format!("byte mismatch at {off}: got 0x{g:02x}, want 0x{w:02x}"))
    });
    checks.push(CheckResult {
        id: format!("{prefix}_cpu_alias_to_gpu_shader"),
        category: category.to_owned(),
        passed: shader_res.is_ok(),
        detail: match shader_res {
            Ok(()) => format!("{len} bytes matched byte-for-byte via shader read"),
            Err(e) => e,
        },
    });

    // 3. GPU shader write into `buf` -> CPU read through alias.
    let gpu_seed: u8 = 33;
    let gpu_to_cpu_res = autoreleasepool(|_| -> Result<(), String> {
        let cmd = queue
            .commandBuffer()
            .ok_or_else(|| "commandBuffer returned nil".to_owned())?;
        {
            let enc = cmd
                .computeCommandEncoder()
                .ok_or_else(|| "computeCommandEncoder returned nil".to_owned())?;
            enc.setComputePipelineState(&pipes.fill_buf);
            let len_u32 = len as u32;
            let seed_u32 = u32::from(gpu_seed);
            // SAFETY: Bindings match `fill_buf_pattern`.
            unsafe {
                enc.setBuffer_offset_atIndex(Some(buf), 0, 0);
                enc.setBytes_length_atIndex(
                    NonNull::from(&len_u32).cast::<c_void>(),
                    std::mem::size_of::<u32>(),
                    1,
                );
                enc.setBytes_length_atIndex(
                    NonNull::from(&seed_u32).cast::<c_void>(),
                    std::mem::size_of::<u32>(),
                    2,
                );
            }
            let tg = MTLSize {
                width: 256,
                height: 1,
                depth: 1,
            };
            let groups = MTLSize {
                width: len.div_ceil(256),
                height: 1,
                depth: 1,
            };
            enc.dispatchThreadgroups_threadsPerThreadgroup(groups, tg);
            enc.endEncoding();
        }
        wait_cmd(&cmd, "buffer gpu fill")?;
        // SAFETY: `alias` maps `len` readable bytes and GPU work completed.
        let got = unsafe { std::slice::from_raw_parts(alias.as_ptr(), len) };
        verify_pattern(got, gpu_seed)
            .map_err(|(off, g, w)| format!("byte mismatch at {off}: got 0x{g:02x}, want 0x{w:02x}"))
    });
    checks.push(CheckResult {
        id: format!("{prefix}_gpu_to_cpu_alias"),
        category: category.to_owned(),
        passed: gpu_to_cpu_res.is_ok(),
        detail: match gpu_to_cpu_res {
            Ok(()) => format!("{len} bytes matched byte-for-byte"),
            Err(e) => e,
        },
    });
}

/// Q2: Tests `newBufferWithBytesNoCopy` over 16 KiB-aligned `mach_vm_allocate`,
/// `StorageModeShared` `MTLBuffer.contents`, and `MTLHeap` buffer `contents`.
fn run_q2_metal_buffers(
    device: &ProtocolObject<dyn MTLDevice>,
    queue: &ProtocolObject<dyn MTLCommandQueue>,
    pipes: &Pipelines,
    page_size: usize,
    checks: &mut Vec<CheckResult>,
) {
    // 2a. `newBufferWithBytesNoCopy` over 16 KiB-aligned `mach_vm_allocate` memory.
    match VmAlloc::new(BUF_BYTES, page_size) {
        Ok(alloc) => {
            let ptr = NonNull::new(alloc.as_mut_ptr().cast::<c_void>())
                .expect("mach_vm_allocate returned non-null");
            // SAFETY: `alloc` is page-aligned, `BUF_BYTES` bytes long, and
            // outlives `buf` within this block.
            let maybe_buf = unsafe {
                device.newBufferWithBytesNoCopy_length_options_deallocator(
                    ptr,
                    BUF_BYTES,
                    MTLResourceOptions::StorageModeShared,
                    None,
                )
            };
            if let Some(buf) = maybe_buf {
                verify_mtl_buffer_backing(
                    device,
                    queue,
                    pipes,
                    page_size,
                    "Q2/NoCopy",
                    "nocopy",
                    alloc.as_mut_ptr().cast_const(),
                    BUF_BYTES,
                    &buf,
                    checks,
                );
                // Drop `buf` explicitly before `alloc` is deallocated.
                drop(buf);
            } else {
                checks.push(CheckResult {
                    id: "nocopy_create".into(),
                    category: "Q2/NoCopy".into(),
                    passed: false,
                    detail: "newBufferWithBytesNoCopy returned nil".into(),
                });
            }
        }
        Err(kr) => {
            checks.push(CheckResult {
                id: "nocopy_vm_allocate".into(),
                category: "Q2/NoCopy".into(),
                passed: false,
                detail: format!("mach_vm_allocate failed with kr={kr}"),
            });
        }
    }

    // 2b. `MTLDevice::newBufferWithLength` (`StorageModeShared`) `contents`.
    if let Some(shared_buf) =
        device.newBufferWithLength_options(BUF_BYTES, MTLResourceOptions::StorageModeShared)
    {
        let ptr = shared_buf.contents().as_ptr().cast::<u8>().cast_const();
        verify_mtl_buffer_backing(
            device,
            queue,
            pipes,
            page_size,
            "Q2/SharedBuffer",
            "shared_buf",
            ptr,
            BUF_BYTES,
            &shared_buf,
            checks,
        );
    } else {
        checks.push(CheckResult {
            id: "shared_buf_create".into(),
            category: "Q2/SharedBuffer".into(),
            passed: false,
            detail: "newBufferWithLength(StorageModeShared) returned nil".into(),
        });
    }

    // 2c. `MTLHeap` (`StorageModeShared`) buffer `contents`.
    let heap_desc = MTLHeapDescriptor::new();
    heap_desc.setSize(1024 * 1024);
    heap_desc.setStorageMode(MTLStorageMode::Shared);
    heap_desc.setCpuCacheMode(MTLCPUCacheMode::DefaultCache);
    if let Some(heap) = device.newHeapWithDescriptor(&heap_desc) {
        if let Some(heap_buf) =
            heap.newBufferWithLength_options(BUF_BYTES, MTLResourceOptions::StorageModeShared)
        {
            let ptr = heap_buf.contents().as_ptr().cast::<u8>().cast_const();
            verify_mtl_buffer_backing(
                device,
                queue,
                pipes,
                page_size,
                "Q2/MTLHeap",
                "mtlheap",
                ptr,
                BUF_BYTES,
                &heap_buf,
                checks,
            );
        } else {
            checks.push(CheckResult {
                id: "mtlheap_buf_create".into(),
                category: "Q2/MTLHeap".into(),
                passed: false,
                detail: "MTLHeap.newBufferWithLength returned nil".into(),
            });
        }
    } else {
        checks.push(CheckResult {
            id: "mtlheap_create".into(),
            category: "Q2/MTLHeap".into(),
            passed: false,
            detail: "MTLDevice.newHeapWithDescriptor returned nil".into(),
        });
    }
}

/// Q3: Compares `IOSurfaceGetBytesPerRow` vs minigbm linear strides for
/// `R8G8B8A8` and `R5G6B5` across widths `1..=4096`.
fn run_q3_strides() -> Vec<StrideComparisonSummary> {
    let mut results = Vec::new();
    let sample_override_widths = [1usize, 3, 7, 13, 16, 17, 32, 33, 100, 1080, 1920, 4096];

    for &(format, pixel_fmt) in &[
        (PixelFormatKind::R8G8B8A8, Some(PIXEL_FORMAT_BGRA)),
        (PixelFormatKind::R5G6B5, None),
    ] {
        let bpe = format.bytes_per_pixel();
        let mut observed = Vec::with_capacity(4096);
        for width in 1..=4096 {
            if let Some(surf) = create_iosurface(width, 1, bpe, None, pixel_fmt) {
                observed.push((width, surf.bytes_per_row()));
            }
        }

        let mut accepted = 0usize;
        for &w in &sample_override_widths {
            let want = format.minigbm_stride(w);
            if let Some(surf) = create_iosurface(w, 1, bpe, Some(want), pixel_fmt)
                && surf.bytes_per_row() == want
            {
                accepted += 1;
            }
        }

        results.push(summarize_strides(
            format,
            &observed,
            sample_override_widths.len(),
            accepted,
        ));
    }

    results
}

/// Q4: Benchmarks 256 sequential create + alias + free cycles of `1080x2400`
/// RGBA `IOSurface`s, and compares CPU `memcpy` throughput through the alias vs
/// the original mapping.
fn run_q4_benchmark(page_size: usize) -> Option<BenchmarkReport> {
    let bpr = PixelFormatKind::R8G8B8A8.minigbm_stride(BENCH_WIDTH);
    let surface_bytes = bpr * BENCH_HEIGHT;
    let mut samples_us = Vec::with_capacity(BENCH_COUNT);
    let mut succeeded = 0usize;

    let t_total = Instant::now();
    for _ in 0..BENCH_COUNT {
        let t0 = Instant::now();
        if let Some(surf) = create_iosurface(
            BENCH_WIDTH,
            BENCH_HEIGHT,
            4,
            Some(bpr),
            Some(PIXEL_FORMAT_BGRA),
        ) {
            let base = surf.base_address().as_ptr().cast::<u8>();
            let len = surf.alloc_size().max(surface_bytes);
            if let Ok(alias) = VmAlias::create(base, len, page_size) {
                drop(alias);
                drop(surf);
                samples_us.push(t0.elapsed().as_secs_f64() * 1e6);
                succeeded += 1;
            }
        }
    }
    let total_lifecycle_ms = t_total.elapsed().as_secs_f64() * 1e3;

    // Measure memcpy throughput on one 1080x2400 surface and its alias.
    let surf = create_iosurface(
        BENCH_WIDTH,
        BENCH_HEIGHT,
        4,
        Some(bpr),
        Some(PIXEL_FORMAT_BGRA),
    )?;
    let orig_ptr = surf.base_address().as_ptr().cast::<u8>();
    let alloc_len = surf.alloc_size().max(surface_bytes);
    let alias = VmAlias::create(orig_ptr, alloc_len, page_size).ok()?;

    let mut host_src = vec![0x5au8; surface_bytes];
    fill_pattern(&mut host_src, 99);
    let mut host_dst = vec![0u8; surface_bytes];

    // Touch pages before timing so faults don't skew steady-state throughput.
    // SAFETY: `orig_ptr` and `alias` map `surface_bytes` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(host_src.as_ptr(), orig_ptr, surface_bytes);
        std::ptr::copy_nonoverlapping(alias.as_ptr(), host_dst.as_mut_ptr(), surface_bytes);
    }

    let gib_total = (surface_bytes as f64 * MEMCPY_ITERS as f64) / (1024.0 * 1024.0 * 1024.0);

    let t = Instant::now();
    for _ in 0..MEMCPY_ITERS {
        // SAFETY: Non-overlapping `surface_bytes` buffers.
        unsafe {
            std::ptr::copy_nonoverlapping(host_src.as_ptr(), orig_ptr, surface_bytes);
        }
        std::hint::black_box(orig_ptr);
    }
    let orig_write_gib_s = gib_total / t.elapsed().as_secs_f64().max(1e-9);

    let t = Instant::now();
    for _ in 0..MEMCPY_ITERS {
        // SAFETY: Non-overlapping `surface_bytes` buffers.
        unsafe {
            std::ptr::copy_nonoverlapping(host_src.as_ptr(), alias.as_mut_ptr(), surface_bytes);
        }
        std::hint::black_box(alias.as_ptr());
    }
    let alias_write_gib_s = gib_total / t.elapsed().as_secs_f64().max(1e-9);

    let t = Instant::now();
    for _ in 0..MEMCPY_ITERS {
        // SAFETY: Non-overlapping `surface_bytes` buffers.
        unsafe {
            std::ptr::copy_nonoverlapping(orig_ptr, host_dst.as_mut_ptr(), surface_bytes);
        }
        std::hint::black_box(host_dst.as_ptr());
    }
    let orig_read_gib_s = gib_total / t.elapsed().as_secs_f64().max(1e-9);

    let t = Instant::now();
    for _ in 0..MEMCPY_ITERS {
        // SAFETY: Non-overlapping `surface_bytes` buffers.
        unsafe {
            std::ptr::copy_nonoverlapping(alias.as_ptr(), host_dst.as_mut_ptr(), surface_bytes);
        }
        std::hint::black_box(host_dst.as_ptr());
    }
    let alias_read_gib_s = gib_total / t.elapsed().as_secs_f64().max(1e-9);

    Some(BenchmarkReport {
        surface_count: BENCH_COUNT,
        surface_width: BENCH_WIDTH,
        surface_height: BENCH_HEIGHT,
        surface_bytes,
        surfaces_succeeded: succeeded,
        total_lifecycle_ms,
        median_lifecycle_us: percentile_us(&samples_us, 0.5),
        p95_lifecycle_us: percentile_us(&samples_us, 0.95),
        memcpy_iterations: MEMCPY_ITERS,
        memcpy_bytes_per_iter: surface_bytes,
        orig_write_gib_s,
        alias_write_gib_s,
        orig_read_gib_s,
        alias_read_gib_s,
    })
}

/// Runs all four blob-memory probe questions on macOS.
pub fn run() -> Result<BlobProbeReport, String> {
    let device = MTLCreateSystemDefaultDevice()
        .ok_or_else(|| "MTLCreateSystemDefaultDevice returned nil".to_owned())?;
    let queue = device
        .newCommandQueue()
        .ok_or_else(|| "MTLDevice.newCommandQueue returned nil".to_owned())?;
    let pipes = build_pipelines(&device)?;
    let page_size = host_page_size();

    let mut checks = Vec::new();
    let mut lock_notes = Vec::new();

    run_q1_iosurface(
        &device,
        &queue,
        &pipes,
        page_size,
        &mut checks,
        &mut lock_notes,
    );
    run_q2_metal_buffers(&device, &queue, &pipes, page_size, &mut checks);
    let stride_comparisons = run_q3_strides();
    let benchmark = run_q4_benchmark(page_size);

    Ok(BlobProbeReport {
        device_name: device.name().to_string(),
        has_unified_memory: device.hasUnifiedMemory(),
        page_size,
        checks,
        lock_notes,
        stride_comparisons,
        benchmark,
    })
}
