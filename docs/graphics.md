# Graphics

The design for [M6](roadmap.md): how GLES, Vulkan, buffers and the screen of
the [AOSP build](system-image.md#the-aosp-build) reach Metal. Nothing here is
implemented yet.

## What the image expects

The build is Cuttlefish. Its vendor partition carries several graphics
stacks and picks one at boot from bootconfig: `init_graphics.vendor.rc`
copies `ro.boot.hardware.{egl,vulkan,gralloc,hwcomposer,…}` into
`ro.hardware.*`. Cuttlefish's host launcher sets those values; under Anzu the
`init` stand-in sets them.

| Part | In build 17174557 |
| --- | --- |
| EGL and GLES | `vendor/lib64/egl/lib*_emulation.so` (gfxstream's GLES encoder) and `system/lib64/lib*_angle.so` (ANGLE on Vulkan) |
| Vulkan | vendor APEX `com.google.cf.vulkan`: `vulkan.ranchu.so` (gfxstream's Vulkan encoder, from Mesa) and `vulkan.pastel.so` (SwiftShader) |
| gralloc | vendor APEX `com.google.cf.gralloc`: minigbm's allocator service (AIDL V3) and `mapper.minigbm`, over the virtio-gpu DRM driver and dma-buf heaps |
| composer | vendor APEXes for the ranchu hwc3 and for drm_hwcomposer; Cuttlefish picks ranchu unless the mode is `drm_virgl` |

The launcher's modes (`device/google/cuttlefish` at the build's revision)
map onto those properties:

| `--gpu_mode` | `egl` | `vulkan` | Host side |
| --- | --- | --- | --- |
| `gfxstream` | `emulation` | `ranchu` | gfxstream: GLES and Vulkan decoders, context types `gfxstream-gles`, `gfxstream-vulkan`, `gfxstream-composer` |
| `gfxstream_guest_angle` | `angle` | `ranchu` | gfxstream: Vulkan decoder only, context types `gfxstream-vulkan`, `gfxstream-composer`; HWUI uses SkiaVk |
| `guest_swiftshader` | `angle` | `pastel` | a 2D scanout only; everything renders on the CPU in the guest |
| `drm_virgl` | `mesa` | none | virglrenderer on desktop GL |

Every mode uses `gralloc=minigbm`, so buffers are virtio-gpu resources and
dma-bufs. gfxstream modes set `gltransport=virtio-gpu-asg`: the encoders
write into an address-space-graphics ring that lives in a virtio-gpu blob
resource.

The guest libraries know three transports. **virtio-gpu** is the DRM render
node, the one Cuttlefish uses. **Goldfish** (`/dev/goldfish_address_space`,
`/dev/goldfish_sync`, and the pipe, whose node the code now names
`goldfish_pipe_dprctd`) is the emulator's. **Kumquat**, chosen when the
`VIRTGPU_KUMQUAT` environment variable is set, sends the same virtio-gpu
requests over a Unix socket (`/tmp/kumquat-gpu-<n>`) to rutabaga's
user-space server, with no kernel involved.

With minigbm, the ranchu composer uses its host composer: it sends the layer
list to the host (`rcCompose…WithoutPost` over renderControl), which
composes into the client-target buffer, and then shows that buffer with a
KMS atomic commit on `/dev/dri/card0`.

## What the runtime emulates

The recommended path keeps the image's vendor partition and serves the
virtio-gpu kernel interface:

- **Device nodes.** `/dev/dri/renderD128` and `/dev/dri/card0` (major 226),
  `/dev/dma_heap/system`, and the sysfs entries libdrm reads under
  `/sys/dev/char/226:*`. `DRM_IOCTL_VERSION` reports `virtio_gpu`, which is
  how minigbm picks its backend.
- **virtio-gpu ioctls.** `GETPARAM` (blob resources, context init, host
  visible memory, capset query fix, supported capsets), `GET_CAPS`,
  `CONTEXT_INIT` with a context type, `RESOURCE_CREATE`,
  `RESOURCE_CREATE_BLOB`, `RESOURCE_INFO`, `MAP`, `EXECBUFFER` (with an out
  fence), `WAIT`, `TRANSFER_TO_HOST` and `TRANSFER_FROM_HOST`; the generic
  `GEM_CLOSE`, `PRIME_HANDLE_TO_FD`, `PRIME_FD_TO_HANDLE`, `GET_CAP`, and the
  dumb-buffer calls minigbm uses for scanout-only buffers.
- **KMS, minimal.** One connector, CRTC and primary plane: the resource,
  connector, plane and property queries, `ADDFB2`/`RMFB`, property blobs,
  `ATOMIC` commits with `OUT_FENCE_PTR`, and page-flip events read from the
  card fd.
- **dma-buf.** An fd type for an exported resource: `mmap` for CPU access,
  and passing over binder and Unix sockets, since BufferQueue moves buffers
  between processes that way.
- **sync_file.** An fd type for fences, signalled from the renderer:
  `poll`, `SYNC_IOC_MERGE`, `SYNC_IOC_FILE_INFO`, also passed over binder.

`MAP` followed by `mmap` of the render node returns the renderer's own
pointer to a host-visible blob, because guest addresses are host addresses.
Where a VMM copies or remaps guest physical pages, Anzu hands out the
mapping itself, and the encoder ring is shared the same way.

## The recommended path

```
guest: ANGLE (system) ─ gfxstream Vulkan encoder ─┐   ranchu hwc3 ─ renderControl ─┐
       minigbm ─ virtio-gpu ioctls ───────────────┤                  KMS commit ───┤
                                                  ▼                                ▼
runtime: DRM fd types ─ rutabaga_gfx (contexts, resources, fences) ─ KMS stand-in
                                                  ▼                                ▼
host:    gfxstream stream_renderer: Vulkan decoder, compositor ─ MoltenVK (later KosmicKrisp) ─ Metal
                                                                  ColorBuffer → MTLTexture/IOSurface → CAMetalLayer
```

1. **Mode.** `gfxstream_guest_angle`: GLES runs in the guest through the
   image's ANGLE on gfxstream's Vulkan, and HWUI uses SkiaVk. The host then
   needs no GL stack at all, only gfxstream's Vulkan decoder and its Vulkan
   compositor.
2. **Transport.** The runtime's DRM fd types forward each ioctl to
   [rutabaga_gfx](https://github.com/magma-gpu/rutabaga_gfx), the Rust crate
   crosvm uses for the same job, which drives gfxstream through its
   `stream_renderer_*` C API. The runtime keeps the guest-facing side: handles
   per process, fd lifetimes, mappings.
3. **Vulkan to Metal.** gfxstream's host Vulkan already selects MoltenVK or
   KosmicKrisp on Apple (`ANDROID_EMU_VK_ICD`) and exports images as Metal
   objects. MoltenVK first; KosmicKrisp where Metal 4 is available.
4. **Display.** A KMS commit names a framebuffer, hence a resource, hence
   gfxstream's ColorBuffer. Its image, exported as an IOSurface-backed
   `MTLTexture`, goes to the shell app's `CAMetalLayer` without a copy.
   `CADisplayLink` drives page-flip events and present fences.
5. **One renderer.** All guest processes share one host process, so one
   renderer serves them; on iOS no buffer crosses a process boundary.

**Fallback: `gfxstream` mode.** If gfxstream's Vulkan path on MoltenVK
falls short on a device, switch the properties to `egl=emulation` and add
gfxstream's GLES decoder, with ANGLE's Metal backend as the host GLES. This
is what VirtualAndroid-iOS runs, verified in the iOS Simulator. The
transport is the same; only the host build grows, and ANGLE's Metal backend
stops at GLES 3.0.

Rejected:

- **Kumquat.** Only gfxstream's libraries speak it; minigbm and the composer
  call the DRM ioctls directly. It needs an environment variable in every
  process, and a socket adds copies that a shared address space avoids.
- **A goldfish vendor.** It needs a vendor partition built from
  `device/generic/goldfish`, since the image has no goldfish gralloc. The
  pipe, sync and address-space devices are no smaller than the DRM surface
  above, and the guest code marks the pipe deprecated.
- **`guest_swiftshader`.** SwiftShader generates machine code at run time:
  impossible on iOS, and untranslated code on macOS.
- **`drm_virgl`.** It needs virglrenderer on desktop GL and has no Vulkan.
- **Anzu's own graphics HALs** (a gralloc over IOSurface, a composer over
  `CAMetalLayer`) wait for Anzu's own image build ([M7](roadmap.md)); they
  are part of the direct driver below.

## Reuse and licences

| Component | Licence | Use |
| --- | --- | --- |
| gfxstream host (`hardware/google/gfxstream`, also on GitHub) | Apache-2.0 | **reuse**, built for macOS, iOS and the Simulator: `stream_renderer` with the Vulkan decoder and compositor. |
| rutabaga_gfx | BSD-3-Clause | **reuse** as a Rust dependency of the runtime, gfxstream feature only. |
| MoltenVK | Apache-2.0 | **reuse**; MoltenVK 1.4.2 reports Vulkan 1.4. |
| KosmicKrisp (Mesa) | MIT | **reuse** later: Metal 4 only; upstream Mesa builds it for macOS only. |
| ANGLE | BSD-3-Clause | the image's guest copy; a host copy (Metal backend) only for the fallback. |
| VirtualAndroid-iOS `gfx` | Apache-2.0 | **borrow**: build scripts for gfxstream, ANGLE and MoltenVK on iOS and the Simulator, its gfxstream patches (iOS EGL, sync) and its IOSurface present path. Its `integration/ranchu_gfx.*` (GPL-2.0-or-later) is QEMU glue and is not needed. |
| minigbm, libdrm, gfxstream guest, ranchu hwc3 | BSD-3-Clause, MIT, Apache-2.0 | stay in the image, unmodified. |

All are compatible with GPL-3.0-or-later; none is GPL-2.0-only.

## Apple platforms

- **No CPU JIT on a device.** SwiftShader, llvmpipe and lavapipe are out.
  Metal's own compilation of shader source is allowed: MoltenVK and
  KosmicKrisp both translate SPIR-V to Metal shaders at run time.
- **iOS devices.** MoltenVK runs on A-series GPUs. KosmicKrisp needs Metal 4,
  which Apple supports from iOS 26 on A14 (iPhone 12) and later, and picks
  only a device in `MTLGPUFamilyMetal4`. Upstream Mesa (main, December 2026)
  states that iOS is not supported yet, though the design targets A14 and
  later. The only iOS change is an open merge request, idle since January
  2026, that puts two macOS-only calls (`MTLDevice.peerGroupID`/`peerIndex`
  and `CAMetalLayer.displaySyncEnabled`) behind `TARGET_OS_OSX`. An A-series
  GPU is already in its test matrix through the A18 Pro Mac.
- **Simulator.** Metal works there, and MoltenVK and gfxstream have run in it
  (VirtualAndroid-iOS). KosmicKrisp does not.
- **Vulkan level.** The image's Vulkan APEX declares Vulkan 1.3; the host
  driver has to expose what gfxstream passes through.

## Testing

GitHub's macOS runners (`macos-15`, `macos-26`) expose an `Apple Paravirtual
device`: GPU family `mac2` only (no `apple7`+, no Metal 3 or 4), runtime
shader compilation, compute, and IOSurface-backed textures work, and MoltenVK
creates a Vulkan 1.4 device. CI can therefore run the transport, gfxstream on
MoltenVK and the IOSurface present path, checking frames by readback.
KosmicKrisp needs Metal 4 and runs only on the owner's Mac. On Linux CI,
gfxstream's host builds against lavapipe, so the runtime's DRM layer and
rutabaga can be tested host-neutrally.

### Host gfxstream build (macOS)

The `gfx/` directory builds the pinned upstream `gfxstream` host renderer
(`libgfxstream_backend.dylib`, Vulkan decoder only, no host GLES) against
pinned `aemu` and `MoltenVK` releases for arm64 macOS without vendoring any
upstream source into this repository:

- `gfx/sources.json` pins the `gfxstream` and `aemu` Git revisions and the
  `MoltenVK` release archive and SHA-256; `gfx/patches/gfxstream.patch` carries
  the minimal macOS/MoltenVK Meson adjustments.
- `gfx/fetch.py` fetches and verifies the pinned inputs into `work/gfx-src`.
- `gfx/build.sh` builds `aemu`, `libgfxstream_backend.dylib`, and the headless
  smoke test `gfx/smoke/smoke.c` (which loads the dylib via `dlopen`,
  initialises `stream_renderer_init` in `gfxstream_guest_angle` mode, checks
  the Vulkan capset and context lifecycle, and prints the MoltenVK physical
  device).
- `.github/workflows/gfx.yml` runs the build and smoke test on macOS CI and
  uploads `libgfxstream_backend.dylib`, `libMoltenVK.dylib`, headers, and
  Apache-2.0 licence notices as the `gfxstream-macos-arm64` artifact.

## Direct GPU driver (later)

Load Mesa's KosmicKrisp in the guest as Android's own Vulkan driver, built as
a bionic library, with its Metal calls bridged to the host the way system
calls are. GLES goes through the image's ANGLE on it. gfxstream's
serialization, decoder threads and handle boxing disappear.

Why it looks feasible: KosmicKrisp keeps every Metal call behind a C bridge
(`src/kosmickrisp/bridge`, 15 Objective-C files, 187 functions). Every Metal
object crosses it as an opaque pointer (`typedef void mtl_device`), and
non-Apple builds link a stub `.c` file in place of each one. Replacing those
stubs with calls into the runtime gives a driver whose code is ordinary
translated guest code. Because guest pointers are host pointers, Metal objects
and `MTLBuffer` contents need no marshalling, and
`VK_EXT_external_memory_host` already lets it wrap existing memory. Shaders
are compiled from Metal source by `MTL4Compiler` at run time, which iOS
allows without a CPU JIT.

Open questions:

- **Host calls.** A call from translated code into a host function, alongside
  the `svc` rewriting, with the [thread pointer](thread-pointer.md) saved and
  restored at the boundary.
- **Host callbacks.** One bridge type, the Metal 4 feedback handler, calls
  back from the host into the driver.
- **Android WSI.** KosmicKrisp has no Android code: no
  `VK_ANDROID_native_buffer`, no AHardwareBuffer import or export, and its
  only external memory types are `MTLHeap` and host allocations. Mesa's
  common Android code covers part.
- **Buffers and the screen.** gralloc has to hand out IOSurface-backed
  buffers and the composer has to present to `CAMetalLayer`: Anzu's own
  vendor HALs, hence Anzu's own image.
- **Fences.** `sync_file` backed by `MTLSharedEvent`.
- **Reach.** Metal 4 only, so it complements gfxstream rather than replacing
  it. It has no CI coverage, and its iOS port is still to come.
- **Build.** Mesa's Android build with KosmicKrisp enabled; LLVM and libclc
  are needed at build time only.
