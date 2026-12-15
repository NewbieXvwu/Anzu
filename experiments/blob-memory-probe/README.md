<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# blob-memory-probe

Standalone Darwin experiment (`#266`) measuring how host-visible blob memory
(`VIRTGPU_MAP`, dumb buffers, dma-buf `mmap`) can be backed by Metal /
IOSurface while aliased to a second guest-chosen address via `mach_vm_remap`
(`docs/gc.md`, `docs/graphics.md`).

## Questions measured

1. **IOSurface + `mach_vm_remap` + `MTLTexture`**: whether an `IOSurface` base
   address (locked and unlocked) can be aliased with `mach_vm_remap(copy = false)`,
   whether CPU writes through the alias are visible to Metal blit and texture
   reads byte-for-byte, and whether GPU writes to the `MTLTexture` are visible
   through the alias byte-for-byte (with and without `IOSurfaceLock`).
2. **`MTLBuffer` + `mach_vm_remap`**: the same bidirectional verification for
   `newBufferWithBytesNoCopy` over 16 KiB-aligned `mach_vm_allocate` memory, a
   `StorageModeShared` `MTLBuffer`'s `contents`, and a `StorageModeShared`
   `MTLHeap` buffer's `contents`.
3. **Linear layout**: `IOSurfaceGetBytesPerRow` vs minigbm linear strides for
   `R8G8B8A8` and `R5G6B5` across widths `1..=4096`, plus whether
   `IOSurfaceCreate` accepts explicit minigbm strides.
4. **Cost**: time to create, alias, and free 256 `1080x2400` RGBA surfaces, and
   CPU `memcpy` throughput through the alias vs the original mapping.

## Running

On macOS:

```sh
cargo run --release -p anzu-blob-memory-probe
```

On Linux (unit tests for stride math, mismatch compaction, pattern verification,
and report formatting):

```sh
cargo test -p anzu-blob-memory-probe
```
