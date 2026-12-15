# moltenvk-probe

Standalone Vulkan capability and offscreen triangle readback probe for MoltenVK
on macOS (`#264`).

Loads a pinned `libMoltenVK.dylib` (`v1.4.2`, SHA-256
`f95765a6229cb7b915990a2890ce12ebe36a730b021545d3d52ae69ce4c4024e`), creates a
Vulkan instance and logical device using `VK_KHR_portability_enumeration` and
`VK_KHR_portability_subset`, prints a deterministic diffable report covering:

- physical device identity and driver properties
- all instance and device extensions (sorted, with spec versions)
- required and recommended extensions, features, and formats used by
  gfxstream's Vulkan decoder and guest `vulkan.ranchu` encoder
  (`google/gfxstream` `@ d047a57228332d995d36600792fa9ccc26cf8ae6`)
- memory heaps and memory types
- optimal-tiling format support (`R8G8B8A8`, `B8G8R8A8`, `R5G6B5`,
  `A2B10G10R10`, `R16G16B16A16_SFLOAT`, `ETC2`/`EAC`, `ASTC`, depth-stencil)
- `VkPhysicalDevicePortabilitySubsetFeaturesKHR`
- offscreen 64×64 triangle render + staging-buffer readback check (corner clear
  color and center triangle fill color)

## Running locally on macOS

```sh
cargo run --release -p anzu-moltenvk-probe -- \
  --moltenvk /path/to/libMoltenVK.dylib
```

Unit tests for the required-feature table, SPIR-V module integrity, and report
formatter run on Linux without Vulkan:

```sh
cargo test -p anzu-moltenvk-probe
```
