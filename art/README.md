# ART on Darwin

Anzu runs Android's runtime (ART) as a native Apple arm64 program. This
directory holds what turns Android's own sources into that program.

- `sources.json` pins the Android projects to one ci.android.com build.
  `tools/fetch-art-sources.py pin` rewrites the revisions from that build's
  manifest.
- `patches/` is a `git format-patch` series applied on top of the pristine
  sources. `tools/fetch-art-sources.py fetch` downloads the sources into
  `work/art-src` and applies it; after editing commits there,
  `tools/fetch-art-sources.py export` regenerates the series. Never edit a
  patch by hand.
- `darwin/` holds Darwin implementations that have no Android counterpart:
  futexes, per-thread nice values, the palette, a stand-in for
  libunwindstack, and libcore's Darwin adapters.

`CMakeLists.txt` builds `libart.dylib`, the native libraries the boot
classpath loads (ICU, BoringSSL, expat, libcore's), `dex2oat`, `dalvikvm` and the
Darwin tests from the fetched sources on arm64 macOS; it reads `Android.bp`
for source lists and takes aconfig flag values from the pinned build's
release configuration:

```sh
cmake -S art -B build/art -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/art && ctest --test-dir build/art
```

`bionic/CMakeLists.txt` builds the same runtime for Android's bionic with
the NDK: `libart.so` and `libopenjdkjvm.so`, which take the place of the
image's copies in its ART APEX and run translated, with the same heap window
and Android 17's CMC collector without a read barrier
([collector](../docs/gc.md)). Native stack dumps report a failed unwind
there, since a guest unwinder cannot read translated frames. Install them
stripped: the translator places its stubs after the end of the file, within
branch range of the code.

```sh
cmake -S art/bionic -B build/art-bionic -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-34 -DANDROID_STL=c++_shared
cmake --build build/art-bionic && cmake --install build/art-bionic --prefix out --strip
```

The `darwin-dalvikvm-*` tests compile `darwin/tests/java/Hello.java` and
`Opcodes.java`, run each with the switch interpreter and with nterp, and
check the output; `Opcodes` must match the JVM's exactly. Each also runs
from a boot image that `darwin-dex2oat-boot-image` writes with no compiled
code. They run against the ART, i18n and Conscrypt APEXes unpacked under
`$ANZU_IMAGE_ROOTFS/apex` and need a JDK and Android's `d8`; without them
they are skipped.

The runtime keeps its managed heap in a 4 GiB window above the low 4 GiB
that Darwin leaves unmapped, so heap references are offsets from the
window's base, which nterp and the arm64 entrypoints keep in `x20`. A boot
image stores window offsets, so it loads at any window base. Darwin runs
only signed code, so the runtime maps the boot oat file without execute
permission and points every image method at its own entry stubs.

## Licence

Android's sources and the patches to them are Apache-2.0, except libcore's
`ojluni` natives, which are GPL-2.0 with the Classpath exception as in
upstream Android. Each file in `darwin/` carries its own SPDX line.

The patches and `darwin/` are ported from
[art-darwin](https://github.com/tiann/art-darwin) (Apache-2.0,
Copyright 2026 ART on Apple contributors) to Android 17; see `NOTICE`.
