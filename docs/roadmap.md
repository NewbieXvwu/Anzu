# Roadmap

Development happens on macOS first, the device last: ad-hoc signing on a Mac
is permissive and debugging is easy. Every step is checked against the same
system image running in the Android Emulator on the Mac.

| Milestone | Done when |
| --- | --- |
| **M0** Scaffold | Repository, licence and agent instructions; the development image unpacked and surveyed ([system image](system-image.md)). |
| **M1** First program | A minimal runtime runs a static arm64 Linux program, translated to Mach-O, on macOS with the right output. |
| **M2** Dynamic linking | The image's `linker64` and bionic run, and with them dynamic programs such as `sh` and `toybox`. |
| **M3** ART | art-darwin's patches on Android 17's ART: `dalvikvm` runs a Java hello world on macOS against the image's boot classpath. Can run alongside M1 and M2. |
| **M4** Two processes | binder and a `servicemanager` stand-in, and ART for bionic running translated as a guest library: two ART VMs in one host process, one calling the other's service over AIDL. |
| **M5** Headless boot | `init`, a zygote stand-in and `system_server` bring the system services up until `sys.boot_completed`. |
| **M6** Screen | Graphics ([design](graphics.md)) and shell app: the launcher on screen on macOS, and it responds to clicks. |
| **M7** Device | A signed IPA that sideloads and boots on an iPhone or iPad, built for an AOSP and a LineageOS image of the same Android version. |

## Later

- Thread pointer at the source: rebuild the whole Android tree, not only ART
  and bionic, with compiler flags and a matching bionic TLS layout that move
  the thread pointer and stack-protector guard off `tpidr_el0`. The loader's
  rewriting stays as the fallback for apps' own native libraries. Details are
  decided when it starts.
- Direct GPU driver: load Mesa KosmicKrisp, built as a bionic ELF with its
  Metal calls bridged to the host like system calls, as Android's own Vulkan
  driver, with GLES through ANGLE on Vulkan, dropping gfxstream's
  serialization layer. Feasibility and open questions are in
  [graphics](graphics.md#direct-gpu-driver-later).
- Per-app CPU feature profile: per app, the CPU it sees (HWCAP and HWCAP2,
  `/proc/cpuinfo`, the values of rewritten ID-register reads). Conservative
  is Armv8.0; default is host ∩ interpreter; aggressive is everything the
  host has, for apps that run fully translated, at the user's risk. It also
  serves compatibility workarounds and debugging, such as emulating an older
  CPU. The default set comes from [ISA usage](isa-usage.md#contracts).
- Install-time translation of apps' native libraries: on the device,
  translate each `.so` to Mach-O when the app is installed, sign it with the
  user's own development certificate (imported from SideStore or AltStore,
  same team as Anzu, so library validation accepts it), keep it in the data
  container and map it at `dlopen`. When the certificate expires or is
  revoked, loading fails, the runtime falls back to the interpreter and
  re-signs. Translating off the device (a Mac, CI, or a sideloader that
  bundles the libraries) is the alternative. App dex goes through `dex2oat`
  at install the same way, its oat file translated and signed. Open:
  library validation on current iOS, where the key lives, re-signing cost
  for large games.
- Optional JIT mode: when JIT is enabled for Anzu (StikDebug), the runtime
  accepts guest code made executable at run time (V8, ART's JIT, LuaJIT,
  Mono, emulators) and applies the loader's rewriting into a JIT region, so
  it runs natively. Signed translation and the interpreter stay the
  baseline; JIT only speeds things up. Risks: the extra handshake on iOS 26
  devices with TXM, enabling JIT on every launch, and Apple tightening it.
- WebKit-backed WebView: an optional WebView provider package, selected by
  a resource overlay of `config_webview_packages` without rebuilding
  Android, that drives the host's `WKWebView`, so JavaScript gets WebKit's
  JIT. The baseline is the stock WebView with V8 `--jitless`. Open:
  compositing into Android's views, input and scrolling,
  `addJavascriptInterface` (synchronous) over `WKScriptMessageHandler`
  (asynchronous), `shouldInterceptRequest` for http and https, cookie sync,
  and the size of the API. Custom Tabs on `SFSafariViewController` and a
  Codec2 HAL on VideoToolbox follow the same idea. Apps with their own
  engine stay on it.
- Boot any GSI of a supported Android version: Anzu is the Treble vendor,
  so community GSIs (LineageOS, phh-style) of an Android version Anzu
  supports should boot with Anzu's ART and HALs. The translator's and
  runtime's fixes work on binaries of any image; ART is the one component
  rebuilt, once per Android version (its APEX), not per ROM, because its
  compressed references need a heap in the low 4 GiB that Apple reserves.
  Risks: images and apps before Android 15 assume 4 KiB pages (translation
  can realign binaries, not code that hardcodes the size), and a GSI needs
  the HAL interface versions Anzu implements.
- ART porting checklist: a document with the steps M3 took for Android 17
  (sources pinned to the build manifest, art-darwin's series moved, CMake
  recipes from `Android.bp`, hello world, nterp with the heap base, boot
  image), so adding an Android version is mechanical.
- Capability-driven fast paths, one IPA: at startup the runtime detects
  what the host allows (JIT, unrestricted code signing, real `fork` and
  `posix_spawn`, a higher memory limit, background execution) and turns on
  the matching path: JIT mode by default, translations signed once and kept,
  and optionally one host process per Android process with a real `fork`.
  TrollStore installs get part of this; a rootless `.deb` of the same build
  for jailbroken devices comes last. Low priority while jailbreaks cover only
  devices or iOS versions without SME or Metal 4.
- Memory Integrity Enforcement for Anzu itself: opt Anzu's process into
  Apple's
  [hardware memory tagging](https://security.apple.com/blog/memory-integrity-enforcement/)
  (the Enhanced Security capability) on A19, M5 and later. Guest memory and
  pointers carry tag 0, so guest code should run unchanged, while the Rust
  runtime and host allocations gain protection against memory bugs a
  malicious app could exploit. Unverified: a probe on an M5 has to show that
  guest code on untagged mappings runs with checks on, and how that meets
  the loader's `TCO` rewrite ([ISA usage](isa-usage.md#contracts)); bionic's
  heap tagging stays off. MTE for the guest itself is not planned: Android
  switches tag checks per thread, iOS per process.

## M1 in detail

Done. The [loader](loader.md) rewrites every `svc` and `tpidr_el0` access
(XNU does not keep `tpidr_el0`, see [thread pointer](thread-pointer.md)), and
the `guest` workflow translates, signs and runs three test programs on
macOS 15 and 26: a freestanding one, the same as a static PIE, and a bionic
`-static` one using stdio, TLS and malloc. The `tpidr2_el0` path (`--tp sme`)
still needs a run on a Mac with SME; CI runners have none.

## M2 in detail

Done. The translator handles a whole image tree, and the runtime maps the
image's unmodified `linker64`, which loads bionic and the program's
libraries. On macOS 15 and 26 the `guest` workflow runs `toybox` applets and
`sh` from the system image: pipelines, command substitution, `trap`,
background jobs and `#!` scripts, with the same output and exit statuses as
qemu. Signals, `fork`, `execve` and `wait4` follow
[the loader's process model](loader.md#signals-and-processes-m2). Threads
(`clone` with `CLONE_THREAD`) come with M3, which needs them for ART.

## M3 in detail

Done. The `art` workflow builds `libart`, libcore's native libraries,
`dex2oat` and `dalvikvm` on macOS 15 and 26, writes a boot image of the AOSP
build's boot jars, and runs Java programs with the switch interpreter and
with nterp, from the jars and from the image.

ART runs as a native Apple program, built from Android 17's sources with
art-darwin's patches: a managed heap above 4 GiB (Apple keeps the low 4 GiB
unmapped), a Darwin platform layer, and the interpreter only. Its sources
are the ART, libcore and dependency revisions of the
[AOSP build](system-image.md#the-aosp-build), so the boot jars in that
build's ART APEX match the libart Anzu builds.

1. **Sources.** The projects the build needs, pinned to the build's
   manifest, fetched from android.googlesource.com.
2. **Patches.** art-darwin's three series (Android 13 r84) moved to those
   revisions. Against them, 144 of their 168 hunks still apply as they are.
3. **Build.** CMake recipes that take source lists from the projects'
   `Android.bp`, as art-darwin's do, building `libart` and `dalvikvm` for
   macOS in CI.
4. **Hello world.** `dalvikvm`, with no boot image and the switch
   interpreter, runs a Java program on macOS against the APEX's boot jars,
   with libcore's native libraries built alongside.
5. **nterp and a boot image.** nterp with the heap base added to reference
   loads, then a boot image without compiled code from a patched host
   `dex2oat`, so a large classpath starts quickly.

The iOS Simulator build, the bridge to translated guest libraries and
several VMs in one process follow in M4 and M5.
