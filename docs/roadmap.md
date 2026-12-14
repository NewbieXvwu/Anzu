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
| **M4** Two processes | binder and a `servicemanager` stand-in: two ART VMs in one host process, one calling the other's service over AIDL. |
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

Steps 1 to 4 are done: the `art` workflow builds `libart`, libcore's native
libraries and `dalvikvm` on macOS 15 and 26 and runs a Java hello world
against the boot jars of the AOSP build. Step 5 is next.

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
