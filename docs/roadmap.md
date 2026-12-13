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
| **M6** Screen | Graphics HAL and shell app: the launcher on screen on macOS, and it responds to clicks. |
| **M7** Device | A signed IPA that sideloads and boots on an iPhone or iPad, built for an AOSP and a LineageOS image of the same Android version. |

## Later

- Thread pointer at the source: rebuild the whole Android tree, not only ART
  and bionic, with compiler flags and a matching bionic TLS layout that move
  the thread pointer and stack-protector guard off `tpidr_el0`. The loader's
  rewriting stays as the fallback for apps' own native libraries. Details are
  decided when it starts.

## M1 in detail

1. Done: XNU does not keep a value user code writes to `tpidr_el0`
   ([thread pointer](thread-pointer.md)), so every access is rewritten:
   to `tpidr2_el0` on CPUs with SME, to a stub elsewhere.
2. A static arm64 test program built against bionic (NDK, `-static`), so the
   first target is small and known. The image's own static programs
   (`overlay_remounter`, `snapuserd`) and `linker64` follow.
3. ELF → Mach-O: copy the segments to the same addresses, turn each `svc #0`
   into a call into the runtime and each `tpidr_el0` access into the same access
   to `tpidr2_el0` or a call to a stub, sign ad hoc.
4. Runtime: process start (stack, auxv, TLS), `write`, `exit_group`, `mmap`,
   `brk`, `clock_gettime` and whatever the census in
   [system image](system-image.md) shows the program needs.
