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
