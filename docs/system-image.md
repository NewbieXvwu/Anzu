# Development system image

Until Anzu builds its own Android, it develops against Google's 16 KB-page
arm64 emulator image. The same image runs in the Android Emulator on an Apple
Silicon Mac, which makes it the reference for differential tests.

`tools/fetch-system-image.py` downloads and unpacks it; `--list` shows the
other 16 KB arm64 packages. The unpacked tree and the download are never
committed and never shipped: the image is Google's, under the Android SDK
License, and includes non-free Google components. Anzu only uses the AOSP
components in it, which their own open-source licences govern. Releases will
use an image built from AOSP or LineageOS instead.

## The current image

`system-images;android-37.2;google_apis_ps16k;arm64-v8a`, revision 7: Android
17 QPR2 (SDK 37.2), build `CP41.260831.015`, `userdebug`, security patch
2026-10-05. The SDK repository has no 16 KB AOSP-only ("default") image; its
AOSP images are 4 KB.

## Layout

The package zip holds `system.img` (8 GiB), `vendor.img`, a kernel, a ramdisk
and emulator configuration. `system.img` is a GPT disk with two partitions,
`vbmeta` and `super`. `super` uses dynamic partitions (LP metadata version 10)
and holds `system`, `system_ext`, `product`, `vendor` (ext4) and `system_dlkm`
(EROFS, kernel modules only).

`system` is system-as-root: its root is `/`, and `/system` is a directory in
it. `/system_ext`, `/product` and `/vendor` are mount points that the script
fills from their partitions.

The pieces the runtime needs first:

| What | Where on the device | Comes from |
| --- | --- | --- |
| Dynamic linker | `/apex/com.android.runtime/bin/linker64` | runtime APEX |
| bionic | `/apex/com.android.runtime/lib64/bionic/{libc,libm,libdl}.so` | runtime APEX |
| Bootstrap linker and bionic, used before APEXes mount | `/system/bin/bootstrap/linker64`, `/system/lib64/bootstrap/` | system |
| ART | `/apex/com.android.art/{bin,lib64,javalib}` (`dalvikvm64`, `libart.so`, `core-oj.jar` …) | `com.google.android.art.apex` |
| ICU | `/apex/com.android.i18n` | i18n APEX |
| Boot image | `/system/framework/arm64/boot*.{art,oat}` (15 components), `/system/framework/boot*.vdex` | system |
| Framework | `/system/framework/*.jar` | system |

APEXes are zip files in `/system/apex`; each holds an ext4 `apex_payload.img`
that apexd mounts at `/apex/<name>`, `<name>` coming from `apex_manifest.pb`
(the Google ART module mounts as `com.android.art`). The script unpacks the
runtime, ART and i18n modules by default. `/linkerconfig` is empty in the
image: `linkerconfig` generates `ld.config.txt` at boot, so the runtime has to
run it or provide one.

Version markers: the boot image is ART image version 120, OAT version 281.

## What `anzu elf` finds

Over the unpacked system, system_ext, vendor and the three APEXes:

- **16 KB alignment:** all 1537 arm64 ELF files fit 16 KB pages; 1535 have
  `p_align` 0x4000 and `libart.so` and `libhwui.so` 0x200000. Guest addresses
  can equal host addresses.
- **Linkage:** 3 static executables (`snapuserd`, `adevice_fingerprint`,
  `overlay_remounter`), 2 static PIEs (both copies of `linker64`), 250 dynamic
  executables and 1282 shared libraries (boot `.oat` files included).
- **System calls:** 2387 `svc` sites, almost all in bionic: `libc.so` (and its
  HWASan and bootstrap copies) and `linker64`, which embeds its own libc, have
  233 each; the static executables, the sanitizer runtimes and
  `liburingutils.so` the rest. The syscall number is a constant in front of
  all but 9 of them (`syscall(2)` and the like). bionic's `libc.so` names 224
  distinct syscalls.
- **`tpidr_el0`:** about 225 000 reads, spread over nearly every file: every
  stack-protected function reads the guard from TLS slot 5 (`[tp, #0x28]`),
  and ART reads `Thread::Current` from slot 7 (`[tp, #0x38]`).
- **`x18`:** no ShadowCallStack code. In the files disassembled, `x18`
  appears only in routines that save and restore every register, such as
  bionic's `setjmp`/`longjmp` and ART's context switch.

What follows for the loader: rewriting `svc` is a small, local job, but the
thread pointer is everywhere, so whether Darwin keeps a value user code
writes to `tpidr_el0` per thread decides whether those reads need rewriting
at all. That is the first thing M1 measures on the Mac.
