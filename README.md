# Anzu

Android on a stock iPhone or iPad: no jailbreak, no JIT, no virtual machine.

Anzu runs an unmodified Android system image (AOSP or LineageOS) as part of
one iOS app. There is no Linux kernel underneath. A runtime written in Rust
provides the Linux system-call interface Android expects, Android's native
code is translated ahead of time into signed Mach-O images, and ART runs as a
native Apple program. It is an open-source take on the design of Twoyi's iOS
edition, made for fun.

## Status

M1 to M3 are done, on macOS: Android's own `linker64`, `sh` and `toybox`
run as translated programs, and ART runs Java programs against the image's
boot classpath, from a boot image that its own `dex2oat` writes on macOS.
M4, two VMs talking over binder, is in progress: binder and guest threads
work. [Roadmap](docs/roadmap.md).

Every Android process runs inside the one app process, because iOS gives an
app no second process. That has two costs. A crash in the runtime takes the
whole Android system down, and there is no memory isolation between Android
processes, so Android's app sandbox does not hold. [Processes](docs/processes.md).

Target: Android 17 with 16 KB pages, so guest and host pages are the same
size and guest addresses can be host addresses.

## How it fits together

```text
 iOS shell app        window, input, settings
 Android system       framework, system_server, apps (unmodified image)
 vendor layer         HALs: graphics via ANGLE/Metal, audio, input
 ART                  native on Apple arm64, interpreter only
 Linux ABI runtime    processes, files, mmap, signals, futex, epoll, binder
 loader               Android ELF → signed Mach-O, interpreter fallback
```

Details in [docs/architecture.md](docs/architecture.md); existing open-source
work Anzu builds on is in [docs/prior-art.md](docs/prior-art.md).

## Building

```sh
cargo test
cargo run -p anzu-cli -- elf --syscalls PATH   # inspect arm64 ELF files
```

`tools/fetch-system-image.py` downloads and unpacks the Android image used
for development ([docs/system-image.md](docs/system-image.md)).

## License

GPL-3.0-or-later ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md)
for what may and may not go into the tree.
