# uffd-probe

Measures the building blocks of userfaultfd's SIGBUS mode, which Android 17's
concurrent mark-compact collector relies on ([GC](../../docs/gc.md)): a thread
touches a missing page, takes a signal, installs the page with its contents
and retries. It prints a Markdown table of per-page costs, in 16 KiB pages.

```sh
cargo run --release -p anzu-uffd-probe
```

On arm64 Linux it uses userfaultfd itself and is the control. On arm64 macOS
it times what the runtime would use instead: `PROT_NONE` pages, `mprotect`,
a second writable view made with `mach_vm_remap`, and moving pages with
`mach_vm_remap` for `MREMAP_DONTUNMAP`. The `uffd probe` workflow runs both on
GitHub's runners, which are virtual machines; a run on a Mac is the reference
for that Mac.
