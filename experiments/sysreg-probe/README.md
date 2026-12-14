# sysreg-probe

Runs, each in its own child process, the system-register reads and extension
instructions that Android 17's native code uses
([ISA usage](../../docs/isa-usage.md)), and prints a Markdown table of what
each did: the value it left in `x0`, or the signal that ended it. On macOS it
also prints `sysctl hw.optional.arm`.

```sh
cargo run --release -p anzu-sysreg-probe
```

It runs on arm64 macOS and arm64 Linux; Linux, which emulates reads of the ID
registers, is the control. The `sysreg probe` workflow runs it on GitHub's
macOS runners, whose virtual machines may hide features the host has, so a
run on a Mac is the reference for that Mac's chip.
