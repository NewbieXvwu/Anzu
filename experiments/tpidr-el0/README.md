# tpidr-probe

Measures whether the kernel keeps a value that user code writes to
`TPIDR_EL0`, and on CPUs with SME `TPIDR2_EL0`, for each thread. Many threads
write marked values and read them back across spins, system calls, yields,
sleeps, page faults, QoS changes, Darwin library calls, signals, thread
creation and fork. [Thread pointer](../../docs/thread-pointer.md) has the
findings.

```sh
cargo run --release -p anzu-tpidr-probe
```

It runs on arm64 macOS and arm64 Linux and prints a Markdown report. Linux is
the control: there every value must be kept, and the probe exits non-zero if
one is not. `--threads N` and `--iters N` change the load (default: twice the
CPU count, 300 trials).

On a Mac with SME the report has a `TPIDR2_EL0` section:

- `TPIDR2_EL0 probe: child killed by signal 4` means user code cannot use the
  register;
- 100% kept in every row of its tables, `nanosleep` and `sched_yield`
  included, means the kernel keeps it per thread;
- anything less means it does not.
