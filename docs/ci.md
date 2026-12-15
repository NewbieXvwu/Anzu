# CI runners

CI is Linux first; the macOS jobs (`guest / macos`, `guest / sme`, `guest /
art`, `art / macos`, `Interpreter Diff`) need XNU and run after the Linux
jobs pass.

## Which macOS runner

The macOS jobs run on GitHub's runners, which are free for this public
repository. The owner's self-hosted Macs (`self-hosted, macOS, ARM64,
anzu-mac`) run only `guest / sme`: the guest programs with `--tp sme`,
which needs FEAT_SME, which GitHub's runners lack.

| Run | macOS jobs | `guest / sme` |
| --- | --- | --- |
| Push to `main` | GitHub's `macos-26` | self-hosted |
| Pull request from a branch of this repository | GitHub's `macos-26` | self-hosted if it changes thread-pointer code, otherwise skipped |
| Pull request from a fork | GitHub's `macos-26` | skipped |
| Merge queue | GitHub's `macos-26` | skipped |
| Daily schedule | GitHub's `macos-15` | skipped |
| Manual run | the runner chosen in the form | skipped |

Thread-pointer code is `crates/translate`, `crates/interp`, `crates/elf`,
the Darwin entry, signal, fork, task and translated-code modules,
`crates/runtime/src/cpu.rs`, `tests/guest/` and the `ci` and `guest`
workflows; the pattern is in `ci.yml`. The self-hosted runners never run
code from a fork's pull request. The
`Interpreter Diff` workflow runs on GitHub's `macos-15` and `macos-26`.

The merge queue on `main` requires the Linux jobs and `guest / macos`;
`guest / sme` is never required, so the self-hosted Macs never hold up a
merge.

Setting the repository variable `ANZU_MAC_RUNNER` to `github` (Settings →
Secrets and variables → Actions → Variables) skips `guest / sme`, so no job
waits for the self-hosted runners. A self-hosted job waits while no runner
with the `anzu-mac` label is online; it does not fall back by itself, so set
the variable while the runners are off for long. Delete it, or set any other
value, to use them again.

```sh
gh variable set ANZU_MAC_RUNNER --body github   # no self-hosted jobs
gh variable delete ANZU_MAC_RUNNER               # SME job on self-hosted runners
```

## When the macOS jobs are skipped

- `guest / art` runs only on `main`, the daily run and manual runs until
  translated `dalvikvm64` runs Hello (#179); pull requests skip it.
- A draft pull request runs only the Linux jobs. Marking it ready for review
  starts a run with the macOS jobs.
- A pull request whose files cannot change the macOS build or run skips them:
  documentation, templates, `experiments/`, `tests/guest/run.sh` (qemu only),
  the generator scripts and the Linux-only workflows. The list is in the
  `changes` job of `.github/workflows/ci.yml`; anything not on it runs them.
- Pushes to `main` always run them.

## Self-hosted runner requirements

Each runner is an Apple silicon Mac registered to this repository with the
extra label `anzu-mac`, running as its own user. Besides the GitHub Actions
runner it needs Xcode command line tools, `rustup`, Python 3.12 or newer
(the system `/usr/bin/python3` is too old), CMake, Ninja, ccache and the
Android SDK build-tools (`d8`); `actions/setup-java` brings the JDK. A runner
service does not read shell profiles, so its `.env` file sets `PATH` (with
`~/.cargo/bin` and `/opt/homebrew/bin` before the system directories) and
`ANDROID_HOME`; restart the service after changing it. Several runners may
share one Mac; each has its own work directory.

## Caches on self-hosted runners

A self-hosted runner keeps large inputs in `ANZU_CACHE_DIR` (default
`~/anzu-cache`) instead of downloading them from the Actions cache each run:

- `<cache key>/`: an unpacked guest root (mini-root, art-root, boot-root),
  fetched from the Actions cache on first use and cloned from here after;
- `target-<runner name>/`: Cargo's build output, linked as `target/`;
- `art-downloads/`: the pinned ART source archives.

`Swatinem/rust-cache` runs only on GitHub-hosted runners: its post step
prunes `~/.cargo/bin`, which on a persistent runner deletes `rustup` itself.

Each use touches the entry, so a cleanup may delete entries untouched for a
week; the next run fetches or rebuilds what is missing.

