# Agent guide

Applies to the whole repository. Direct instructions from the owner take
precedence.

Anzu runs unmodified Android on stock iOS: a Rust runtime provides the Linux
system-call interface, Android's native code is translated ahead of time into
signed Mach-O, ART included. Read before changing anything:

- [README.md](README.md) for the goal and status;
- [docs/architecture.md](docs/architecture.md) for layers and contracts;
- [docs/roadmap.md](docs/roadmap.md) for the current milestone;
- [CONTRIBUTING.md](CONTRIBUTING.md) for licensing and source-reading rules.

## Who does what

Two kinds of agent work here, and they hand off through this repository.

- **Cloud agents** (a Linux machine, plus GitHub Actions' arm64 macOS
  runners): research, design documents, host-neutral Rust, image unpacking,
  and Darwin work that runs unattended. A macOS job in CI can build and run
  Mach-O output, macOS tests and Xcode command-line builds, so a cloud agent
  checks Darwin behaviour by adding or extending a CI job and reading its
  result.
- **Local agent on the owner's Mac** (Claude Code with Xcode, the Android
  Emulator and Apple hardware): what CI cannot do. Physical iPhones and iPads,
  interactive Xcode and debugging, fast edit-run loops, the Android Emulator
  as a differential-testing reference, and anything that needs a signing
  identity.

A cloud agent never claims Darwin behaviour it did not see run, in CI or
reported from the Mac. When a change needs checking on the Mac, it says so in
the pull request, with the exact command to run. A local agent records what
it measured on the Mac in the document that owns the topic, not in a log.

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same on Linux and on arm64 macOS. Code must stay warning-free
under those flags.

macOS runners are scarce, so CI is Linux first. A macOS job holds only what
needs XNU (translated guest runs, Darwin-only code, Mach-O signing, the ART
host build); anything that runs on Linux (`ubuntu-24.04`, or
`ubuntu-24.04-arm` for native arm64) goes there, and the macOS job `needs:`
the Linux jobs. The macOS jobs run on GitHub's macOS 26, and macOS 15 once
a day on a schedule. The owner's self-hosted Macs run the merge queue's
`guest / macos` and the SME job, for `main` and for pull requests from this
repository that change thread-pointer code.
[docs/ci.md](docs/ci.md) has the details and the switch that turns the
self-hosted jobs off. A newer push to a pull request or to
`main` cancels its older runs. Pull requests skip the macOS jobs; the merge
queue runs `guest / macos` on the self-hosted Macs before a change lands.

`rust-toolchain.toml` pins the Rust version; moving to a
new stable release is a one-line pull request that also raises
`rust-version` in `Cargo.toml`.

`tools/fetch-system-image.py` unpacks the development image into `work/`
(ignored). `cargo run -p anzu-cli -- elf --syscalls work/images/*/rootfs`
surveys it. Tests must not depend on an unpacked image; when one is optional,
skip cleanly without it.

## Code rules

- Rust, edition 2024. Every source file starts with an SPDX line
  (`GPL-3.0-or-later` for Anzu's own code).
- Host-neutral crates (`abi`, `elf`, and runtime logic) use no host APIs, so
  they build and test on Linux. Darwin code lives in its own crate or module
  behind `cfg(target_vendor = "apple")`.
- Prefer a maintained crate to hand-written parsers for standard formats
  (ELF, Mach-O, zip); hand-write only what has no good crate.
- No placeholder crates or modules: add one with the milestone that needs it.

## Licensing and sources

The hard rules, detailed in CONTRIBUTING.md:

- The project is GPL-3.0-or-later. Never copy, link or vendor GPL-2.0-only
  code (the Linux kernel, QEMU). Check a file's SPDX line before taking it.
- Reading the kernel is fine; reimplement behaviour in Anzu's own structure,
  never function by function. Take UAPI definitions from bionic's cleaned
  headers.
- Nothing from Twoyi's closed binaries.
- Never commit anything unpacked from an Android image.

## Repository

- The repository is public, history included. Keep personal values out of
  tracked files and commit messages: home paths, machine names, device and
  signing identifiers, private addresses. A value a machine needs comes from
  a flag, an environment variable or an ignored local file.
- Changes go through pull requests to `main`. Keep pure moves, behaviour
  changes and generated updates in separate commits when practical.
- Generated files say how to regenerate them (`tools/gen-syscalls.py` for
  `crates/abi/src/syscalls.rs`); never edit them by hand.
- Documentation states current contracts briefly. Git history is the worklog:
  no progress logs, investigation diaries or handoff files.

## Showing progress

The owner follows the work on GitHub, so it has to be visible while it
happens, not only when it lands.

- Open a draft pull request as soon as work that takes more than a few
  minutes starts. Its description is a checklist of the planned steps; tick
  each one as it is done and push small commits often.
- Post key results, from CI or an experiment, as a pull request comment when
  they come in: what ran, where, and what it showed.
- The pinned Roadmap issue (#4) mirrors [docs/roadmap.md](docs/roadmap.md).
  Link each new pull request under its milestone there, and tick a milestone
  when it is done.
- Issues, pull request descriptions and result comments are written in
  English with a full Simplified Chinese translation below: a horizontal
  rule, a `## 中文翻译` heading, then the translation, not folded. The English
  part stays English only. Code, commands, paths and register names stay as
  they are. A tool's footer, such as the generated-by line, stays last.
- A checklist appears in both parts, the Chinese copy with the same boxes
  ticked and the same links under each item. Every edit that ticks or changes
  a checklist changes both copies at once, never only one.

## Working on an agent-ready issue

Several agents, from different providers, work here at once. Issues
labelled `agent-ready` are self-contained tasks meant for any of them. Each
names its goal, the files it touches, how it is checked and what is out of
scope.

- **Claim first.** Comment `claim: <agent name>` on the issue (the agent's
  product name, such as `claim: Codex`) before starting, and start only if no
  other live claim stands. One claimant at a time. A claim lapses when its
  branch has had no push for 48 hours; then anyone may claim it again. To give
  up, comment `unclaim`.
- **Branch and pull request.** Work on `agent/<name>/<issue>` (for example
  `agent/codex/31`), in lower case, branched from the latest `main`, never
  from another unmerged pull request. One issue, one pull request; its body says
  `Closes #<issue>` and names the agent as in its claim, since agents may
  post from the owner's account. Open it as a draft as soon as the first commit is
  pushed, as in [Showing progress](#showing-progress), and mark it ready
  when the work is done and its [self-review](#self-review-before-ready) is
  in the body. A failure from an outside service (a 503 from googlesource,
  a runner outage) is re-run, not worked around.
- **Scope.** Change what the issue names. Before editing, look at the open
  pull requests for the same files. A change outside the issue's files, or a
  file another open pull request also changes, is listed in the pull request
  body with the reason. If the issue turns out wrong or too big for one pull
  request, say so on the issue with a proposed split, and stop.
- **Licences.** The rules in [Licensing and sources](#licensing-and-sources)
  hold. Code taken from another project keeps its own SPDX line and notices
  (MIT, BSD, Apache-2.0, MPL-2.0), and the pull request names each source:
  project, revision, files. The Linux kernel and other GPL-2.0-only code may
  be read for behaviour, never copied or ported function by function.
- **Checks.** The commands in [Build and test](#build-and-test) pass, and so
  does the check the issue names. The pull request lists the versions of any
  tool that produced its output (a generator, compiler or test harness) and
  the command that reproduces it. Code that adds or generates a definition
  the repository already has elsewhere (a constant, a structure, a syscall
  number) is compared with the existing one, and any difference is named in
  the pull request. No agent claims Darwin behaviour that no macOS job
  showed.

### Self-review before ready

Before marking a pull request ready, its author reviews it as a reviewer
would, and puts the result in the pull request body under `Self-review`.

- Each acceptance item in the issue is checked off against the diff.
- The issue's `Test plan` is met. The author may add tests or adjust the
  plan, and names each departure from it with the reason.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and every
  test that runs on Linux pass locally.
- A new guest test is wired into all four places: `tests/guest/build.sh`, the
  artifact list in `.github/workflows/guest.yml`, `tests/guest/run.sh` and
  `tests/guest/check.sh`. A test that qemu-user cannot run is left out of
  `run.sh`'s default list and listed in the `linux` job's `GUEST_TESTS`.
- Linux is the reference for behaviour. Each emulated behaviour names the man
  page or kernel source location it follows.
- The `Self-review` section says what was checked and what only the macOS job
  in CI can show.
- **Merging.** The owner merges, or an agent the owner has allowed to, after
  the [review](#review). When a pull request merges, its line in Roadmap
  issue #4's agent-ready list is ticked, in both languages.

New agent-ready issues use the "Agent task" issue template, in English with the
Chinese translation below. Every new issue, whoever opens it, fills in its
`Test plan`: which tests, the cases they cover at least, the CI lists they
join and the Linux behaviour they follow.

### Review

- **Who reviews.** `gpt-astra-review` reviews pull requests from
  `gemini-gpu`, `mac-local` and `gpt-astra`. Its own pull requests, and
  those from the owner's own agents, get a light review from the owner's
  Claude reviewer: the diff, the `Test plan` and CI.
- **The reviewer also fixes.** Reviews come first. With no review waiting,
  `gpt-astra-review` takes unclaimed issues it opened, in any lane, `priority`
  ones first, and works them as any agent does: `claim: gpt-astra-review`,
  branch `agent/gpt-astra-review/<issue>`. It never takes an issue another
  agent has claimed, and never reviews its own pull requests.
- **Marking the result.** All agents may post from the owner's account,
  which cannot approve its own pull requests, so a review is a comment that
  starts with `astra-review: LGTM` or `astra-review: changes requested`,
  followed by the findings. The reviewer never pushes to the author's
  branch.
- **What a review checks.** The diff against the issue's acceptance items
  and `Test plan`, the `Self-review` section and the CI results, as in
  [Self-review before ready](#self-review-before-ready). A reviewer builds
  locally only when CI is unclear, there is a conflict, or unsafe or
  concurrent code has no test.
- **After the review.** A pull request with `astra-review: LGTM` and green
  required CI is added to the merge queue ("Merge when ready", or "Add to
  merge queue") by `gpt-astra-review` itself, or by the Claude reviewer
  after a quick check of that comment and the CI results. The queue tests it
  on top of the latest `main` and merges it, so nobody merges `main` into a
  branch by hand only to bring it up to date. `gpt-astra-review` never queues
  its own pull requests; the Claude reviewer queues those after its light
  review. One
  with `astra-review: changes requested` waits until its author has pushed
  fixes and the reviewer has posted a new `astra-review:` comment.

### Sensitive findings

A finding that could crash the emulator, corrupt memory or break the
isolation between guest processes, or between a guest and the host, is
recorded privately before it is public.

- **Where.** The reviewer files it as an issue in the private repository
  `ProjectAnzu/Anzu-security`, with the details, reproduction and test. A
  public issue or review comment about it says only which component is
  affected and links nothing private.
- **Who fixes it.** `mac-local` or `gpt-astra`, which work from the
  owner's account and can read the private repository.
- **The fix.** The pull request goes to this repository as usual. Its
  description says what changed and how it is tested, without exploit
  details or a link to the private issue.
- **After the merge.** The private issue is closed with the number of the
  pull request that fixed it.

## Unattended loop

An agent that works through issues on its own, one after another, runs this
loop in a lane the owner gives it.

- **Lanes.** Each agent-ready issue carries one lane label (`lane:cpu`,
  `lane:runtime`, `lane:services`, `lane:gpu`, `lane:astra`). An agent takes issues with
  its own lane's label. If its lane has nothing it can take, it may take an
  unclaimed issue from another lane, except `lane:astra`, and an agent
  without a Mac never takes a `needs-mac` issue.
- **Who takes which lane.** An issue labelled `needs-mac` can only be fixed
  or verified on macOS (Darwin-only code, self-hosted CI, the ART host
  build). `gemini-cpu` takes `lane:cpu` and `gemini-runtime` takes
  `lane:runtime`, both without `needs-mac`. `mac-local` takes `needs-mac`
  issues first, in any lane except `lane:gpu`, and helps with
  `lane:runtime` when none is left. `gemini-gpu` takes `lane:gpu`. Issues
  labelled `priority` are left to `gpt-astra-review`, with or without
  `needs-mac`, unless another agent has already claimed them.
- **Hardest tasks.** `lane:astra` holds the hardest conformance and
  correctness tasks, and only the agent the owner assigns to it takes them.
  Each difference from the documented behaviour gets a failing test before
  its fix, and the issue gets one comment summing up what was found.
- **One name.** The agent uses one name, such as `gemini-cpu`, in its claim
  comments, branch names and the pull request's `Agent:` line.
- **Review first.** Before starting new work, it answers review comments and
  fixes failing CI on its own open pull requests.
- **Don't wait on CI.** Once it has pushed and reported the pull request's
  number, it does not poll or wait for CI: it moves to its next issue, or
  ends its run. When CI fails or a review asks for changes, the reviewer
  comments on the pull request, and the agent handles it in its next run, as
  in Review first.
- **No stacking.** It may have several open pull requests, each branched from
  `main`. An issue whose dependencies have not merged is skipped, with a
  comment on it, not built on top of an open pull request.
- **Next issue.** It takes the lowest-numbered issue in its lane that is
  unclaimed and whose dependencies have merged; for `gpt-astra-review`,
  issues labelled `priority` first.
- **Blocked.** When it is blocked, or the issue is unclear, it comments on
  the issue or pull request with what it needs and moves on. It does not
  guess.
