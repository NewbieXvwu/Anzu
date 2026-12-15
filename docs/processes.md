# Processes and threads

Every guest process and thread of one Android system lives inside one host
process, on macOS and on iOS alike, since iOS gives an app neither `fork` nor
a second process. Threads, in-process `execve`, in-process `fork`, and the
split between per-thread and per-process state (`Task` and `Process` in
`crates/runtime/src/darwin/task.rs`) are implemented. The runtime never
forks the host process.

## Costs

- One crash in the runtime takes the whole Android system down.
- All guest processes share one address space, so there is no memory
  isolation between them: Android's app sandbox does not hold.
- The first process ending ends the host process, and every other guest
  process with it.

## Model

| Guest | Host |
| --- | --- |
| process | a `Process` in the runtime: pid, parent, credentials, working directory, descriptor table, signal actions and process-directed pending signals, its mappings, its binder processes |
| thread | a host thread running a `Task`: tid, signal mask and thread-directed pending signals, alternate stack, thread pointer, whether it is in runtime code |
| pid and tid | numbers the runtime hands out |
| memory | one address space; each `Process` owns the ranges it mapped, and they go when it exits |

## Threads

The system-call entry and the host signal handler find the current `Task`
through a host TSD key ([loader](loader.md#signals-and-processes-m2)).
`clone(CLONE_THREAD)` starts a host thread at the child stack with the new
thread pointer, the caller's signal mask and no alternate stack, honouring
`CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID`. The
first thread's tid is the pid; later tids start at 100000, above every Darwin
pid. `exit` ends one thread, on host stack so that its guest stack is free
once its tid word reads zero; the process ends with its last thread.
`exit_group` ends every thread.

Asynchronous host signals reach only the first thread. A signal for another
thread is queued in its `Task`, and the thread is woken with Darwin's
`SIGINFO`, which Linux lacks.

The futex table and wait queues (`crates/runtime`) are shared by all
processes and keyed by address, since every guest address means the same
memory everywhere.

## Processes without `fork`

`clone` without `CLONE_VM` or `CLONE_THREAD` runs the child inside the host
process (`darwin/fork.rs`):

1. The parent's other threads stop: one in guest code waits in the signal
   handler that a wake-up signal ran, one in the runtime at its system
   call's return or its thread's start or end, on its host stack, and a
   `futex` or `wait4` wait is interrupted and later goes on as if nothing
   had happened. The forking thread stops in its `clone`. The kernel copies
   each of the parent's private regions that holds no code, copy-on-write (`mach_vm_remap` with
   `copy`).
2. The child runs on the parent's host thread and stack as a new `Process`
   with copies of the descriptor table, credentials, working directory,
   signal actions, mask and mapping record. Its `munmap` of a parent range
   makes the range inaccessible instead, so that it can come back.
3. When the child exits, is killed, or calls `execve`, its own mappings go,
   the copies move back over the parent's regions, the parent's protections
   return, and the parent's `clone` returns the child's pid. A child that
   called `execve` continues in its new program on a host thread of its own,
   next to the parent. The parent's other threads go on.

Shared mappings are neither copied nor restored: the child's writes to them
stay, as with a real `fork`. A `vfork` child (`CLONE_VM | CLONE_VFORK`)
shares all memory, so nothing is copied; the parent's other threads stop
for it too, as the child may change the host's signal handling. While the
parent is stopped, other
processes keep running, and a binder call to the parent waits until it
resumes.

Until it calls `execve`, a child cannot run beside its parent, so a child
that waits for its parent, or writes more to a pipe than the pipe holds
before the parent reads, never finishes. Zygote is the Android program that
relies on that; it is replaced instead: the zygote stand-in (M5) starts each
app as a new process whose ART VM shares the mapped boot image, as the
[architecture](architecture.md) describes. A fork child cannot start
threads before `execve` (`EAGAIN`).

Children are reported through the runtime: `wait4` reads their status,
`SIGCHLD` carries it, and `getpid`, `getppid`, `kill`, `tkill` and `tgkill`
use runtime pids, queueing signals for a guest process instead of using the
host's. `kill` and `SIGCHLD` are process-directed: the signal waits in the
`Process` until a thread that does not block it takes it, and the first such
thread, the leader first, is woken. `tkill` and `tgkill` target one thread.
Stop signals do nothing, since there is no job control. Once a
second process exists, every host signal goes to the runtime's handler,
which applies the action of the process it arrives in; a default action that
ends a later process ends only that process.

## `execve`

In-process `execve` first checks that the program and its interpreter are
translated for this run's thread-pointer mode; a failure there returns
`ENOEXEC`. Past that point a failure kills the process, as on Linux. It
then ends the other threads (one in guest code leaves at once on a wake-up
signal, one in the runtime at its system call's return, a `futex` wait is
interrupted), unmaps every recorded mapping, closes close-on-exec
descriptors, puts caught signals back to their default action, drops the
alternate stack, applies the credential rules, and loads the new program and
its interpreter as the runtime loads the first one. The pid stays, and the
calling thread's id becomes the pid. The mask and ignored signals carry
over.

## Mappings

The runtime records what the guest maps (`crates/runtime/src/mm.rs`): each
range's protection, whether it is shared, and the file or name behind it,
split and joined as Linux splits and joins its areas. Fork emulation copies
the private ranges it lists, and `execve` unmaps what it lists.
The runtime's own memory, such as host thread stacks, is not in it. Each
`Process` has its own record.

## Credentials

User and group ids, supplementary groups, capabilities and securebits are
the runtime's (`crates/runtime/src/cred.rs`), changed by Linux's rules, so
`init` can drop to other users and keep chosen capabilities while the host
process keeps its own ids. A program starts with the host's real ids, or
those `anzu run --uid` gives; root starts with every capability. File
permission checks are still the host's.

## Descriptors and binder

Each `Process` maps guest descriptors to open files, so two processes can
both have descriptor 3. The table is the guest's own
(`crates/runtime/src/fdtable.rs`): the runtime's host descriptors, its
standard streams included, never show through, `dup` shares one open file,
and every host descriptor is close-on-exec, with the guest's flag kept in
the table. An open file is a host descriptor or a runtime object (binder,
eventfd, timerfd, epoll, the property service socket). There is one binder `Device` per device file
for the whole host process, and binder's thread ids are the runtime's tids.
`epoll` watches runtime objects and binder files; adding a host descriptor
(a pipe, a socket) fails with `EPERM` for now.

## Order

1. Per-thread state (done).
2. Guest threads and `futex` (done).
3. The guest's own descriptor table, the record of mappings, and
   credentials (done).
4. In-process `execve`, `clone` without `CLONE_VM` and `wait4` on runtime
   pids (done).
5. The image's `servicemanager` and a client in one host process, over
   binder, with `epoll` wired to binder (done).
