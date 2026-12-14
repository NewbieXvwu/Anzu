# Processes and threads

The design for the process model that [M4](roadmap.md) and M5 need: every
guest process and thread of one Android system inside one host process.
Nothing here is implemented yet. Today the runtime on macOS runs one guest
thread per host process, a guest `fork` is a host `fork`, guest descriptors
are host descriptors, and the runtime's state (file system, signals, binder)
is global.

## Model

| Guest | Host |
| --- | --- |
| process | a `Process` in the runtime: pid, parent, credentials, working directory, descriptor table, signal dispositions, its mappings, its binder processes |
| thread | a host thread running a `Task`: tid, its `Process`, signal mask and pending signals, alternate stack, thread pointer, whether it is in runtime code |
| pid and tid | numbers the runtime hands out, unrelated to host ones |
| memory | one address space; each `Process` owns the ranges it mapped, and they go when it exits |

iOS has neither `fork` nor a second process for an app, so the same model
serves macOS and the device. macOS keeps host `fork` only as long as the
runtime needs it, behind the same interface.

## Per-thread state

The syscall entry and the signal handler find the current `Task` through a
thread-local pointer. What is global today becomes per-`Task` (the in-runtime
flag, saved mask, pending signals) or per-`Process` (descriptors, paths,
working directory, dispositions). The futex table (#35) and wait queues
(#36) are shared by all, keyed by address, since every guest address means
the same memory everywhere.

## Threads

`clone` with `CLONE_VM | CLONE_THREAD` starts a host thread in the same
`Process` at the child stack, with the new thread pointer
(`CLONE_SETTLS`), `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and
`CLONE_CHILD_CLEARTID` (cleared and woken through the futex table at exit).
`exit` ends the thread; `exit_group` ends every thread of the process.
Signals aimed at a process go to a thread that does not block them.

## Processes without `fork`

One address space cannot give a child its own copy of the parent's memory,
so `clone` without `CLONE_VM` works the way Android uses it, followed by
`execve`:

1. The parent's threads stop. The child runs as a new `Process` on the
   calling thread's stack, with a copy of the descriptor table.
2. The parent's writable mappings are made read-only. The first write to a
   page saves its contents, then makes it writable again.
3. When the child calls `execve`, or exits before it, every saved page is
   put back, the parent's protections are restored and the parent resumes,
   with the child's pid as the result. The child continues in its new image.

This keeps bionic's `fork` intact, including the atfork handlers and the
cached pid it writes in the child. A child that keeps running without
`execve` cannot work this way; in Android that is zygote, which is replaced
instead: the zygote stand-in (M5) starts each app as a new process whose ART
VM shares the mapped boot image, as the [architecture](architecture.md)
describes.

`vfork` and `posix_spawn` take the same path without the write tracking.

## `execve`

In-process `execve` unmaps the calling `Process`'s mappings, ends its other
threads, closes close-on-exec descriptors, resets handled signals, then loads
the new program and its interpreter as the runtime loads the first one. The
pid stays.

## Descriptors and binder

Each `Process` maps guest descriptors to open files, so two processes can
both have descriptor 3. An open file is a host descriptor or a runtime
object (binder, eventfd, epoll, a pipe end). The binder `Device` becomes one
per device file for the whole host process, so every guest process reaches
every other; binder's thread ids are the runtime's tids.

## Order

1. Per-thread state and a `Task` for the one existing thread, behaviour
   unchanged.
2. Guest threads, once the futex table (#35) lands.
3. Per-process descriptor table, credentials and working directory.
4. `clone` without `CLONE_VM`, in-process `execve`, `wait4` on runtime pids;
   host `fork` is gone from the runtime.
5. The image's `servicemanager` and a client in one host process, over
   binder, with `epoll` (#36).
