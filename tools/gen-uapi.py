#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate crates/abi/src/{uapi,drm}.rs from bionic's arm64 headers.

    cargo install bindgen-cli --version 0.73.2 --locked
    tools/gen-uapi.py [--ref BIONIC_REF] [--cache DIR] [--check]

Tested with libclang 19.1.7 and the repository's rustfmt. No NDK is needed.
"""

import argparse
import difflib
import io
import os
import random
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "crates/abi/src/uapi.rs"
DRM_OUTPUT = ROOT / "crates/abi/src/drm.rs"

# Android 17, the bionic revision used by art/sources.json.
REF = "1e1721d77f0129d8c097bc7a745c65cece499ae1"
BIONIC = "https://android.googlesource.com/platform/bionic"
INCLUDES = ("kernel/uapi", "kernel/android/uapi", "include")

# Distinct exit code (EX_TEMPFAIL) when android.googlesource.com is unreachable
# or returns 429/5xx after retries, so CI can warn instead of failing.
FETCH_TEMPFAIL = 75

# Include the Binder payloads used by #38 as well as the basic transaction.
TYPES = """
    stat statfs timespec rusage linux_dirent64
    sigaction siginfo stack_t sigcontext ucontext epoll_event
    binder_write_read binder_transaction_data binder_transaction_data_sg
    binder_transaction_data_secctx flat_binder_object binder_fd_object
    binder_fd_array_object binder_buffer_object binder_version binder_extended_error
    binder_node_debug_info binder_node_info_for_ref binder_freeze_info
    binder_frozen_status_info binder_frozen_state_info binder_ptr_cookie binder_handle_cookie
    transaction_flags flat_binder_object_shifts flat_binder_object_flags
    sockaddr_un msghdr cmsghdr ucred iovec inotify_event signalfd_siginfo
    ashmem_pin sched_attr sched_param rlimit rlimit64
    sockaddr_in sockaddr_in6 sockaddr_nl nlmsghdr nlmsgerr nlattr ifinfomsg ifaddrmsg
    rtmsg rtattr ifa_cacheinfo termios termios2 winsize mount_attr net_device_flags
""".split()

VARS = """
    FUTEX2?_.* EFD_.* TFD_(TIMER_.*|CLOEXEC|NONBLOCK)
    EPOLL_CTL_.* EPOLL_CLOEXEC BINDER_TYPE_.* BINDER_BUFFER_FLAG_.*
    BINDER_CURRENT_PROTOCOL_VERSION ANZU_.*
    AF_(UNIX|LOCAL|UNSPEC) PF_(UNIX|LOCAL|UNSPEC) SOCK_.* MSG_.* SCM_.*
    SOL_SOCKET SO_.* SHUT_(RD|WR|RDWR) UNIX_PATH_MAX
    IN_.* SFD_.* MFD_.* F_(ADD|GET)_SEALS F_SEAL_.*
    ASHMEM_(NAME_LEN|NOT_PURGED|WAS_PURGED|IS_UNPINNED|IS_PINNED)
    PR_.* HWCAP2?_.* IOPRIO_.* SCHED_.* RLIMIT_.* PIDFD_.*
    AF_(INET|INET6|NETLINK) PF_(INET|INET6|NETLINK) IPPROTO_.* INADDR_.*
    NETLINK_.* NLM_F_.* NLMSG_.* NLA_.* RTM_.* RTA_.* RTN_.* RTPROT_.* RT_SCOPE_.* RTNLGRP_.*
    IFLA_.* IFA_.* IFA_F_.* IFF_.* IFNAMSIZ ARPHRD_.*
    P_(ALL|PID|PGID|PIDFD) W(NOHANG|UNTRACED|STOPPED|EXITED|CONTINUED|NOWAIT|NOTHREAD|ALL|CLONE)
    MS_.* MNT_.* MOUNT_ATTR_.* MOVE_MOUNT_.* OPEN_TREE_.* FSMOUNT_.* FSOPEN_.*
    (TMPFS|PROC_SUPER|SYSFS|CGROUP_SUPER|CGROUP2_SUPER|EXT4_SUPER|EROFS_SUPER|DEVPTS_SUPER|SELINUX|BINDERFS_SUPER|FUSE_SUPER|TRACEFS|DEBUGFS|BPF_FS|OVERLAYFS_SUPER)_MAGIC(_V1)?
    TC[A-Z0-9_]+ TIOC[A-Z0-9_]+ FIO[A-Z0-9_]+ NCCS
""".split()

WRAPPER = """
#include <dirent.h>
#include <asm/stat.h>
#include <asm/statfs.h>
#include <linux/time.h>
#include <linux/resource.h>
#include <linux/signal.h>
#include <asm/sigcontext.h>
#include <asm/ucontext.h>
#include <linux/eventpoll.h>
#include <linux/eventfd.h>
#include <linux/timerfd.h>
#include <linux/futex.h>
#include <linux/android/binder.h>
#include <sys/socket.h>
#include <linux/un.h>
#include <linux/inotify.h>
#include <linux/signalfd.h>
#include <linux/memfd.h>
#include <linux/fcntl.h>
#include <linux/ashmem.h>
#include <linux/prctl.h>
#include <asm/hwcap.h>
#include <linux/ioprio.h>
#include <linux/sched.h>
#include <linux/sched/types.h>
#include <linux/pidfd.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>
#include <linux/if_addr.h>
#include <linux/if_arp.h>
#include <linux/if.h>
#include <linux/wait.h>
#include <linux/mount.h>
#include <linux/magic.h>
#include <asm/termbits.h>
#include <asm/ioctls.h>
#include <asm/termios.h>

// bionic renames the kernel type to distinguish it from libc's sigaction.
typedef struct __kernel_sigaction sigaction;

// getdents64 has the same prefix as bionic's dirent64, but a variable name.
// Its records advance by d_reclen, not sizeof(struct linux_dirent64).
#define FIELD(name) __typeof__(((struct dirent64 *)0)->name) name
struct linux_dirent64 {
    FIELD(d_ino);
    FIELD(d_off);
    FIELD(d_reclen);
    FIELD(d_type);
    unsigned char d_name[];
};
_Static_assert(__builtin_offsetof(struct linux_dirent64, d_name) ==
               __builtin_offsetof(struct dirent64, d_name), "dirent64 prefix");
"""

DRM_TYPES = """
    drm_version drm_unique drm_auth drm_set_version drm_clip_rect
    drm_gem_close drm_gem_flink drm_gem_open drm_gem_change_handle
    drm_get_cap drm_set_client_cap drm_prime_handle
    drm_syncobj_create drm_syncobj_destroy drm_syncobj_handle drm_syncobj_transfer
    drm_syncobj_wait drm_syncobj_timeline_wait drm_syncobj_eventfd
    drm_syncobj_array drm_syncobj_timeline_array
    drm_crtc_get_sequence drm_crtc_queue_sequence drm_set_client_name
    drm_wait_vblank drm_wait_vblank_request drm_wait_vblank_reply drm_vblank_seq_type
    drm_event drm_event_vblank drm_event_crtc_sequence
    drm_mode_modeinfo drm_mode_card_res drm_mode_crtc
    drm_mode_set_plane drm_mode_get_plane drm_mode_get_plane_res
    drm_mode_get_encoder drm_mode_subconnector drm_mode_get_connector
    drm_mode_property_enum drm_mode_get_property drm_mode_connector_set_property
    drm_mode_obj_get_properties drm_mode_obj_set_property
    drm_mode_get_blob drm_mode_fb_cmd drm_mode_fb_cmd2 drm_mode_fb_dirty_cmd
    drm_mode_mode_cmd drm_mode_cursor drm_mode_cursor2 drm_mode_crtc_lut
    drm_mode_crtc_page_flip drm_mode_crtc_page_flip_target
    drm_mode_create_dumb drm_mode_map_dumb drm_mode_destroy_dumb
    drm_mode_atomic drm_format_modifier_blob drm_format_modifier
    drm_mode_create_blob drm_mode_destroy_blob
    drm_mode_create_lease drm_mode_list_lessees drm_mode_get_lease drm_mode_revoke_lease
    drm_mode_rect drm_mode_closefb drm_plane_size_hint
    drm_virtgpu_map drm_virtgpu_execbuffer_syncobj drm_virtgpu_execbuffer
    drm_virtgpu_getparam drm_virtgpu_resource_create drm_virtgpu_resource_info
    drm_virtgpu_3d_box drm_virtgpu_3d_transfer_to_host drm_virtgpu_3d_transfer_from_host
    drm_virtgpu_3d_wait drm_virtgpu_get_caps drm_virtgpu_resource_create_blob
    drm_virtgpu_context_set_param drm_virtgpu_context_init
    dma_buf_sync dma_buf_export_sync_file dma_buf_import_sync_file
    dma_heap_allocation_data
    sync_merge_data sync_fence_info sync_file_info sync_set_deadline
""".split()

DRM_VARS = """
    DRM_CAP_.* DRM_PRIME_CAP_.* DRM_CLIENT_CAP_.* DRM_RDWR DRM_CLOEXEC
    DRM_SYNCOBJ_.* DRM_CRTC_SEQUENCE_.* DRM_CLIENT_NAME_MAX_LEN
    DRM_IOCTL_BASE DRM_COMMAND_BASE DRM_COMMAND_END DRM_EVENT_.*
    DRM_CONNECTOR_NAME_LEN DRM_DISPLAY_MODE_LEN DRM_PROP_NAME_LEN
    DRM_MODE_.* FORMAT_BLOB_CURRENT
    DRM_VIRTGPU_.* VIRTGPU_.*
    DMA_BUF_.* DMA_HEAP_.* SYNC_IOC_MAGIC
    ANZU_.*
""".split()

DRM_WRAPPER = """
#include <linux/fcntl.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/virtgpu_drm.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/sync_file.h>
"""


class TransientFetchError(Exception):
    """Raised when googlesource returns 429/5xx or times out after retries."""


def download_with_retry(url, tries=5, base_delay=5.0):
    last_err = None
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as err:
            if not (err.code == 429 or err.code >= 500):
                raise
            last_err = err
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as err:
            last_err = err
        if attempt == tries - 1:
            raise TransientFetchError(f"failed to fetch {url}: {last_err}") from last_err
        delay = base_delay * (2 ** attempt) * random.uniform(0.5, 1.5)
        print(
            f"retrying {url} in {delay:.1f}s ({attempt + 1}/{tries}): {last_err}",
            file=sys.stderr,
        )
        time.sleep(delay)
    raise AssertionError("unreachable")


def fetch(ref, dest, cache_dir=None):
    # The cleaned UAPI includes linux/compiler.h from kernel/android/uapi
    # and bits/{timespec,epoll_event}.h from libc/include.
    for path in INCLUDES:
        cache_file = None
        if cache_dir is not None:
            safe_name = path.replace("/", "_") + ".tar.gz"
            cache_file = Path(cache_dir) / ref / safe_name
        if cache_file is not None and cache_file.exists():
            data = cache_file.read_bytes()
        else:
            url = f"{BIONIC}/+archive/{ref}/libc/{path}.tar.gz"
            data = download_with_retry(url)
            if cache_file is not None:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                # Independent generators can miss the same cache entry.
                # Close this writer's private file before atomic publication.
                tmp = tempfile.NamedTemporaryFile(dir=cache_file.parent,
                                                  prefix=cache_file.name + ".",
                                                  suffix=".tmp", delete=False)
                try:
                    with tmp:
                        tmp.write(data)
                    os.replace(tmp.name, cache_file)
                except BaseException:
                    Path(tmp.name).unlink(missing_ok=True)
                    raise
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            if hasattr(tarfile, "data_filter"):
                archive.extractall(dest / path, filter="data")
            else:
                archive.extractall(dest / path)


def constants(uapi):
    # Let target Clang expand the _IO* calls (including sizeof and packing)
    # and the __poll_t casts. Binder uses both #defines and enum initializers
    # across bionic revisions. Only names are extracted, never expressions.
    binder = (uapi / "linux/android/binder.h").read_text()
    names = re.findall(r"\b((?:BINDER|BC|BR)_\w+)\s+(?:=\s*)?_IO[WR]*\(", binder)
    if not {"BINDER_WRITE_READ", "BC_TRANSACTION", "BR_TRANSACTION"} <= set(names):
        raise SystemExit("missing Binder ioctl or command definitions")
    poll = (uapi / "linux/eventpoll.h").read_text()
    names += re.findall(r"^#define (EPOLL\w+) .*__poll_t", poll, re.M)
    names.append("TFD_IOC_SET_TICKS")
    # ashmem's ioctl numbers are enum initializers built with _IO*.
    ashmem = (uapi / "linux/ashmem.h").read_text()
    names += re.findall(r"\b(ASHMEM_\w+)\s*=\s*_IO[WR]*\(", ashmem)
    return "".join(f"static const uint32_t ANZU_{name} = {name};\n" for name in names)


def drm_constants(uapi):
    # Let target Clang expand DRM_IO*, _IO*, and function-like macro constants
    # (including arm64 struct sizes) into plain uint32_t values.
    drm = (uapi / "drm/drm.h").read_text()
    names = re.findall(r"^#define\s+(DRM_IOCTL_\w+)\s+DRM_IO[WR]*\(", drm, re.M)
    if not {
        "DRM_IOCTL_VERSION",
        "DRM_IOCTL_GET_CAP",
        "DRM_IOCTL_GEM_CLOSE",
        "DRM_IOCTL_PRIME_HANDLE_TO_FD",
        "DRM_IOCTL_MODE_ATOMIC",
    } <= set(names):
        raise SystemExit("missing DRM ioctl definitions")

    drm_mode = (uapi / "drm/drm_mode.h").read_text()
    mode_props = re.findall(r"^#define\s+(DRM_MODE_PROP_\w+)\s+DRM_MODE_PROP_TYPE\(", drm_mode, re.M)
    if not {"DRM_MODE_PROP_OBJECT", "DRM_MODE_PROP_SIGNED_RANGE"} <= set(mode_props):
        raise SystemExit("missing DRM mode property type definitions")
    names += mode_props

    virtgpu = (uapi / "drm/virtgpu_drm.h").read_text()
    virtgpu_ioctls = re.findall(r"^#define\s+(DRM_IOCTL_VIRTGPU_\w+)\s+DRM_IO[WR]*\(", virtgpu, re.M)
    if not {
        "DRM_IOCTL_VIRTGPU_EXECBUFFER",
        "DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB",
        "DRM_IOCTL_VIRTGPU_CONTEXT_INIT",
    } <= set(virtgpu_ioctls):
        raise SystemExit("missing virtio-gpu ioctl definitions")
    names += virtgpu_ioctls

    dma_buf = (uapi / "linux/dma-buf.h").read_text()
    dma_buf_ioctls = re.findall(r"^#define\s+(DMA_BUF_\w+)\s+_IO[WR]*\(", dma_buf, re.M)
    if not {"DMA_BUF_IOCTL_SYNC", "DMA_BUF_IOCTL_EXPORT_SYNC_FILE"} <= set(dma_buf_ioctls):
        raise SystemExit("missing dma-buf ioctl definitions")
    names += dma_buf_ioctls

    dma_heap = (uapi / "linux/dma-heap.h").read_text()
    dma_heap_ioctls = re.findall(r"^#define\s+(DMA_HEAP_IOCTL_\w+)\s+_IO[WR]*\(", dma_heap, re.M)
    if "DMA_HEAP_IOCTL_ALLOC" not in dma_heap_ioctls:
        raise SystemExit("missing dma-heap ioctl definitions")
    names += dma_heap_ioctls

    sync_file = (uapi / "linux/sync_file.h").read_text()
    sync_ioctls = re.findall(r"^#define\s+(SYNC_IOC_\w+)\s+_IO[WR]*\(", sync_file, re.M)
    if not {"SYNC_IOC_MERGE", "SYNC_IOC_FILE_INFO"} <= set(sync_ioctls):
        raise SystemExit("missing sync_file ioctl definitions")
    names += sync_ioctls

    return "".join(f"static const uint32_t ANZU_{name} = {name};\n" for name in names)


def run_bindgen(ref, work, wrapper_name, wrapper_src, types, vars_list, extra_args=(), allows=None):
    if allows is None:
        allows = "non_camel_case_types, clippy::missing_safety_doc"
    (work / wrapper_name).write_text(wrapper_src)
    bindings = subprocess.check_output([
        "bindgen", wrapper_name, "--use-core", "--generate", "types,vars",
        "--allowlist-type", "|".join(types), "--allowlist-var", "|".join(vars_list),
        *extra_args,
        "--no-prepend-enum-name", "--no-doc-comments", "--no-include-path-detection",
        "--rust-target", "1.85", "--rust-edition", "2024",
        "--wrap-unsafe-ops", "--formatter", "none",
        "--", "--target=aarch64-linux-android", "-nostdinc", "-I.",
        "-Ikernel/uapi/asm-arm64", *("-I" + path for path in INCLUDES),
    ], cwd=work, text=True)
    header = f"""// SPDX-License-Identifier: GPL-3.0-or-later
// @generated from bionic's libc/kernel/uapi and libc/include at {ref}.
// UAPI definitions are covered by GPL-2.0 WITH Linux-syscall-note.
// Regenerate with tools/gen-uapi.py --ref {ref}. Do not edit.
#![allow({allows})]

"""
    return subprocess.check_output(
        ["rustfmt", "--edition", "2024"], cwd=ROOT,
        input=(header + bindings.replace("ANZU_", "")).encode())


def generate(ref, work, cache_dir=None):
    fetch(ref, work, cache_dir=cache_dir)
    # Keep host headers out, including Clang's host stddef.h. The bionic
    # headers above need only size_t, using the target's built-in type.
    (work / "stddef.h").write_text("typedef __SIZE_TYPE__ size_t;\n")
    uapi = work / "kernel/uapi"
    uapi_rs = run_bindgen(
        ref,
        work,
        "wrapper.h",
        WRAPPER + constants(uapi),
        TYPES,
        VARS,
        extra_args=("--allowlist-file", ".*/asm-generic/termbits(-common)?\\.h"),
    )
    drm_rs = run_bindgen(
        ref,
        work,
        "drm_wrapper.h",
        DRM_WRAPPER + drm_constants(uapi),
        DRM_TYPES,
        DRM_VARS,
        allows="non_camel_case_types, non_upper_case_globals, clippy::missing_safety_doc",
    )
    return [(OUTPUT, uapi_rs), (DRM_OUTPUT, drm_rs)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", default=REF, help="bionic revision (default: %(default)s)")
    parser.add_argument("--cache", type=Path, help="directory to cache downloaded bionic tarballs")
    parser.add_argument("--check", action="store_true", help="fail if generated files would change")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", args.ref):
        parser.error("invalid bionic ref")
    try:
        with tempfile.TemporaryDirectory() as temp:
            outputs = generate(args.ref, Path(temp), cache_dir=args.cache)
    except TransientFetchError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(FETCH_TEMPFAIL)
    if args.check:
        stale = []
        for path, result in outputs:
            current = path.read_bytes() if path.exists() else b""
            if current != result:
                diff = difflib.unified_diff(
                    current.decode(errors="replace").splitlines(keepends=True),
                    result.decode(errors="replace").splitlines(keepends=True),
                    fromfile=str(path.relative_to(ROOT)),
                    tofile="generated",
                    n=2,
                )
                sys.stderr.writelines(list(diff)[:80])
                stale.append(str(path.relative_to(ROOT)))
        if stale:
            raise SystemExit(f"{', '.join(stale)} is stale; run tools/gen-uapi.py")
    else:
        for path, result in outputs:
            path.write_bytes(result)


if __name__ == "__main__":
    main()
