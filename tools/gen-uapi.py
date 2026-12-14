#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate crates/abi/src/uapi.rs from bionic's arm64 headers.

    cargo install bindgen-cli --version 0.73.2 --locked
    tools/gen-uapi.py [--ref BIONIC_REF] [--check]

Tested with libclang 19.1.7 and the repository's rustfmt. No NDK is needed.
"""
import argparse
import re
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "crates/abi/src/uapi.rs"
# Android 17, the bionic revision used by art/sources.json.
REF = "1e1721d77f0129d8c097bc7a745c65cece499ae1"
BIONIC = "https://android.googlesource.com/platform/bionic"
INCLUDES = ("kernel/uapi", "kernel/android/uapi", "include")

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
""".split()
VARS = """
    FUTEX2?_.* EFD_.* TFD_(TIMER_.*|CLOEXEC|NONBLOCK)
    EPOLL_CTL_.* EPOLL_CLOEXEC BINDER_TYPE_.* BINDER_BUFFER_FLAG_.*
    BINDER_CURRENT_PROTOCOL_VERSION ANZU_.*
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


def fetch(ref, dest):
    # The cleaned UAPI includes linux/compiler.h from kernel/android/uapi
    # and bits/{timespec,epoll_event}.h from libc/include.
    for path in INCLUDES:
        url = f"{BIONIC}/+archive/{ref}/libc/{path}.tar.gz"
        with urllib.request.urlopen(url, timeout=60) as response:
            with tarfile.open(fileobj=response, mode="r|gz") as archive:
                archive.extractall(dest / path, filter="data")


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
    return "".join(f"static const uint32_t ANZU_{name} = {name};\n" for name in names)


def generate(ref, work):
    fetch(ref, work)
    # Keep host headers out, including Clang's host stddef.h. The bionic
    # headers above need only size_t, using the target's built-in type.
    (work / "stddef.h").write_text("typedef __SIZE_TYPE__ size_t;\n")
    (work / "wrapper.h").write_text(WRAPPER + constants(work / "kernel/uapi"))
    bindings = subprocess.check_output([
        "bindgen", "wrapper.h", "--use-core", "--generate", "types,vars",
        "--allowlist-type", "|".join(TYPES), "--allowlist-var", "|".join(VARS),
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
#![allow(non_camel_case_types, clippy::missing_safety_doc)]

"""
    return subprocess.check_output(
        ["rustfmt", "--edition", "2024"], cwd=ROOT,
        input=(header + bindings.replace("ANZU_", "")).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", default=REF, help="bionic revision (default: %(default)s)")
    parser.add_argument("--check", action="store_true", help="fail if uapi.rs would change")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", args.ref):
        parser.error("invalid bionic ref")
    with tempfile.TemporaryDirectory() as temp:
        result = generate(args.ref, Path(temp))
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != result:
            raise SystemExit("crates/abi/src/uapi.rs is stale; run tools/gen-uapi.py")
    else:
        OUTPUT.write_bytes(result)


if __name__ == "__main__":
    main()
