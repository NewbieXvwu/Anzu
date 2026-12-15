#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate a boot image without compiled code from the image's boot jars
with the Darwin dex2oat, into --out/arm64 (boot.art, boot.oat, boot.vdex);
the runtime finds it as -Ximage:--out/boot.art.

Exits 77 (skipped) without an unpacked image in ANZU_IMAGE_ROOTFS.
"""
import argparse
import os
import resource
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_dalvikvm import BOOT_JARS, skip  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("--dex2oat", "--out"):
        ap.add_argument(name, required=True)
    ap.add_argument("--guest", action="store_true",
                    help="record guest APEX locations and check the CMC oat key")
    args = ap.parse_args()

    rootfs = os.environ.get("ANZU_IMAGE_ROOTFS")
    if not rootfs:
        skip("ANZU_IMAGE_ROOTFS is not set")
    apex = os.path.join(rootfs, "apex")
    jars = [os.path.join(apex, jar) for jar in BOOT_JARS]
    missing = [jar for jar in jars if not os.path.isfile(jar)]
    if missing:
        skip(f"not in the image: {', '.join(missing)}")

    shutil.rmtree(args.out, ignore_errors=True)
    root = os.path.join(args.out, "root")
    isa_dir = os.path.join(args.out, "arm64")
    os.makedirs(isa_dir)
    for name in ("system", "data"):
        os.makedirs(os.path.join(root, name))
    env = dict(os.environ,
               ANDROID_ROOT=os.path.join(root, "system"),
               ANDROID_DATA=os.path.join(root, "data"),
               ANDROID_ART_ROOT=os.path.join(apex, "com.android.art"),
               ANDROID_I18N_ROOT=os.path.join(apex, "com.android.i18n"),
               ANDROID_TZDATA_ROOT=os.path.join(apex, "com.android.tzdata"))
    # Read host files but store the exact locations the guest passes to ART.
    locations = ["/apex/" + jar for jar in BOOT_JARS] if args.guest else jars
    classpath = ":".join(jars)
    command = [args.dex2oat,
               "--runtime-arg", "-Xms64m", "--runtime-arg", "-Xmx512m",
               "--runtime-arg", "-Xbootclasspath:" + classpath,
               "--runtime-arg", "-Xbootclasspath-locations:" + ":".join(locations),
               *[f"--dex-file={jar}" for jar in jars],
               *[f"--dex-location={jar}" for jar in locations],
               "--image=" + os.path.join(isa_dir, "boot.art"),
               "--oat-file=" + os.path.join(isa_dir, "boot.oat"),
               # dex2oat asks for this with --single-image on a host; it matters
               # only for compiled code, and this image has none.
               "--single-image", "--force-allow-oj-inlines", "--image-format=uncompressed",
               "--instruction-set=arm64", "--compiler-filter=verify",
               "--base=0x70000000", "--android-root=" + os.path.join(root, "system"),
               "--avoid-storing-invocation", "-j4"]
    print(" ".join(command), flush=True)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    start = time.monotonic()
    result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=900)
    print(result.stdout)
    print(f"dex2oat exited {result.returncode} after {time.monotonic() - start:.1f} s")
    with open(os.path.join(args.out, "dex2oat.log"), "w") as log:
        log.write(result.stdout)
    if result.returncode != 0:
        return 1
    for name in ("boot.art", "boot.oat", "boot.vdex"):
        path = os.path.join(isa_dir, name)
        if not os.path.isfile(path):
            print(f"missing {path}")
            return 1
        size = os.path.getsize(path)
        if size == 0:
            print(f"empty {path}")
            return 1
        print(f"{name}: {size} bytes")
    if args.guest:
        with open(os.path.join(isa_dir, "boot.oat"), "rb") as oat:
            if b"concurrent-copying\0false\0" not in oat.read():
                print("missing concurrent-copying=false in guest boot.oat")
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
