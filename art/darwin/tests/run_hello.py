#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile Hello.java to dex and run it with dalvikvm on the image's boot
classpath, interpreter only, without a boot image.

Exits 77 (skipped) without an unpacked image in ANZU_IMAGE_ROOTFS, javac, or
d8 (ANZU_D8, else the newest Android SDK build-tools).
"""
import argparse
import glob
import os
import resource
import shutil
import subprocess
import sys
import tempfile

SKIP = 77
EXPECTED = ": 2 3 5 7 11 13 17 19 23 29"
BOOT_JARS = [
    "com.android.art/javalib/core-oj.jar",
    "com.android.art/javalib/core-libart.jar",
    "com.android.art/javalib/okhttp.jar",
    "com.android.art/javalib/bouncycastle.jar",
    "com.android.art/javalib/apache-xml.jar",
    "com.android.i18n/javalib/core-icu4j.jar",
    "com.android.conscrypt/javalib/conscrypt.jar",
]


def skip(reason):
    # CI sets ANZU_HELLO_REQUIRED so that a missing input fails the test.
    print(f"skipped: {reason}")
    sys.exit(1 if os.environ.get("ANZU_HELLO_REQUIRED") else SKIP)


def find_d8():
    if os.environ.get("ANZU_D8"):
        return os.environ["ANZU_D8"]
    for sdk in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")):
        if sdk:
            tools = sorted(glob.glob(os.path.join(sdk, "build-tools", "*", "d8")),
                           key=lambda p: [int(x) if x.isdigit() else 0
                                          for x in os.path.basename(os.path.dirname(p)).split(".")])
            if tools:
                return tools[-1]
    return shutil.which("d8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("--dalvikvm", "--libart", "--lib-dir", "--source", "--work"):
        ap.add_argument(name, required=True)
    args = ap.parse_args()

    rootfs = os.environ.get("ANZU_IMAGE_ROOTFS")
    if not rootfs:
        skip("ANZU_IMAGE_ROOTFS is not set")
    apex = os.path.join(rootfs, "apex")
    jars = [os.path.join(apex, jar) for jar in BOOT_JARS]
    missing = [jar for jar in jars if not os.path.isfile(jar)]
    if missing:
        skip(f"not in the image: {', '.join(missing)}")
    javac, d8 = shutil.which("javac"), find_d8()
    if not javac or not d8:
        skip("javac or d8 not found")

    shutil.rmtree(args.work, ignore_errors=True)
    classes = os.path.join(args.work, "classes")
    os.makedirs(classes)
    subprocess.run([javac, "--release", "11", "-d", classes, args.source], check=True, timeout=120)
    subprocess.run([d8, "--min-api", "36", "--output", args.work,
                    os.path.join(classes, "Hello.class")], check=True, timeout=120)

    root = tempfile.mkdtemp(prefix="art-", dir=args.work)
    for name in ("system", "data"):
        os.mkdir(os.path.join(root, name))
    env = dict(os.environ,
               ANDROID_ROOT=os.path.join(root, "system"),
               ANDROID_DATA=os.path.join(root, "data"),
               ANDROID_ART_ROOT=os.path.join(apex, "com.android.art"),
               ANDROID_I18N_ROOT=os.path.join(apex, "com.android.i18n"),
               ANDROID_TZDATA_ROOT=os.path.join(apex, "com.android.tzdata"),
               DYLD_LIBRARY_PATH=args.lib_dir)
    command = [args.dalvikvm, "-XXlib:" + args.libart,
               "-Xbootclasspath:" + ":".join(jars),
               "-Ximage:" + os.path.join(root, "none", "boot.art"), "-Xnoimage-dex2oat",
               "-Xint", "-Xusejit:false", "-Xcheck:jni", "-Xms16m", "-Xmx128m",
               "-Djava.library.path=" + args.lib_dir,
               "-cp", os.path.join(args.work, "classes.dex"), "Hello"]
    print(" ".join(command), flush=True)
    # A crash during startup must not leave a core file the size of the heap.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    result = subprocess.run(command, env=env, cwd=root, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=90)
    print(result.stdout)
    with open(os.path.join(args.work, "dalvikvm.log"), "w") as log:
        log.write(result.stdout)
    if result.returncode != 0 or ("Hello from ART on" not in result.stdout
                                   or EXPECTED not in result.stdout):
        print(f"dalvikvm exited {result.returncode}; expected {EXPECTED!r}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
