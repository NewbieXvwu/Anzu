#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs each guest test program through RUNNER and compares its output and
# exit status with the expected ones.
#   tests/guest/run.sh DIR RUNNER...
# RUNNER is called as `RUNNER PROGRAM ARGS...`, where PROGRAM is a path in
# DIR without extension. GUEST_TESTS lists NAME:STATUS pairs to run instead
# of the static programs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$1
shift
status=0
# queued exercises rt_tgsigqueueinfo on native Linux arm64 and translated macOS.
for t in ${GUEST_TESTS:-hello:7 hello-pie:7 bionic:3 files:0 signals:0 sigwait:0 threads:0 pthreads:0 forks:0 creds:0 events:0 sysregs:0}; do
    name=${t%%:*}
    want=${t#*:}
    set +e
    "$here/timeout.pl" 60 "$@" "$dir/$name" one "two words" \
        > "$dir/$name.out" 2> "$dir/$name.err"
    code=$?
    set -e
    ok=1
    if [ "$code" != "$want" ]; then
        echo "$name: exit status $code, expected $want"
        ok=0
    fi
    if ! diff -u "$here/$name.expected" "$dir/$name.out"; then
        ok=0
    fi
    if [ "$ok" = 1 ]; then
        echo "$name: ok"
    else
        sed "s/^/$name stderr: /" "$dir/$name.err"
        status=1
    fi
done
exit $status
