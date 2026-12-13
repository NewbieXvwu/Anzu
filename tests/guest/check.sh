#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Translates, signs and runs the guest test programs on an Apple host and
# compares their output with the expected files.
#   tests/guest/check.sh ANZU GUEST_DIR [--tp stub|sme]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
anzu=$1
dir=$2
shift 2
status=0
"$anzu" translate "$@" "$dir/hello" -o "$dir/hello.anzu"
codesign -s - -f "$dir/hello.anzu"
set +e
perl -e 'alarm shift; exec @ARGV' 60 "$anzu" run "$dir/hello.anzu" one "two words" > "$dir/hello.out"
code=$?
set -e
if [ "$code" != 7 ]; then
    echo "hello: exit status $code, expected 7"
    status=1
fi
if diff -u "$here/hello.expected" "$dir/hello.out"; then
    echo "hello: output matches"
else
    status=1
fi
exit $status
