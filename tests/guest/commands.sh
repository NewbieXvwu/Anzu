#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs each line of commands.list (a guest path and its arguments, quoted
# as in sh) through RUNNER and compares the output and exit statuses with
# commands.expected.
#   tests/guest/commands.sh OUT RUNNER...
# RUNNER is called as `RUNNER GUEST_PATH ARGS...`; OUT receives the output
# and each command's stderr.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
shift
: > "$out/commands.out"
: > "$out/commands.err"
while IFS= read -r line; do
    printf '$ %s\n' "$line" >> "$out/commands.out"
    printf '$ %s\n' "$line" >> "$out/commands.err"
    set +e
    eval "perl -e 'alarm shift; exec @ARGV' 30 \"\$@\" $line" \
        >> "$out/commands.out" 2>> "$out/commands.err" < /dev/null
    code=$?
    set -e
    [ "$code" = 0 ] || echo "[exit $code]" >> "$out/commands.out"
done < "$here/commands.list"
if diff -u "$here/commands.expected" "$out/commands.out"; then
    echo "commands: ok"
else
    cat "$out/commands.err"
    exit 1
fi
