#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs each line of commands.list (a guest path and its arguments, quoted
# as in sh) through RUNNER and compares the output and exit statuses with
# commands.expected.
#   tests/guest/commands.sh OUT RUNNER...
# COMMANDS names another list and expected pair (default: commands).
# RUNNER is called as `RUNNER GUEST_PATH ARGS...`; OUT receives the output
# and each command's stderr.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
shift
list=${COMMANDS:-commands}
: > "$out/$list.out"
: > "$out/$list.err"
while IFS= read -r line; do
    printf '$ %s\n' "$line" >> "$out/$list.out"
    printf '$ %s\n' "$line" >> "$out/$list.err"
    set +e
    eval "\"$here/timeout.pl\" 30 \"\$@\" $line" \
        >> "$out/$list.out" 2>> "$out/$list.err" < /dev/null
    code=$?
    set -e
    [ "$code" = 0 ] || echo "[exit $code]" >> "$out/$list.out"
done < "$here/$list.list"
if diff -u "$here/$list.expected" "$out/$list.out"; then
    echo "$list: ok"
else
    cat "$out/$list.err"
    exit 1
fi
