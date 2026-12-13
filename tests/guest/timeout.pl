#!/usr/bin/perl
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs a command in its own process group and kills the whole group with
# SIGKILL after SECONDS. A guest may catch SIGALRM or any signal a plain
# alarm would send. Exits with the command's status, or 128 + signal.
#   tests/guest/timeout.pl SECONDS COMMAND ARGS...
use strict;
use warnings;
my $secs = shift;
my $pid = fork() // die "fork: $!";
if ($pid == 0) {
    setpgrp(0, 0);
    exec { $ARGV[0] } @ARGV or exit 127;
}
local $SIG{ALRM} = sub {
    print STDERR "timeout: killed after $secs s\n";
    kill 'KILL', -$pid;
};
alarm $secs;
waitpid($pid, 0);
my $st = $?;
alarm 0;
kill 'KILL', -$pid;
exit($st & 127 ? 128 + ($st & 127) : $st >> 8);
