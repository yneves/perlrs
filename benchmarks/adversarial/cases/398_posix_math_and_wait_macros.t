#!/usr/bin/env perl
# META: module=stdlib class=parity title=POSIX floor/ceil, wait status macros, signal & errno constants
use strict;
use warnings;

use POSIX qw(floor ceil :sys_wait_h :signal_h :errno_h);

print "1..6\n";
print(floor(3.9) == 3 && floor(-3.1) == -4 && floor(5.0) == 5 ? "ok 1 - POSIX::floor positive and negative\n" : "not ok 1\n");
print(ceil(3.1) == 4 && ceil(-3.9) == -3 && ceil(5.0) == 5 ? "ok 2 - POSIX::ceil positive and negative\n" : "not ok 2\n");

my $st_exit = 42 << 8;
print(WIFEXITED($st_exit) && WEXITSTATUS($st_exit) == 42 && !WIFSIGNALED($st_exit)
    ? "ok 3 - WIFEXITED and WEXITSTATUS decode exit 42\n" : "not ok 3\n");

my $st_sig = SIGTERM;
print(WIFSIGNALED($st_sig) && WTERMSIG($st_sig) == SIGTERM && !WIFEXITED($st_sig)
    ? "ok 4 - WIFSIGNALED and WTERMSIG decode SIGTERM\n" : "not ok 4\n");

print((SIGINT == 2 && SIGKILL == 9 && SIGTERM == 15 && WNOHANG > 0)
    ? "ok 5 - standard POSIX signal and WNOHANG constants\n" : "not ok 5\n");

print((ENOENT == 2 && EACCES == 13 && EINVAL == 22 && EEXIST == 17)
    ? "ok 6 - standard POSIX errno constants\n" : "not ok 6\n");
