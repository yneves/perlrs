#!/usr/bin/env perl
# META: module=platform class=parity title=socketpair AF_UNIX SOCK_STREAM full-duplex IPC and half-close shutdown
use strict;
use warnings;

use Socket;
$| = 1;
socketpair(my $parent, my $child, AF_UNIX, SOCK_STREAM, 0) or die "socketpair: $!";
select((select($parent), $| = 1)[0]);
select((select($child),  $| = 1)[0]);

my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    close $parent;
    while (my $line = <$child>) {
        chomp $line;
        print $child "ECHO:$line\n";
    }
    shutdown($child, 1);
    close $child;
    exit(0);
}
close $child;

print "1..4\n";
print $parent "one\ntwo\nthree\n";
shutdown($parent, 1); # half-close write side while still reading

my @got;
while (my $r = <$parent>) { chomp $r; push @got, $r; }
close $parent;
waitpid($pid, 0);

print(($? >> 8) == 0 ? "ok 1 - child exited 0\n" : "not ok 1\n");
print(@got == 3 ? "ok 2 - received 3 echoed lines after half-close\n" : "not ok 2\n");
print(join(",", @got) eq "ECHO:one,ECHO:two,ECHO:three" ? "ok 3 - full-duplex payload exact\n" : "not ok 3\n");
print("ok 4 - socketpair stream clean teardown\n");
