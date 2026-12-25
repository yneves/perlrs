#!/usr/bin/env perl
# META: module=platform class=parity title=fork + dual pipe bidirectional request-response IPC and waitpid
use strict;
use warnings;

$| = 1;
pipe(my $p2c_r, my $p2c_w) or die "pipe1: $!";
pipe(my $c2p_r, my $c2p_w) or die "pipe2: $!";
select((select($p2c_w), $| = 1)[0]);
select((select($c2p_w), $| = 1)[0]);

my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    close $p2c_w; close $c2p_r;
    while (my $line = <$p2c_r>) {
        chomp $line;
        my ($k, $v) = split /=/, $line;
        print $c2p_w uc($k) . ":" . ($v * 3) . "\n";
    }
    close $p2c_r; close $c2p_w;
    exit(17);
}
close $p2c_r; close $c2p_w;

print "1..5\n";
print $p2c_w "a=7\nb=11\nc=13\n";
close $p2c_w;

my @replies;
while (my $r = <$c2p_r>) { chomp $r; push @replies, $r; }
close $c2p_r;
my $reaped = waitpid($pid, 0);
my $rc = $? >> 8;

print($reaped == $pid ? "ok 1 - waitpid reaped exact child pid\n" : "not ok 1\n");
print($rc == 17 ? "ok 2 - child exit code 17 decoded from \$?\n" : "not ok 2 - rc=$rc\n");
print(@replies == 3 ? "ok 3 - received all 3 replies\n" : "not ok 3\n");
print($replies[0] eq "A:21" && $replies[1] eq "B:33" ? "ok 4 - first two transforms exact\n" : "not ok 4\n");
print($replies[2] eq "C:39" ? "ok 5 - third transform exact\n" : "not ok 5\n");
