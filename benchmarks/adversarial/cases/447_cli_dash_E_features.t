#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -E enabling say, state, fc and mixing with -e
use strict;
use warnings;

sub run_x {
    open my $fh, "-|", $^X, @_ or die $!;
    my $out = do { local $/; <$fh> };
    close $fh;
    return ($? >> 8, $out);
}

print "1..4\n";
my ($rc1, $o1) = run_x("-E", 'say "hello_E"');
print($rc1 == 0 && $o1 eq "hello_E\n" ? "ok 1 - -E enables say\n" : "not ok 1\n");

my ($rc2, $o2) = run_x("-E", 'sub nxt { state $n = 0; ++$n } say join(",", nxt(), nxt(), nxt())');
print($rc2 == 0 && $o2 eq "1,2,3\n" ? "ok 2 - -E enables state variables\n" : "not ok 2 - [$o2]\n");

my ($rc3, $o3) = run_x("-E", 'say fc("HeLLo")');
print($rc3 == 0 && $o3 eq "hello\n" ? "ok 3 - -E enables fc()\n" : "not ok 3 - [$o3]\n");

my ($rc4, $o4) = run_x("-E", 'my $v = undef // "fallback";', "-E", 'say $v');
print($rc4 == 0 && $o4 eq "fallback\n" ? "ok 4 - multiple -E expressions work together\n" : "not ok 4\n");
