#!/usr/bin/env perl
# META: module=security class=breaker title=infinite direct & mutual sub recursion terminates cleanly without SIGSEGV
use strict;
use warnings;

print "1..4\n";
# Run infinite direct recursion in child $^X: perlrs stops cleanly at call stack limit
# without SIGSEGV/SIGABRT (exit 255, signal 0); classic Perl overflows stack/memory or hangs!
open my $fh1, "-|", $^X, "-e", 'BEGIN { open STDERR, ">&", \*STDOUT } sub f { f() } f()' or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
my $sig1 = $? & 127;
my $rc1  = $? >> 8;
print($sig1 == 0 ? "ok 1 - direct infinite recursion did not die from signal (sig=$sig1)\n" : "not ok 1 - sig=$sig1\n");
print($rc1 != 0 && $o1 =~ /recursion|stack|limit/i ? "ok 2 - direct recursion reported clean error\n" : "not ok 2 - rc=$rc1 [$o1]\n");

open my $fh2, "-|", $^X, "-e", 'BEGIN { open STDERR, ">&", \*STDOUT } sub a { b() } sub b { a() } a()' or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
my $sig2 = $? & 127;
my $rc2  = $? >> 8;
print($sig2 == 0 ? "ok 3 - mutual infinite recursion did not SIGSEGV (sig=$sig2)\n" : "not ok 3 - sig=$sig2\n");
print($rc2 != 0 && $o2 =~ /recursion|stack|limit/i ? "ok 4 - mutual recursion reported clean error\n" : "not ok 4 - rc=$rc2 [$o2]\n");
