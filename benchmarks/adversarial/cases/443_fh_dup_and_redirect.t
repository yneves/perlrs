#!/usr/bin/env perl
# META: module=platform class=parity title=filehandle duplication '>&' redirecting and restoring STDOUT cleanly
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $cap = "$dir/captured.txt";

open(my $saved_out, ">&", \*STDOUT) or die "save stdout: $!";
open(STDOUT, ">", $cap) or die "redir stdout: $!";
print "captured_line_1\n";
print "captured_line_2\n";
close(STDOUT);
open(STDOUT, ">&", $saved_out) or die "restore stdout: $!";
close($saved_out);

open my $r, "<", $cap or die $!;
my $got = do { local $/; <$r> };
close $r;

print "1..4\n";
print("ok 1 - STDOUT restored and printing TAP\n");
print($got eq "captured_line_1\ncaptured_line_2\n" ? "ok 2 - redirected output captured to file\n" : "not ok 2\n");

open my $f1, ">", "$dir/dup.txt" or die $!;
select((select($f1), $| = 1)[0]);
open my $f2, ">&", $f1 or die "dup f1: $!";
select((select($f2), $| = 1)[0]);
print $f1 "part1_";
print $f2 "part2";
close $f2;
close $f1;
open my $rf, "<", "$dir/dup.txt" or die $!;
my $dup_got = do { local $/; <$rf> };
close $rf;
print($dup_got eq "part1_part2" ? "ok 3 - duped fd shares file offset cleanly\n" : "not ok 3 - got [$dup_got]\n");
print(defined(fileno(\*STDOUT)) ? "ok 4 - STDOUT has valid fileno\n" : "not ok 4\n");
