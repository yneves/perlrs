#!/usr/bin/env perl
# META: module=cli class=parity title=<<>> safe double-diamond opens metacharacter filenames literally
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $tricky = "$dir/ leading_space.txt";
my $pipe_name = "$dir/|not_a_pipe";
open my $w1, ">", $tricky or die $!; print $w1 "SPACE_OK\n"; close $w1;
open my $w2, ">", $pipe_name or die $!; print $w2 "PIPE_LITERAL_OK\n"; close $w2;

open my $fh, "-|", $^X, "-e", '
    my @out;
    while (<<>>) { chomp; push @out, $_; }
    print join("|", @out), "\n";
', $tricky, $pipe_name or die $!;
my $out = do { local $/; <$fh> }; close $fh;

print "1..3\n";
print(($? >> 8) == 0 ? "ok 1 - <<>> exited 0\n" : "not ok 1\n");
print($out eq "SPACE_OK|PIPE_LITERAL_OK\n" ? "ok 2 - <<>> read leading-space and pipe-named files literally\n" : "not ok 2 - [$out]\n");
print($out !~ /sh:/ ? "ok 3 - no shell invocation occurred\n" : "not ok 3\n");
