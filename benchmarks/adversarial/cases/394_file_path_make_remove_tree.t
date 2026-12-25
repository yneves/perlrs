#!/usr/bin/env perl
# META: module=stdlib class=parity title=File::Path make_path/mkpath and remove_tree/rmtree nested trees
use strict;
use warnings;

use File::Path qw(make_path remove_tree mkpath rmtree);
use File::Temp qw(tempdir);
my $base = tempdir(CLEANUP => 1);
my $deep = "$base/a/b/c/d";

print "1..5\n";
my $made = make_path($deep);
print((-d $deep && $made >= 1) ? "ok 1 - make_path creates 4 nested levels\n" : "not ok 1\n");

open my $fh, ">", "$deep/leaf.txt" or die $!;
print $fh "leaf";
close $fh;
mkpath("$base/a/sibling/x");
print(-d "$base/a/sibling/x" ? "ok 2 - mkpath creates sibling branch\n" : "not ok 2\n");

my $rm = remove_tree("$base/a");
print((!-e "$base/a" && $rm >= 1) ? "ok 3 - remove_tree removes full tree and files\n" : "not ok 3 - rm=$rm\n");

mkpath("$base/r1/r2");
rmtree("$base/r1");
print(!-e "$base/r1" ? "ok 4 - rmtree alias removes nested dir\n" : "not ok 4\n");
print(-d $base ? "ok 5 - parent tempdir intact\n" : "not ok 5\n");
