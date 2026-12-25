#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=rename atomic overwrite and batch unlink return counts and errors
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
for my $n (qw(a b c d)) {
    open my $fh, ">", "$dir/$n" or die $!;
    print $fh "content_$n";
    close $fh;
}
mkdir "$dir/sub" or die $!;

print "1..6\n";
print(rename("$dir/a", "$dir/b") ? "ok 1 - rename overwrites existing target\n" : "not ok 1\n");
print((!-e "$dir/a" && -e "$dir/b") ? "ok 2 - source gone, target present\n" : "not ok 2\n");
open my $fh, "<", "$dir/b" or die $!;
my $txt = do { local $/; <$fh> };
close $fh;
print($txt eq "content_a" ? "ok 3 - target holds overwritten source data\n" : "not ok 3\n");

my $removed = unlink("$dir/b", "$dir/c", "$dir/missing_xyz", "$dir/d");
print($removed == 3 ? "ok 4 - unlink returns exact count of removed files (3)\n" : "not ok 4 - got $removed\n");
print((!-e "$dir/b" && !-e "$dir/c" && !-e "$dir/d") ? "ok 5 - all 3 files unlinked\n" : "not ok 5\n");
my $dir_rm = unlink("$dir/sub");
print(($dir_rm == 0 && -d "$dir/sub") ? "ok 6 - unlink refuses to remove directory\n" : "not ok 6\n");
rmdir "$dir/sub";
