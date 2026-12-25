#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=telldir snapshot, seekdir restore, and rewinddir full replay
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
for my $i (1..8) {
    open my $fh, ">", "$dir/f$i.txt" or die $!;
    print $fh $i;
    close $fh;
}

print "1..5\n";
opendir(my $dh, $dir) or die $!;
my @first_pass;
while (defined(my $e = readdir($dh))) {
    push @first_pass, $e;
}
print(@first_pass == 10 ? "ok 1 - initial pass saw 10 entries\n" : "not ok 1 - got " . scalar(@first_pass) . "\n");

rewinddir($dh);
my @second_pass;
while (defined(my $e = readdir($dh))) {
    push @second_pass, $e;
}
print(join("|", sort @first_pass) eq join("|", sort @second_pass) ? "ok 2 - rewinddir replays identical set\n" : "not ok 2\n");

rewinddir($dh);
my $e0 = readdir($dh);
my $e1 = readdir($dh);
my $pos = telldir($dh);
my $e2 = readdir($dh);
my $e3 = readdir($dh);
print(defined($pos) && defined($e2) && defined($e3) ? "ok 3 - telldir captured valid mid-stream position\n" : "not ok 3\n");

seekdir($dh, $pos);
my $e2_again = readdir($dh);
my $e3_again = readdir($dh);
print(defined($e2_again) && $e2_again eq $e2 ? "ok 4 - seekdir restored exact next entry\n" : "not ok 4\n");
print(defined($e3_again) && $e3_again eq $e3 ? "ok 5 - subsequent entry after seekdir matches\n" : "not ok 5\n");
closedir($dh);
