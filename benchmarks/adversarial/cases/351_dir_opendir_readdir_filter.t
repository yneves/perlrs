#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=opendir, readdir list vs scalar context, hidden files, and closedir
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
for my $n (qw(.hidden alpha beta gamma)) {
    open my $fh, ">", "$dir/$n" or die $!;
    print $fh $n;
    close $fh;
}

print "1..5\n";
opendir(my $dh, $dir) or die "opendir: $!";
my @raw = readdir($dh);
my @all = sort @raw;
print(closedir($dh) ? "ok 1 - closedir succeeds\n" : "not ok 1\n");
print((grep { $_ eq "." } @all) && (grep { $_ eq ".." } @all) ? "ok 2 - dot and dotdot present\n" : "not ok 2\n");
my @non_dot = grep { $_ ne "." && $_ ne ".." } @all;
print(join(",", @non_dot) eq ".hidden,alpha,beta,gamma" ? "ok 3 - list readdir got all 4 entries\n" : "not ok 3 - @non_dot\n");

opendir(my $dh2, $dir) or die $!;
my @scalar_entries;
while (defined(my $e = readdir($dh2))) {
    push @scalar_entries, $e unless $e eq "." || $e eq "..";
}
closedir($dh2);
print(join(",", sort @scalar_entries) eq ".hidden,alpha,beta,gamma" ? "ok 4 - scalar readdir loop matches list\n" : "not ok 4\n");
my $bad = opendir(my $dh3, "$dir/does_not_exist");
print(!$bad ? "ok 5 - opendir missing dir fails cleanly\n" : "not ok 5\n");
