#!/usr/bin/env perl
# META: module=stdlib class=parity title=Cwd getcwd, cwd, abs_path, realpath with symlink resolution and chdir
use strict;
use warnings;

use Cwd qw(getcwd cwd abs_path realpath);
use File::Temp qw(tempdir);

print "1..5\n";
my $orig = getcwd();
print(defined($orig) && $orig =~ m{^/} && $orig eq cwd() ? "ok 1 - getcwd and cwd return absolute path\n" : "not ok 1\n");

my $dir = tempdir(CLEANUP => 1);
mkdir "$dir/real" or die $!;
symlink("$dir/real", "$dir/link") or die $!;

my $rp_real = realpath("$dir/real");
my $rp_link = abs_path("$dir/link");
print($rp_real eq $rp_link ? "ok 2 - abs_path resolves symlink to realpath\n" : "not ok 2\n");

chdir("$dir/real") or die $!;
my $in_real = getcwd();
print($in_real eq $rp_real ? "ok 3 - getcwd after chdir matches realpath\n" : "not ok 3\n");

chdir($orig) or die $!;
print(getcwd() eq $orig ? "ok 4 - chdir back restores original cwd\n" : "not ok 4\n");
print(abs_path("$dir/real/../real") eq $rp_real ? "ok 5 - abs_path collapses .. segments\n" : "not ok 5\n");
