#!/usr/bin/env perl
# META: module=stdlib class=parity title=File::Spec and File::Spec::Functions path algebra round-trips
use strict;
use warnings;

use File::Spec;
use File::Spec::Functions qw(catfile catdir canonpath abs2rel rel2abs file_name_is_absolute curdir updir rootdir devnull);

print "1..6\n";
print(File::Spec->catfile("a", "b", "c.txt") eq "a/b/c.txt" ? "ok 1 - catfile joins segments\n" : "not ok 1\n");
print(canonpath("/a//b///c/") eq "/a/b/c" ? "ok 2 - canonpath collapses repeated slashes\n" : "not ok 2 - " . canonpath("/a//b///c/") . "\n");
print(file_name_is_absolute("/usr/bin") && !file_name_is_absolute("rel/path") ? "ok 3 - file_name_is_absolute\n" : "not ok 3\n");
print(catdir("var", "log", "app") eq "var/log/app" ? "ok 4 - catdir joins directory segments\n" : "not ok 4\n");
print((curdir() eq "." && updir() eq ".." && rootdir() eq "/" && devnull() eq "/dev/null")
    ? "ok 5 - curdir/updir/rootdir/devnull constants\n" : "not ok 5\n");
print((abs2rel("/a/b/c/d", "/a/b") eq "c/d" && rel2abs("c/d", "/a/b") eq "/a/b/c/d")
    ? "ok 6 - abs2rel and rel2abs inverse round-trip\n" : "not ok 6\n");
