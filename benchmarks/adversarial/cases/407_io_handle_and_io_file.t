#!/usr/bin/env perl
# META: module=stdlib class=parity title=IO::Handle and IO::File OO read/write/seek/tell/eof/flush lifecycle
use strict;
use warnings;

use IO::Handle;
use IO::File;
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/iofile.txt";

print "1..6\n";
my $w = IO::File->new($f, ">") or die "open w: $!";
$w->autoflush(1);
$w->print("line_one\n");
$w->printf("num=%d\n", 77);
print(defined($w->fileno) && $w->opened ? "ok 1 - IO::File opened with valid fileno\n" : "not ok 1\n");
$w->close;

my $r = IO::File->new($f, "<") or die "open r: $!";
my $l1 = $r->getline();
print($l1 eq "line_one\n" ? "ok 2 - getline reads first line\n" : "not ok 2\n");
my $pos = $r->tell();
print($pos == 9 ? "ok 3 - tell reports exact byte offset 9\n" : "not ok 3 - pos=$pos\n");

my $l2 = $r->getline();
print($l2 eq "num=77\n" ? "ok 4 - getline reads second line\n" : "not ok 4\n");
print($r->eof() ? "ok 5 - eof true after last line\n" : "not ok 5\n");

$r->seek(0, 0);
my @all = $r->getlines();
$r->close;
print(@all == 2 && $all[0] eq "line_one\n" && $all[1] eq "num=77\n" ? "ok 6 - seek(0,0) + getlines reads full file\n" : "not ok 6\n");
