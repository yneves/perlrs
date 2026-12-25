#!/usr/bin/env perl
# META: module=security class=breaker title=embedded NUL-byte paths rejected across all fs ops (classic Perl truncates)
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $real = "$dir/real.txt";
open my $w, ">", $real or die $!;
print $w "sensitive";
close $w;

my $nul_path = "$real\x00.jpg";

print "1..7\n";
my $o = eval { open(my $fh, "<", $nul_path) };
print(!$o ? "ok 1 - open rejects NUL-byte path\n" : "not ok 1\n");

my @st = eval { stat($nul_path) };
print(@st == 0 ? "ok 2 - stat rejects NUL-byte path\n" : "not ok 2\n");

my $u = eval { unlink($nul_path) };
print((!$u && -f $real) ? "ok 3 - unlink rejects NUL-byte path and preserves real file\n" : "not ok 3\n");

my $rn = eval { rename($nul_path, "$dir/moved") };
print((!$rn && -f $real) ? "ok 4 - rename rejects NUL-byte path\n" : "not ok 4\n");

my $mk = eval { mkdir("$dir/bad\x00dir") };
print(!$mk ? "ok 5 - mkdir rejects NUL-byte path\n" : "not ok 5\n");

my $od = eval { opendir(my $dh, "$dir\x00/sub") };
print(!$od ? "ok 6 - opendir rejects NUL-byte path\n" : "not ok 6\n");

my $ch = eval { chmod(0777, $nul_path) };
print(!$ch ? "ok 7 - chmod rejects NUL-byte path\n" : "not ok 7\n");
