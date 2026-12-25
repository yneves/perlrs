#!/usr/bin/env perl
# META: module=cli class=parity title=shebang line switch parsing (-w, -l, -s) inside script files
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $sc1 = "$dir/shebang_wl.pl";
open my $w1, ">", $sc1 or die $!;
print $w1 "#!/usr/bin/perl -wl\nprint 'W=' . \$^W;\nprint 'L_OK';\n";
close $w1;

my $sc2 = "$dir/shebang_s.pl";
open my $w2, ">", $sc2 or die $!;
print $w2 "#!/usr/bin/perl -s\nprint \"mode=\$mode\";\n";
close $w2;

print "1..4\n";
open my $fh1, "-|", $^X, $sc1 or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print(($? >> 8) == 0 ? "ok 1 - shebang -wl script exited 0\n" : "not ok 1\n");
print($o1 eq "W=1\nL_OK\n" ? "ok 2 - shebang -w and -l applied\n" : "not ok 2 - [$o1]\n");

open my $fh2, "-|", $^X, $sc2, "-mode=fast" or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print(($? >> 8) == 0 ? "ok 3 - shebang -s script exited 0\n" : "not ok 3\n");
print($o2 eq "mode=fast" ? "ok 4 - shebang -s parsed -mode=fast\n" : "not ok 4 - [$o2]\n");
