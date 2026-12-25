#!/usr/bin/env perl
# META: module=cli class=parity title=__DATA__ and __END__ sections read via <DATA> with tell(DATA)
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $sc1 = "$dir/with_data.pl";
open my $w1, ">", $sc1 or die $!;
print $w1 <<'SRC';
use strict;
my $pos0 = tell(DATA);
my @rows = map { chomp; $_ } <DATA>;
print "POS=", ($pos0 > 0 ? 1 : 0), "|", join(",", @rows), "\n";
__DATA__
row_one
row_two
row_three
SRC
close $w1;

my $sc2 = "$dir/with_end.pl";
open my $w2, ">", $sc2 or die $!;
print $w2 <<'SRC';
use strict;
my @rows = map { chomp; $_ } <main::DATA>;
print join(";", @rows), "\n";
__END__
end_alpha
end_beta
SRC
close $w2;

print "1..4\n";
open my $fh1, "-|", $^X, $sc1 or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print(($? >> 8) == 0 ? "ok 1 - __DATA__ script exited 0\n" : "not ok 1\n");
print($o1 eq "POS=1|row_one,row_two,row_three\n" ? "ok 2 - <DATA> and tell(DATA) exact\n" : "not ok 2 - [$o1]\n");

open my $fh2, "-|", $^X, $sc2 or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print(($? >> 8) == 0 ? "ok 3 - __END__ script exited 0\n" : "not ok 3\n");
print($o2 eq "end_alpha;end_beta\n" ? "ok 4 - <main::DATA> reads __END__ section\n" : "not ok 4 - [$o2]\n");
