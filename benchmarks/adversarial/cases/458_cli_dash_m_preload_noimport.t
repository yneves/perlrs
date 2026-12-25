#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -m preloads module without calling import() unless =args given
use strict;
use warnings;

print "1..4\n";
open my $fh1, "-|", $^X, "-mList::Util", "-e", 'print(defined(&main::sum) ? "IMP" : "NOIMP"); print ":", List::Util::sum(1,2,3), "\n"' or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "NOIMP:6\n" ? "ok 1 - -mList::Util loads module without importing\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-mScalar::Util=reftype", "-e", 'print reftype({}), "\n"' or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "HASH\n" ? "ok 2 - -mMod=sym imports requested symbol\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-mScalar::Util", "-e", 'print((defined(&main::blessed) ? "Y" : "N"), ":", Scalar::Util::reftype([]), "\n")' or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "N:ARRAY\n" ? "ok 3 - -mScalar::Util loads without importing blessed\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
