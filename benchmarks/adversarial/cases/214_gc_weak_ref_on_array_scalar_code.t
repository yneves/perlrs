#!/usr/bin/env perl
# META: module=gc class=parity title=weaken and isweak across array, scalar, code, and blessed refs
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..5\n";

my $arr  = [10, 20, 30];
my $val  = "hello";
my $sref = \$val;
my $cap  = 123;
my $code = sub { $cap };
my $obj  = bless { k => 1 }, "DemoWeak";

my ($wa, $ws, $wc, $wo) = ($arr, $sref, $code, $obj);
weaken($wa); weaken($ws); weaken($wc); weaken($wo);

print +(isweak($wa) && isweak($ws) && isweak($wc) && isweak($wo) ? "ok 1" : "not ok 1"), " - all 4 ref types weakened\n";
print +($wa->[1] == 20 && $$ws eq "hello" && ref($wc) eq "CODE" && $wo->{k} == 1 ? "ok 2" : "not ok 2"), " - all 4 weak refs inspect cleanly while live\n";

undef $arr; undef $code; undef $obj;
print +(!defined($wa) ? "ok 3" : "not ok 3"), " - weak array ref expired\n";
print +(!defined($wc) ? "ok 4" : "not ok 4"), " - weak code ref expired\n";
print +(!defined($wo) && defined($ws) ? "ok 5" : "not ok 5"), " - weak blessed ref expired while live scalar ref survived\n";
