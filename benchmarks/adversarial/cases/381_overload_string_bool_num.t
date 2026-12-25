#!/usr/bin/env perl
# META: module=stdlib class=parity title=overload stringification, bool, numification, <=>, cmp, and fallback
use strict;
use warnings;

{
    package Ver;
    use overload
        '""'   => sub { "v$_[0]->{n}" },
        '0+'   => sub { $_[0]->{n} },
        'bool' => sub { $_[0]->{n} > 0 },
        '<=>'  => sub { my ($a,$b,$sw) = @_; my $bv = ref($b)?$b->{n}:$b; $sw ? ($bv <=> $a->{n}) : ($a->{n} <=> $bv) },
        'cmp'  => sub { my ($a,$b,$sw) = @_; my $av = "v$a->{n}"; my $bv = "$b"; $sw ? ($bv cmp $av) : ($av cmp $bv) },
        fallback => 1;
    sub new { bless { n => $_[1] }, $_[0] }
}

print "1..6\n";
my $v0 = Ver->new(0);
my $v2 = Ver->new(2);
my $v5 = Ver->new(5);
print("$v2" eq "v2" ? "ok 1 - stringification\n" : "not ok 1\n");
print((!$v0 && $v2) ? "ok 2 - bool overload distinguishes 0 vs 2\n" : "not ok 2\n");
print(($v2 < $v5 && $v5 > $v2 && $v2 == 2 && $v2 != $v5) ? "ok 3 - fallback numeric comparisons from <=>\n" : "not ok 3\n");
print(($v2 eq "v2" && $v2 lt "v5" && $v5 gt $v2) ? "ok 4 - fallback string comparisons from cmp\n" : "not ok 4\n");
print((3 > $v2 && 1 < $v2) ? "ok 5 - swapped scalar comparisons\n" : "not ok 5\n");
print(($v2 + $v5) == 7 ? "ok 6 - fallback + uses 0+ numification\n" : "not ok 6\n");
