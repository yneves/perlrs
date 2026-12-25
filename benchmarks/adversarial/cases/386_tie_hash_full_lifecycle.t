#!/usr/bin/env perl
# META: module=stdlib class=parity title=Tie::Hash STORE/FETCH/DELETE/EXISTS/FIRSTKEY/NEXTKEY/CLEAR/SCALAR
use strict;
use warnings;

use Tie::Hash;
{
    package OrderedHash;
    our @ISA = qw(Tie::StdHash);
    sub TIEHASH  { bless { d => {}, k => [], idx => 0 }, shift }
    sub STORE    { my ($s, $k, $v) = @_; push @{$s->{k}}, $k unless exists $s->{d}{$k}; $s->{d}{$k} = $v }
    sub FETCH    { $_[0]->{d}{$_[1]} }
    sub EXISTS   { exists $_[0]->{d}{$_[1]} }
    sub DELETE   { my ($s, $k) = @_; @{$s->{k}} = grep { $_ ne $k } @{$s->{k}}; delete $s->{d}{$k} }
    sub CLEAR    { $_[0]->{d} = {}; $_[0]->{k} = []; $_[0]->{idx} = 0 }
    sub FIRSTKEY { $_[0]->{idx} = 0; $_[0]->{k}[0] }
    sub NEXTKEY  { $_[0]->{idx}++; $_[0]->{k}[$_[0]->{idx}] }
    sub SCALAR   { scalar @{$_[0]->{k}} }
}

print "1..6\n";
tie my %h, "OrderedHash";
$h{first} = 1; $h{second} = 2; $h{third} = 3;
print(join(",", keys %h) eq "first,second,third" ? "ok 1 - FIRSTKEY/NEXTKEY preserve insertion order\n" : "not ok 1\n");
print(join(",", values %h) eq "1,2,3" ? "ok 2 - values follow tied key order\n" : "not ok 2\n");

my @pairs;
while (my ($k, $v) = each %h) { push @pairs, "$k=$v" }
print(join(";", @pairs) eq "first=1;second=2;third=3" ? "ok 3 - each iterates all pairs\n" : "not ok 3\n");

my $del = delete $h{second};
print(($del == 2 && !exists($h{second}) && exists($h{third})) ? "ok 4 - DELETE and EXISTS\n" : "not ok 4\n");
print(scalar(keys %h) == 2 ? "ok 5 - key count updated after delete\n" : "not ok 5\n");

%h = ();
print((!scalar(%h) && scalar(keys %h) == 0) ? "ok 6 - CLEAR and SCALAR on empty hash\n" : "not ok 6\n");
