#!/usr/bin/env perl
# META: module=stdlib class=parity title=Tie::Scalar TIESCALAR/FETCH/STORE/UNTIE/DESTROY and operator mutations
use strict;
use warnings;

use Tie::Scalar;
my @log;
{
    package TrackedScalar;
    our @ISA = qw(Tie::Scalar);
    sub TIESCALAR { my ($c, $init) = @_; push @log, "TIE:$init"; bless { v => $init, reads => 0 }, $c }
    sub FETCH     { $_[0]->{reads}++; $_[0]->{v} }
    sub STORE     { push @log, "STORE:$_[1]"; $_[0]->{v} = $_[1] }
    sub UNTIE     { push @log, "UNTIE" }
    sub DESTROY   { push @log, "DESTROY" }
}

print "1..6\n";
{
    tie my $x, "TrackedScalar", 5;
    print(ref(tied($x)) eq "TrackedScalar" ? "ok 1 - tied() returns underlying object\n" : "not ok 1\n");
    $x += 10;
    $x .= "_ok";
    print($x eq "15_ok" ? "ok 2 - += and .= route through FETCH/STORE\n" : "not ok 2 - got $x\n");
    $x =~ s/ok/DONE/;
    print($x eq "15_DONE" ? "ok 3 - s/// mutates tied scalar via FETCH/STORE\n" : "not ok 3\n");
    print(tied($x)->{reads} >= 4 ? "ok 4 - FETCH count tracked accurately\n" : "not ok 4\n");
    untie $x;
    print(!defined(tied($x)) ? "ok 5 - untie disconnects tie\n" : "not ok 5\n");
}
print((grep { $_ eq "UNTIE" } @log) && (grep { $_ eq "DESTROY" } @log)
    ? "ok 6 - UNTIE and DESTROY hooks both fired\n" : "not ok 6 - @log\n");
