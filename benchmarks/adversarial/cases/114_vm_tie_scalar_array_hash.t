#!/usr/bin/env perl
# META: module=vm class=parity title=Tied scalar, tied array, and tied hash full lifecycle dispatch
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

package TieS;
sub TIESCALAR { bless { v => $_[1], reads => 0, writes => 0 }, $_[0] }
sub FETCH { $_[0]->{reads}++; $_[0]->{v} }
sub STORE { $_[0]->{writes}++; $_[0]->{v} = $_[1] * 2 }

package TieA;
sub TIEARRAY { bless { a => [] }, $_[0] }
sub FETCH { $_[0]->{a}[$_[1]] }
sub STORE { $_[0]->{a}[$_[1]] = $_[2] + 1 }
sub FETCHSIZE { scalar(@{$_[0]->{a}}) }
sub PUSH { my $s = shift; push @{$s->{a}}, map { $_ + 1 } @_; }

package TieH;
sub TIEHASH { bless { h => {} }, $_[0] }
sub FETCH { $_[0]->{h}{lc $_[1]} }
sub STORE { $_[0]->{h}{lc $_[1]} = $_[2] }
sub EXISTS { exists $_[0]->{h}{lc $_[1]} }
sub DELETE { delete $_[0]->{h}{lc $_[1]} }
sub FIRSTKEY { my $a = scalar keys %{$_[0]->{h}}; each %{$_[0]->{h}} }
sub NEXTKEY { each %{$_[0]->{h}} }

package main;
my $ts_obj = tie my $s, "TieS", 5;
my $v1 = $s;
is_num($v1, 5, "tied scalar initial FETCH");
$s = 21;
my $v2 = $s;
is_num($v2, 42, "tied scalar STORE doubled value");
is("$ts_obj->{reads}:$ts_obj->{writes}", "2:1", "tied scalar read/write counters exact");

tie my @a, "TieA";
$a[0] = 10;
push @a, 20, 30;
is(join(",", @a), "11,21,31", "tied array STORE and PUSH");
is_num(scalar(@a), 3, "tied array FETCHSIZE");

tie my %h, "TieH";
$h{Foo} = 100;
$h{BAR} = 200;
is("$h{foo}:$h{bar}", "100:200", "case-insensitive tied hash FETCH/STORE");
my $ex_ok = exists($h{FOO}) ? 1 : 0;
ok($ex_ok, "tied hash EXISTS");
my $del = delete $h{foo};
is_num($del, 100, "tied hash DELETE returns old value");
ok(!exists($h{foo}) && join(",", keys %h) eq "bar", "tied hash FIRSTKEY/NEXTKEY after delete");

finish();
