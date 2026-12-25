#!/usr/bin/env perl
# META: module=value class=parity title=ref(), Scalar::Util::reftype, blessed, refaddr, and re-blessing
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

use Scalar::Util qw(reftype blessed refaddr);

my $sc = 1;
my @ar = (1);
my %ha = (a => 1);
my $sr = \$sc;
my $rr = \$sr;
my $cr = sub { 1 };
my $re = qr/abc/;

is(ref($sr), "SCALAR", "ref scalar");
is(ref(\@ar), "ARRAY", "ref array");
is(ref(\%ha), "HASH", "ref hash");
is(ref($cr), "CODE", "ref code");
is(ref($rr), "REF", "ref to ref is REF");
is(ref($re), "Regexp", "ref qr// is Regexp");

my $obj = bless { a => 1 }, "FirstCls";
is(ref($obj), "FirstCls", "ref on blessed hash returns class");
is(blessed($obj), "FirstCls", "blessed() returns class");
is(reftype($obj), "HASH", "reftype() returns underlying HASH");
my $addr1 = refaddr($obj);

bless $obj, "SecondCls";
is(blessed($obj), "SecondCls", "re-blessing updates class");
is_num(refaddr($obj), $addr1, "refaddr unchanged after re-blessing");
ok(!defined(blessed(\%ha)), "blessed() returns undef on unblessed ref");

finish();
