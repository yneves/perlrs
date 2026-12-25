#!/usr/bin/env perl
# META: module=compiler class=parity title=wantarray propagation across direct, tail return, do, ternary, eval, scalar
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

sub probe {
    my $wa = wantarray();
    return !defined($wa) ? "VOID" : $wa ? "LIST" : "SCALAR";
}
my $void_seen = "";
sub probe_void {
    $void_seen = !defined(wantarray()) ? "VOID" : "OTHER";
}

sub tail_wrap  { probe() }
sub ret_wrap   { return probe() }
sub do_wrap    { do { probe() } }
sub tern_wrap  { 1 ? probe() : "nope" }
sub eval_wrap  { eval { probe() } }

probe_void();
is($void_seen, "VOID", "direct void context");

my $s1 = probe();
my ($l1) = probe();
is("$s1:$l1", "SCALAR:LIST", "direct scalar vs list context");

my $s2 = tail_wrap();
my ($l2) = tail_wrap();
is("$s2:$l2", "SCALAR:LIST", "implicit tail return propagates wantarray");

my $s3 = ret_wrap();
my ($l3) = ret_wrap();
is("$s3:$l3", "SCALAR:LIST", "explicit return propagates wantarray");

my $s4 = do_wrap();
my ($l4) = do_wrap();
is("$s4:$l4", "SCALAR:LIST", "do { } propagates wantarray");

my $s5 = tern_wrap();
my ($l5) = tern_wrap();
is("$s5:$l5", "SCALAR:LIST", "ternary propagates wantarray");

my $s6 = eval_wrap();
my ($l6) = eval_wrap();
is("$s6:$l6", "SCALAR:LIST", "eval { } propagates wantarray");

my @forced = (scalar(probe()));
is($forced[0], "SCALAR", "scalar() overrides list context");

finish();
