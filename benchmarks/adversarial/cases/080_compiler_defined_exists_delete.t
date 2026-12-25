#!/usr/bin/env perl
# META: module=compiler class=parity title=defined, exists, delete on hashes, arrays, nested containers, and &subs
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

my %h = (a => 0, b => "", c => undef);
ok(exists($h{c}) && !defined($h{c}), "key with undef value exists but is not defined");
ok(defined($h{a}) && defined($h{b}), "0 and empty string are defined");
ok(!exists($h{missing}) && !defined($h{missing}), "missing key neither exists nor defined");

my @a = (10, undef, 30);
ok(exists($a[1]) && !defined($a[1]), "array undef slot exists");
delete $a[1];
ok(!exists($a[1]), "deleted middle array element no longer exists");
is_num(scalar(@a), 3, "deleting middle array element preserves array length");

sub existing_sub { 1 }
sub declared_only;
ok(exists(&existing_sub) && defined(&existing_sub), "defined sub exists and is defined");
ok(exists(&declared_only) && !defined(&declared_only), "forward-declared sub exists but is not defined");
ok(!exists(&never_existed_xyz), "non-existent sub does not exist");

finish();
