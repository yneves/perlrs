#!/usr/bin/env perl
# META: module=vm class=parity title=Re-entrant recursive eval string and eval block 30 levels deep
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

sub rec_eval {
    my ($d) = @_;
    return 1 if $d <= 0;
    my $r = eval "my \$v = rec_eval($d - 1); \$v + $d";
    die $@ if $@;
    return $r;
}
is_num(rec_eval(25), 1 + 25 * 26 / 2, "25-deep recursive string eval exact sum");

sub err_nest {
    my ($d) = @_;
    if ($d <= 0) {
        die "leaf_boom\n";
    }
    eval { err_nest($d - 1); };
    my $err = $@;
    die "L$d(" . ($err =~ s/\n//r) . ")\n";
}
eval { err_nest(10); };
my $nested_err = $@;
my $ne_ok = ($nested_err =~ /^L10\(L9\(.*leaf_boom/) ? 1 : 0;
ok($ne_ok, "10-deep eval block unwinds and preserves \$@ at every level");

my $outer_err = "";
eval {
    eval { die "inner\n"; };
    my $saved = $@;
    eval { my $ok = 1 + 1; };
    is($@, "", "successful inner eval clears \$@");
    die "outer:$saved";
};
is($@, "outer:inner\n", "outer eval catches rethrown error cleanly");

finish();
