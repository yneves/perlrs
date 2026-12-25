#!/usr/bin/env perl
# META: module=compiler class=parity title=use/no strict refs/vars/subs strictly lexically scoped to blocks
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

no warnings 'once';
our $sym_target = 77;
my $name = "sym_target";

eval { my $v = $$name; };
ok($@ =~ /strict refs|symbolic/i, "strict refs blocks symbolic deref by default");

{
    no strict 'refs';
    is_num($$name, 77, "no strict 'refs' permits symbolic deref inside block");
}

eval { my $v = $$name; };
ok($@ =~ /strict refs|symbolic/i, "strict refs automatically restored after block");

my $r1 = eval 'use strict "vars"; $undeclared_xyz = 1;';
ok(!$r1 && $@, "strict vars rejects undeclared variable in eval");

my $r2 = eval 'no strict "vars"; $undeclared_ok_var = 19; $undeclared_ok_var;';
is_num($r2, 19, "no strict vars allows dynamic package global in eval");

my $r3 = eval 'no strict "subs"; my $b = BAREWORD_OK; $b;';
is($r3, "BAREWORD_OK", "no strict subs allows bareword string");

finish();
