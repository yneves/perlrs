#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM nested eval/die blessed exceptions, local restoration, and caller()
use strict;
use warnings;

our $STATE = "outer";

sub level2 {
    my ($flag) = @_;
    local $STATE = "level2";
    my @c = caller(1);
    die bless { code => 503, caller_sub => $c[3] }, "WasmErr" if $flag;
    return "ok";
}

sub level1 {
    my ($flag) = @_;
    local $STATE = "level1";
    return level2($flag);
}

print "1..5\n";
eval { level1(1) };
my $err = $@;
print(ref($err) eq "WasmErr" && $err->{code} == 503 ? "ok 1 - blessed exception caught in \$@\n" : "not ok 1\n");
print($err->{caller_sub} eq "main::level1" ? "ok 2 - caller(1) reported main::level1\n" : "not ok 2 - $err->{caller_sub}\n");
print($STATE eq "outer" ? "ok 3 - local \$STATE restored across multi-frame unwind\n" : "not ok 3 - $STATE\n");

my $v = eval {
    eval { die "inner\n" };
    return "caught:" . $@;
};
print($v eq "caught:inner\n" ? "ok 4 - nested eval/die isolation\n" : "not ok 4\n");
print(level1(0) eq "ok" ? "ok 5 - normal call succeeds post-unwind\n" : "not ok 5\n");
