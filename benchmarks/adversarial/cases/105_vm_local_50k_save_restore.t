#!/usr/bin/env perl
# META: module=vm class=breaker title=50,000 local save/restore operations with interleaved eval/die unwinds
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

our $S = 7;
our @ARR = (1, 2, 3);
our %MAP = (k => 10);

my $acc = 0;
for my $i (1 .. 25000) {
    local $S = $i;
    local $ARR[1] = $i * 2;
    local $MAP{k} = $i * 3;
    local $MAP{tmp} = 1;
    $acc += ($S & 7) + ($ARR[1] & 7);
}
is_num($S, 7, "scalar restored after 25k local iterations");
is_num($ARR[1], 2, "array elem restored after 25k local iterations");
is_num($MAP{k}, 10, "hash elem restored after 25k local iterations");
ok(!exists($MAP{tmp}), "ephemeral localized hash key deleted");

my $caught = 0;
for my $i (1 .. 5000) {
    eval {
        local $S = -1;
        local $MAP{k} = -1;
        die "e\n";
    };
    $caught++ if $@ eq "e\n" && $S == 7 && $MAP{k} == 10;
}
is_num($caught, 5000, "5,000 eval/die local unwinds all restored cleanly");

finish();
