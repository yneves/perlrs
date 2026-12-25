#!/usr/bin/env perl
# META: module=compiler class=parity title=eval { } properly unwinds local globals, array/hash elems, and special vars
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

our $G = "orig";
our @A = (1, 2, 3);
our %H = (keep => "yes");

eval {
    local $G = "mutated";
    local $A[1] = 999;
    local $H{keep} = "no";
    local $H{temp} = "ephemeral";
    local $/ = "::";
    is("$G:$A[1]:$H{keep}:$H{temp}", "mutated:999:no:ephemeral", "locals visible inside eval");
    die "unwind_now\n";
};
is($@, "unwind_now\n", "exception propagated out of eval");
is($G, "orig", "local scalar restored after die");
is_num($A[1], 2, "local array elem restored after die");
is($H{keep}, "yes", "local existing hash elem restored after die");
ok(!exists($H{temp}), "local non-existent hash elem deleted after die");
is($/, "\n", "local \$/ restored after die");

finish();
