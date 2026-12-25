#!/usr/bin/env perl
# META: module=compiler class=parity title=return from nested blocks, loops, eval, and bare return; context behavior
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

sub nested_ret {
    my ($n) = @_;
    for my $i (1..5) {
        while ($i == 3) {
            if ($n > 0) {
                return $i * $n;
            }
            last;
        }
    }
    return -1;
}
is_num(nested_ret(7), 21, "return from nested for/while/if");
is_num(nested_ret(0), -1, "fallthrough return");

sub bare_ret { return; }
my $sc = bare_ret();
my @li = bare_ret();
ok(!defined($sc), "bare return; yields undef in scalar context");
is_num(scalar(@li), 0, "bare return; yields empty list in list context");

sub ret_from_eval {
    eval {
        return "FROM_EVAL";
    };
    return "AFTER_EVAL";
}
# Note: in Perl, return inside eval {} returns from the eval block, NOT enclosing sub!
is(ret_from_eval(), "AFTER_EVAL", "return inside eval {} exits eval block, not enclosing sub");

my $ev = eval { return 77; 99 };
is_num($ev, 77, "return inside eval {} supplies eval result");

finish();
