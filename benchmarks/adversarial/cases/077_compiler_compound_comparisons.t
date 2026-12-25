#!/usr/bin/env perl
# META: module=compiler class=parity title=Compound relational, string, <=> / cmp comparisons and short-circuiting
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

ok((1 < 2 && 2 < 3 && 3 < 4), "compound numeric < all true");
ok(!(1 < 3 && 3 < 2 && 2 < 4), "compound numeric < false in middle");
ok((1 <= 2 && 2 <= 2 && 2 < 5 && 5 == 5), "mixed compound <= < ==");
ok(('a' lt 'b' && 'b' lt 'c' && 'c' le 'c'), "compound string lt/le");
is_num((5 <=> 10) + (10 <=> 10) + (10 <=> 5), 0, "<=> trichotomy sums to 0");
is_num(('a' cmp 'b') + ('b' cmp 'b') + ('b' cmp 'a'), 0, "cmp trichotomy sums to 0");

my $side = 0;
sub bump { $side++; return $_[0]; }
my $res = (10 < 5 && 5 < bump(20));
ok(!$res, "compound comparison returns false when first pair fails");
is_num($side, 0, "compound comparison short-circuits without evaluating RHS");

my $res2 = (1 < bump(5) && 5 < bump(10));
ok($res2, "compound comparison evaluates both sides when true");
is_num($side, 2, "each operand evaluated once when chain succeeds");

finish();
