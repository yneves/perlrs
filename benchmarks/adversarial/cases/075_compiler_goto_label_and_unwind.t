#!/usr/bin/env perl
# META: module=compiler class=parity title=goto LABEL forward/backward jumps, dead-code skip, and goto &sub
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

my @log;
{
    push @log, "enter";
    goto ESCAPE;
    push @log, "unreachable";
}
ESCAPE:
push @log, "after";
is(join("|", @log), "enter|after", "forward goto LABEL skips dead code in nested block");

my $i = 0;
my $sum = 0;
LOOP:
$i++;
$sum += $i;
goto LOOP if $i < 10;
is_num($sum, 55, "backward goto LABEL loop computes exact sum");

sub target_add { $_[0] + $_[1] }
sub tramp { @_ = ($_[0] * 2, $_[1]); goto &target_add; }
is_num(tramp(10, 22), 42, "goto &sub tail-calls with modified \@_");

finish();
