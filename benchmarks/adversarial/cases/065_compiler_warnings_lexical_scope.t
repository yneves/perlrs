#!/usr/bin/env perl
# META: module=compiler class=parity title=Lexical use/no warnings categories verified via $SIG{__WARN__}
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

my @warns;
local $SIG{__WARN__} = sub { push @warns, $_[0]; };

{
    use warnings 'uninitialized';
    my $u = undef;
    my $s = "x" . $u;
}
is_num(scalar(@warns), 1, "uninitialized warning fires when enabled");

@warns = ();
{
    no warnings 'uninitialized';
    my $u = undef;
    my $s = "x" . $u;
    my $n = $u + 1;
}
is_num(scalar(@warns), 0, "no warnings 'uninitialized' suppresses warnings in block");

@warns = ();
{
    no warnings 'numeric';
    my $n = "12abc" + 3;
    is_num($n, 15, "numeric coercion succeeds under no warnings 'numeric'");
}
is_num(scalar(@warns), 0, "no warnings 'numeric' silenced numeric warning");

@warns = ();
{
    use warnings 'numeric';
    my $n = "12abc" + 3;
}
is_num(scalar(@warns), 1, "warnings 'numeric' restored and fires");

finish();
