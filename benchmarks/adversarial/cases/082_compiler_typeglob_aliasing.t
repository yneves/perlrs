#!/usr/bin/env perl
# META: module=compiler class=parity title=Typeglob aliasing *alias = *orig across scalar, array, hash, and code slots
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

our $orig = 10;
our @orig = (1, 2, 3);
our %orig = (k => "v");
sub orig { $_[0] + 1 }

our ($alias, @alias, %alias);
*alias = *orig;

is_num($alias, 10, "glob alias shares scalar slot");
$alias = 42;
is_num($orig, 42, "mutating aliased scalar updates original");

push @alias, 4;
is(join(",", @orig), "1,2,3,4", "mutating aliased array updates original");

$alias{k2} = "v2";
is("$orig{k}:$orig{k2}", "v:v2", "mutating aliased hash updates original");

is_num(alias(41), 42, "glob alias shares code slot");

our $only_s = 99;
our $partial;
*partial = \$only_s;
$partial = 101;
is_num($only_s, 101, "selective scalar ref glob assignment aliases only scalar slot");

finish();
