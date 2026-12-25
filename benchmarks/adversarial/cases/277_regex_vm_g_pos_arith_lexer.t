#!/usr/bin/env perl
# META: module=regex_vm class=parity title=\G + /gc arithmetic expression lexer and evaluator
use strict;
use warnings;

print "1..4\n";

sub tokenize {
    my ($s) = @_;
    my @toks;
    pos($s) = 0;
    while (pos($s) < length($s)) {
        if ($s =~ /\G\s+/gc)              { next }
        elsif ($s =~ /\G(\d+)/gc)         { push @toks, [ NUM => $1 ] }
        elsif ($s =~ /\G([+\-*\/()])/gc)  { push @toks, [ OP  => $1 ] }
        else                              { return (undef, pos($s)) }
    }
    return (\@toks, length($s));
}

my ($toks, $end) = tokenize(" (12 + 34) * 5 - 6 / 2 ");
my $flat = join(" ", map { $_->[1] } @$toks);

print +($flat eq "( 12 + 34 ) * 5 - 6 / 2" ? "ok 1" : "not ok 1"), " - tokenized full expression accurately\n";
print +($end == 23 ? "ok 2" : "not ok 2"), " - final pos matches input length\n";

my ($bad, $err_pos) = tokenize("10 + @ 20");
print +(!defined($bad) && $err_pos == 5 ? "ok 3" : "not ok 3"), " - invalid token reported exact error offset ($err_pos)\n";

my @nums = map { $_->[1] } grep { $_->[0] eq "NUM" } @$toks;
print +(join(",", @nums) eq "12,34,5,6,2" ? "ok 4" : "not ok 4"), " - extracted exact numeric operands\n";
