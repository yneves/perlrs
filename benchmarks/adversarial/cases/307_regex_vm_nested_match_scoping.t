#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Match variables $1, $2, and $& across nested calls and failed matches
use strict;
use warnings;

print "1..4\n";

sub inner_match {
    my ($str) = @_;
    $str =~ /(\w+)-(\d+)/;
    return "$1:$2:$&";
}

"outer_99" =~ /^([a-z]+)_(\d+)$/;
my $before = "$1/$2/$&";
my $nomatch = ("xyz" =~ /(\d+)/);
my $after_fail = "$1/$2/$&";
my $inner  = inner_match("inner-77");

print +($before eq "outer/99/outer_99" ? "ok 1" : "not ok 1"), " - outer match vars set accurately\n";
print +(!$nomatch && $after_fail eq "outer/99/outer_99" ? "ok 2" : "not ok 2"), " - failed match preserves previous \$1/\$2/\$&\n";
print +($inner eq "inner:77:inner-77" ? "ok 3" : "not ok 3"), " - inner sub captures its own match vars\n";

my $s = "k1=v1 k2=v2";
$s =~ s/(\w+)=(\w+)/my ($k, $v) = ($1, $2); inner_match("x-1"); "$v=$k"/ge;
print +($s eq "v1=k1 v2=k2" ? "ok 4" : "not ok 4"), " - s///ge with inner regex preserves saved captures cleanly\n";
