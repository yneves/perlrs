#!/usr/bin/env perl
# META: module=parser class=parity title=Deep autovivification chains vs non-autovivifying exists/delete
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

my $root;
$root->{a}[2]{b}[1]{c} = 42;
is_num($root->{a}[2]{b}[1]{c}, 42, "5-level mixed hash/array autovivification");
is(ref($root), "HASH", "root autovivified as HASH");
is(ref($root->{a}), "ARRAY", "level 2 autovivified as ARRAY");
is(ref($root->{a}[2]), "HASH", "level 3 autovivified as HASH");

my %clean;
ok(!exists($clean{nope}), "exists on missing key is false");
ok(!exists($clean{nope}), "exists did not autovivify top key");
is_num(scalar(keys %clean), 0, "hash remains empty after exists");

my $ar;
push @$ar, 10, 20;
is(join(",", @$ar), "10,20", "push autovivifies arrayref");

my %del = (a => 1, b => 2, c => 3);
my @gone = delete @del{qw(a c)};
is(join(",", @gone) . "|" . join(",", keys %del), "1,3|b", "slice delete returns values and leaves remaining");

finish();
