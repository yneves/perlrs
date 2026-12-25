#!/usr/bin/env perl
# META: module=parser class=parity title=Regex =~ / !~ precedence, list capture, /g pos() loop, and chained s///r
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

my $s = "key1=10, key2=20, key3=30";
my ($k, $v) = $s =~ /(\w+)=(\d+)/;
is("$k:$v", "key1:10", "list context regex capture");

my @all;
while ($s =~ /(\w+)=(\d+)/g) {
    push @all, "$1:$2:" . pos($s);
}
is(join("|", @all), "key1:10:7|key2:20:16|key3:30:25", "/g loop tracks pos() accurately");

ok("hello" !~ /xyz/ && !("hello" !~ /ell/), "!~ negated match precedence");

my $orig = "  foo_bar_baz  ";
my $clean = $orig =~ s/^\s+//r =~ s/\s+$//r =~ s/_/ /gr;
is($clean, "foo bar baz", "chained non-destructive s///r pipeline");
is($orig, "  foo_bar_baz  ", "original string untouched by chained s///r");

finish();
