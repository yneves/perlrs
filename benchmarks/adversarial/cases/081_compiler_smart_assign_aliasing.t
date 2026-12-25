#!/usr/bin/env perl
# META: module=compiler class=parity title=Self-referencing assignments, ($x=$y)=~s///, chomp(my $s=...), fib swap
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

my $orig = "hello world";
(my $copy = $orig) =~ s/world/perl/;
is("$orig|$copy", "hello world|hello perl", "(my \$copy = \$orig) =~ s/// mutates copy only");

chomp(my $line = "data\n");
is($line, "data", "chomp(my \$line = ...) strips newline on initialized lexical");

my ($a, $b) = (0, 1);
for (1..10) {
    ($a, $b) = ($b, $a + $b);
}
is("$a:$b", "55:89", "parallel list assignment Fibonacci step");

my @arr = (1, 2, 3);
@arr = (@arr, reverse @arr);
is(join(",", @arr), "1,2,3,3,2,1", "self-referencing array list assignment");

my %h = (x => 1, y => 2);
%h = (%h, y => 20, z => 30);
is("$h{x}:$h{y}:$h{z}", "1:20:30", "self-referencing hash assignment overrides key");

finish();
