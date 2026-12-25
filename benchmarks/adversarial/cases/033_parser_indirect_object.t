#!/usr/bin/env perl
# META: module=parser class=parity title=Indirect object syntax for constructors, methods, print, and sort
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

package Widget;
sub new {
    my ($class, $x, $y) = @_;
    return bless { x => $x, y => $y }, $class;
}
sub sum {
    my ($self, $bonus) = @_;
    return $self->{x} + $self->{y} + ($bonus // 0);
}

package main;
my $w = new Widget 10, 20;
ok(ref($w) eq "Widget", "indirect object constructor new Widget 10, 20");
is_num((sum $w 5), 35, "indirect object method call sum \$w 5");
is_num($w->sum(5), 35, "direct method call matches indirect call");

my $buf = "";
open(my $fh, ">", \$buf) or die $!;
print $fh "hello";
my %handles = (out => $fh);
print { $handles{out} } " world";
close($fh);
is($buf, "hello world", "indirect filehandle and block filehandle in print");

sub rev_num { $b <=> $a }
my @sorted = sort rev_num 3, 1, 4, 1, 5;
is(join(",", @sorted), "5,4,3,1,1", "indirect comparator sub name in sort");

finish();
