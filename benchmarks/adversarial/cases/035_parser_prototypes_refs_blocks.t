#!/usr/bin/env perl
# META: module=parser class=parity title=Block (&@) and reference (\@ \% \%@) prototypes plus & bypass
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

sub my_map (&@) {
    my $code = shift;
    my @out;
    for (@_) {
        push @out, $code->();
    }
    return @out;
}
my @doubled = my_map { $_ * 2 } 1, 2, 3, 4;
is(join(",", @doubled), "2,4,6,8", "(&@) prototype parses bare block first arg");

sub push_double (\@@) {
    my ($aref, @vals) = @_;
    push @$aref, map { $_ * 2 } @vals;
}
my @target = (1);
push_double(@target, 5, 6);
is(join(",", @target), "1,10,12", "(\\@@) passes array by reference automatically");

sub merge_hash (\%@) {
    my ($href, %extra) = @_;
    $href->{$_} = $extra{$_} for keys %extra;
}
my %h = (a => 1);
merge_hash(%h, b => 2, c => 3);
is("$h{a}:$h{b}:$h{c}", "1:2:3", "(\\%@) passes hash by reference automatically");

sub scalar_only ($) { scalar(@_) . ":" . $_[0] }
is(&scalar_only(10, 20, 30), "3:10", "&sub(...) bypasses prototype enforcement");

finish();
