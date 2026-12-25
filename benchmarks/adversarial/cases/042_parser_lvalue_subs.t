#!/usr/bin/env perl
# META: module=parser class=parity title=Lvalue subroutines with assignment, compound ops, regex, and substr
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

my $store = 10;
sub get_store :lvalue { $store }

get_store() = 25;
is_num($store, 25, "direct assignment to :lvalue sub");

get_store() += 17;
is_num($store, 42, "compound += on :lvalue sub");

my $text = "hello world";
sub get_text :lvalue { $text }
get_text() =~ s/world/perl/;
is($text, "hello perl", "regex substitution on :lvalue sub");

sub mid_slice :lvalue {
    my ($sref) = @_;
    substr($$sref, 2, 3);
}
my $buf = "abcdefg";
mid_slice(\$buf) = "XYZ";
is($buf, "abXYZfg", ":lvalue sub returning substr lvalue");

my @arr = (1, 2, 3);
sub elem :lvalue { $arr[$_[0]] }
elem(1) = 99;
elem(2) *= 10;
is(join(",", @arr), "1,99,30", ":lvalue sub returning array element");

finish();
