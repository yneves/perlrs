#!/usr/bin/env perl
# META: module=intern class=parity title=Hash keys with NUL bytes, newlines, 4KB shared prefixes, and numeric strings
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

my $long_pre = "X" x 4096;
my %h = (
    "0"           => "zero",
    "00"          => "dblzero",
    "-0"          => "negzero",
    ""            => "empty",
    "a\0b"        => "nul1",
    "a\0c"        => "nul2",
    "a\nb"        => "nl",
    "${long_pre}1" => "long1",
    "${long_pre}2" => "long2",
);
is_num(scalar(keys %h), 9, "all 9 weird keys stored distinctly");
is("$h{'0'}:$h{'00'}:$h{'-0'}:$h{''}", "zero:dblzero:negzero:empty", "0, 00, -0, empty keys distinct");
is("$h{\"a\0b\"}:$h{\"a\0c\"}:$h{\"a\nb\"}", "nul1:nul2:nl", "NUL and newline keys distinct");
is("$h{\"${long_pre}1\"}:$h{\"${long_pre}2\"}", "long1:long2", "4KB keys differing only at last byte distinct");

finish();
