#!/usr/bin/env perl
# META: module=lexer class=parity title=Variable interpolation edge cases, slices, derefs, and list separator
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

my $a = "foo";
my @arr = (10, 20, 30);
my %h = (k => "val", "a-b" => "dash");
my $ref = { x => [7, 8, 9] };

is("${a}bar", "foobar", "braced scalar interpolation");
is("$arr[1]", "20", "array element interpolation");
is("$arr[-1]", "30", "negative array index interpolation");
is("$h{k}-$h{'a-b'}", "val-dash", "hash element interpolation");
is("$ref->{x}[2]", "9", "chained arrow deref interpolation");
is("$#arr", "2", "array last-index sigil interpolation");
is("@arr", "10 20 30", "array interpolation default separator");

{
    local $" = ",";
    is("@arr", "10,20,30", "array interpolation honors local \$\"");
    is("@arr[0,2]", "10,30", "array slice interpolation honors local \$\"");
}
is("\$a \@arr \\", '$a @arr \\', "escaped sigils and trailing backslash");

finish();
