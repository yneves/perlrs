#!/usr/bin/env perl
# META: module=parser class=parity title=given/when/default smartmatch dispatch with continue and nesting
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

use feature 'switch';
no warnings 'experimental::smartmatch';
no warnings 'numeric';

sub dispatch {
    my ($v) = @_;
    my $out = "";
    given ($v) {
        when (/^foo/)   { $out = "regex_foo"; }
        when ("fall")   { $out .= "A+"; continue; }
        when ("fall")   { $out .= "B"; }
        when (42)       { $out = "exact42"; }
        when ([1,2,3])  { $out = "in_list"; }
        default         { $out = "default"; }
    }
    return $out;
}
is(dispatch(42), "exact42", "given/when numeric match");
is(dispatch("foobar"), "regex_foo", "given/when regex match");
is(dispatch(2), "in_list", "given/when arrayref membership");
is(dispatch("fall"), "A+B", "given/when continue fallthrough");
is(dispatch("other"), "default", "given/when default clause");

my $nested = "";
given ("outer") {
    when ("outer") {
        given (99) {
            when (99) { $nested = "ok99"; }
        }
        $nested .= ":$_";
    }
}
is($nested, "ok99:outer", "nested given restores outer topic \$_");

finish();
