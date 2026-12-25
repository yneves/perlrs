#!/usr/bin/env perl
# META: module=lexer class=parity title=#line directives overriding __LINE__, __FILE__, and caller()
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

#line 500 "virtual_file.pl"
my $l1 = __LINE__;
my $l2 = __LINE__;
is_num($l1, 500, "#line sets __LINE__ to 500");
is_num($l2, 501, "__LINE__ increments to 501 on next line");

sub report_caller {
    my ($pkg, $file, $line) = caller(0);
    return "$pkg|$file|$line";
}

#line 900 "another_mod.pm"
my $c = report_caller();
is($c, "main|another_mod.pm|900", "caller() reflects #line filename and line number");

package CustomNS;
my $p = __PACKAGE__;
package main;
is($p, "CustomNS", "__PACKAGE__ tracks current package");

finish();
