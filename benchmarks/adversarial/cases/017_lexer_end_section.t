#!/usr/bin/env perl
# META: module=lexer class=parity title=__END__ halts lexing cleanly while allowing arbitrary trailing content
use strict;
use warnings;

my $pkg = __PACKAGE__;
my $line = __LINE__;
my @lines = <main::DATA>;
chomp @lines;
my $fail = 0;
my @checks = (
    [$pkg eq "main", "__PACKAGE__ before __END__ is main"],
    [$line == 7, "__LINE__ tracks exact line number"],
    [scalar(@lines) == 3, "main::DATA reads lines after __END__"],
    [$lines[0] eq "alpha", "__END__ line 0"],
    [$lines[1] eq "unclosed 'quote \" and {{{", "garbage syntax after __END__ ignored"],
    [$lines[2] eq "omega", "__END__ line 2"],
);
print "1.." . scalar(@checks) . "\n";
for my $i (0 .. $#checks) {
    my $n = $i + 1;
    if ($checks[$i][0]) { print "ok $n - $checks[$i][1]\n"; }
    else                { print "not ok $n - $checks[$i][1]\n"; $fail++; }
}
exit($fail ? 1 : 0);
__END__
alpha
unclosed 'quote " and {{{
omega
