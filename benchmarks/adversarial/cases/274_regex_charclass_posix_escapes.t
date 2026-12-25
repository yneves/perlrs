#!/usr/bin/env perl
# META: module=regex_engine class=parity title=POSIX character classes and \Q...\E literal quoting
use strict;
use warnings;

print "1..5\n";

my @hex = ("0xDEADBEEF, 0x1234, zz" =~ /\b0x([[:xdigit:]]+)\b/g);
print +(join(",", @hex) eq "DEADBEEF,1234" ? "ok 1" : "not ok 1"), " - [[:xdigit:]] extracts hex literals\n";

my $punct = "a,b;c!d?e";
my @p = ($punct =~ /[[:punct:]]/g);
print +(join("", @p) eq ",;!?" ? "ok 2" : "not ok 2"), " - [[:punct:]] extracts punctuation\n";

my $raw = "price is \$10.50 (a+b)*[c]";
my $lit = '$10.50 (a+b)*[c]';
print +($raw =~ /\Q$lit\E/ ? "ok 3" : "not ok 3"), " - \\Q...\\E quotes all regex metacharacters\n";

my @nonsp = ("  foo\tbar\nbaz " =~ /[^[:space:]]+/g);
print +(join("|", @nonsp) eq "foo|bar|baz" ? "ok 4" : "not ok 4"), " - [^[:space:]]+ splits tokens cleanly\n";

my $alnum = "A1_b2-C3";
my @an = ($alnum =~ /[[:alnum:]]+/g);
print +(join(",", @an) eq "A1,b2,C3" ? "ok 5" : "not ok 5"), " - [[:alnum:]] excludes underscore and hyphen\n";
