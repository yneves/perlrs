#!/usr/bin/env perl
# META: module=stdlib class=parity title=version parse/qv/stringify and Perl::OSType classification
use strict;
use warnings;

use version;
use Perl::OSType qw(os_type is_os_type);

print "1..5\n";
my $v1 = version->parse("1.23");
my $v2 = version->qv("v1.2.3");
print($v1->stringify() eq "1.23" ? "ok 1 - version->parse stringify\n" : "not ok 1\n");
print($v2->stringify() =~ /1\.2\.3/ ? "ok 2 - version->qv stringify\n" : "not ok 2\n");
print(version::is_strict("1.23") && version::is_lax("v1.2.3") ? "ok 3 - is_strict and is_lax\n" : "not ok 3\n");

my $ot = os_type();
print($ot eq "Unix" ? "ok 4 - os_type() reports Unix on darwin/linux\n" : "not ok 4 - got $ot\n");
print(is_os_type("Unix") && !is_os_type("Windows") ? "ok 5 - is_os_type predicate\n" : "not ok 5\n");
