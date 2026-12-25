#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Full Unicode multi-char case folding for sharp-s and fi/fl/ff ligatures
use strict;
use warnings;
use utf8;

print "1..6\n";

print +("Straße" =~ /strasse/i ? "ok 1" : "not ok 1"), " - sharp-s matches ss under /i\n";
print +("STRASSE" =~ /straße/i ? "ok 2" : "not ok 2"), " - SS matches sharp-s under /i\n";
print +("ﬁle" =~ /FILE/i ? "ok 3" : "not ok 3"), " - fi ligature U+FB01 matches FI under /i\n";
print +("ﬂow" =~ /FLOW/i ? "ok 4" : "not ok 4"), " - fl ligature U+FB02 matches FL under /i\n";
print +("oﬀice" =~ /OFFICE/i ? "ok 5" : "not ok 5"), " - ff ligature U+FB00 matches FF under /i\n";
print +("oﬃce" =~ /OFFICE/i ? "ok 6" : "not ok 6"), " - ffi ligature U+FB03 matches FFI under /i\n";
