#!/usr/bin/env perl
# META: module=builtins class=parity title=sprintf floating point %f, %e, %E, %g, %G, and hex float %a
use strict;
use warnings;

print "1..5\n";

print +(sprintf("%.3f", 3.14159) eq "3.142" ? "ok 1" : "not ok 1"), " - %.3f rounds accurately\n";
print +(sprintf("%.2e", 1234.5) eq "1.23e+03" && sprintf("%.2E", 0.0056) eq "5.60E-03" ? "ok 2" : "not ok 2"), " - %e and %E scientific notation exact\n";
print +(sprintf("%g %g", 12.3400, 0.000012) eq "12.34 1.2e-05" ? "ok 3" : "not ok 3"), " - %g trims trailing zeros and switches exponent cleanly\n";
print +(sprintf("%a", 1.5) =~ /^0x1\.8p\+0$/i ? "ok 4" : "not ok 4"), " - %a formats exact binary float 1.5\n";
print +(sprintf("%+08.2f", 3.5) eq "+0003.50" ? "ok 5" : "not ok 5"), " - combined sign + zero-pad + width + precision on float\n";
