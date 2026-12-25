#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -w, -W, and -X warning switch control and $^W flag
use strict;
use warnings;

print "1..4\n";
my $o_w = qx("$^X" -w -e 'print "W=", \$^W, "\n"' 2>&1);
print($o_w eq "W=1\n" ? "ok 1 - -w sets \$^W to 1\n" : "not ok 1 - [$o_w]\n");

my $o_W = qx("$^X" -W -e 'no warnings; my \$u; my \$v = \$u + 1; print "DONE\n"' 2>&1);
print($o_W =~ /uninitialized/i && $o_W =~ /DONE/ ? "ok 2 - -W enforces warnings even over 'no warnings'\n" : "not ok 2 - [$o_W]\n");

my $o_X = qx("$^X" -X -e 'print "X=", (\$^W // 0), "\n"' 2>&1);
print($o_X eq "X=0\n" ? "ok 3 - -X leaves \$^W at 0\n" : "not ok 3 - [$o_X]\n");

my $o_warn = qx("$^X" -w -e 'my \$u; my \$v = \$u + 1;' 2>&1);
print($o_warn =~ /uninitialized/i ? "ok 4 - -w emits uninitialized warning on undef addition\n" : "not ok 4 - [$o_warn]\n");
