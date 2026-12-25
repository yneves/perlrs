#!/usr/bin/env perl
# META: module=cli class=parity title=CLI multiple -e expressions sharing state and exit code propagation
use strict;
use warnings;

sub run_x {
    open my $fh, "-|", $^X, @_ or die $!;
    my $out = do { local $/; <$fh> };
    close $fh;
    return ($? >> 8, $out);
}

print "1..5\n";
my ($rc1, $o1) = run_x("-e", 'my $x = 10;', "-e", '$x *= 4;', "-e", 'print "$x\n"');
print($rc1 == 0 && $o1 eq "40\n" ? "ok 1 - multiple -e share lexical scope\n" : "not ok 1 - rc=$rc1 o=[$o1]\n");

my ($rc2, $o2) = run_x("-e", 'our @a = (1,2,3);', "-e", 'push @a, 4;', "-e", 'print join(",", @a), "\n";');
print($rc2 == 0 && $o2 eq "1,2,3,4\n" ? "ok 2 - multiple -e mutate shared array\n" : "not ok 2 - [$o2]\n");

my ($rc3, $o3) = run_x("-e", 'print "hi";', "-e", 'exit 19;');
print($rc3 == 19 && $o3 eq "hi" ? "ok 3 - exit code from final -e propagated\n" : "not ok 3\n");

my ($rc4, $o4) = run_x("-e", 'print join(":", @ARGV), "\n";', "foo", "bar");
print($rc4 == 0 && $o4 eq "foo:bar\n" ? "ok 4 - args after -e passed in \@ARGV\n" : "not ok 4\n");

my ($rc5, $o5) = run_x("-e", 'BEGIN { print "B" }', "-e", 'print "M";', "-e", 'END { print "E\n" }');
print($rc5 == 0 && $o5 eq "BME\n" ? "ok 5 - BEGIN/main/END across -e chunks\n" : "not ok 5 - [$o5]\n");
