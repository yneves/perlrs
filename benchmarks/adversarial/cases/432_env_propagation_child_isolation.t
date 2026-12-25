#!/usr/bin/env perl
# META: module=platform class=parity title=%ENV set/modify/delete propagation to forked children and parent isolation
use strict;
use warnings;

$| = 1;
print "1..5\n";
$ENV{PERLRS_T432_A} = "alpha_val";
$ENV{PERLRS_T432_B} = "beta_val";
delete $ENV{PERLRS_T432_GONE};
END { delete $ENV{PERLRS_T432_A}; delete $ENV{PERLRS_T432_B}; }

my $pid1 = open(my $fh, "-|");
die $! unless defined $pid1;
if ($pid1 == 0) {
    print(($ENV{PERLRS_T432_A}//"") . "|" . ($ENV{PERLRS_T432_B}//"") . "|" . (exists($ENV{PERLRS_T432_GONE})?1:0) . "\n");
    $ENV{PERLRS_T432_A} = "mutated_in_child";
    $ENV{PERLRS_T432_CHILD_ONLY} = "child_secret";
    exit(0);
}
my $out = <$fh>;
close $fh;
$out = "" unless defined $out;
chomp $out;

print($out eq "alpha_val|beta_val|0" ? "ok 1 - %ENV propagated accurately to forked child\n" : "not ok 1 - got [$out]\n");
print($ENV{PERLRS_T432_A} eq "alpha_val" ? "ok 2 - child mutation did not leak to parent %ENV\n" : "not ok 2\n");
print(!exists($ENV{PERLRS_T432_CHILD_ONLY}) ? "ok 3 - child-only key absent in parent\n" : "not ok 3\n");

delete $ENV{PERLRS_T432_B};
my $pid2 = open(my $fh2, "-|");
die $! unless defined $pid2;
if ($pid2 == 0) {
    print exists($ENV{PERLRS_T432_B}) ? "YES\n" : "NO\n";
    exit(0);
}
my $o2 = <$fh2>; close $fh2;
print($o2 eq "NO\n" ? "ok 4 - delete %ENV key removed from child environment\n" : "not ok 4\n");

# Forked pipe child also sees updated %ENV value
$ENV{PERLRS_T432_A} = "updated_val";
pipe(my $r, my $w) or die $!;
my $pid3 = fork();
if ($pid3 == 0) {
    close $r;
    print $w $ENV{PERLRS_T432_A};
    close $w;
    exit(0);
}
close $w;
my $fork_val = do { local $/; <$r> };
close $r;
waitpid($pid3, 0);
print($fork_val eq "updated_val" ? "ok 5 - forked child inherited updated %ENV value\n" : "not ok 5\n");
