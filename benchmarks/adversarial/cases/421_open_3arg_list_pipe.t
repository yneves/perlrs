#!/usr/bin/env perl
# META: module=platform class=parity title=3-arg list-form open '-|' avoids shell metacharacter injection
use strict;
use warnings;

print "1..4\n";
my $payload = 'hello; echo INJECTED; $(id) `uname` $HOME';
open(my $fh, "-|", $^X, "-e", 'print "ARG=", $ARGV[0], "\n"', $payload) or die "open 3-arg: $!";
my $out = do { local $/; <$fh> };
my $ok = close($fh);
print($ok && $? == 0 ? "ok 1 - 3-arg list pipe exited cleanly\n" : "not ok 1\n");
print($out eq "ARG=$payload\n" ? "ok 2 - shell metacharacters passed verbatim without expansion\n" : "not ok 2 - got [$out]\n");
print($out !~ /INJECTED/ || $out eq "ARG=$payload\n" ? "ok 3 - no extra shell command executed\n" : "not ok 3\n");

open(my $fh2, "-|", $^X, "-e", 'print scalar(@ARGV), ":", join("|", @ARGV), "\n"', "a b", "c*d", "'e'") or die $!;
my $o2 = <$fh2>;
close($fh2);
print($o2 eq "3:a b|c*d|'e'\n" ? "ok 4 - spaces, globs, and quotes preserved across argv\n" : "not ok 4 - got [$o2]\n");
