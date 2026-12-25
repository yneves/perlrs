#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -T taint mode blocks tainted unlink/open/PATH and allows safe reads
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/safe.txt";
open my $init, ">", $f or die $!;
print $init "readable_under_T\n";
close $init;

print "1..4\n";
open my $fh1, "-|", $^X, "-T", "-e", '
    eval { unlink $ARGV[0] };
    print($@ =~ /Insecure dependency/ ? "BLOCKED_UNLINK\n" : "ALLOWED:$@\n");
', "$dir/does_not_exist" or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "BLOCKED_UNLINK\n" ? "ok 1 - -T blocks tainted unlink(\$ARGV[0])\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-T", "-e", '
    eval { open my $w, ">", $ARGV[0] };
    print($@ =~ /Insecure dependency/ ? "BLOCKED_OPEN\n" : "ALLOWED:$@\n");
', "$dir/newfile.txt" or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "BLOCKED_OPEN\n" ? "ok 2 - -T blocks tainted open(>)\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-T", "-e", '
    eval { open my $w, ">>", $ARGV[0] };
    print($@ =~ /Insecure dependency/ ? "BLOCKED_APPEND\n" : "ALLOWED:$@\n");
', "$dir/append.txt" or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "BLOCKED_APPEND\n" ? "ok 3 - -T blocks tainted open(>>)\n" : "not ok 3 - [$o3]\n");

open my $fh4, "-|", $^X, "-T", "-e", '
    open my $r, "<", $ARGV[0] or die $!;
    my $line = <$r>;
    close $r;
    print $line;
', $f or die $!;
my $o4 = do { local $/; <$fh4> }; close $fh4;
print($o4 eq "readable_under_T\n" ? "ok 4 - read-only open(<) succeeds under -T\n" : "not ok 4 - [$o4]\n");
