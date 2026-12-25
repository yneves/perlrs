#!/usr/bin/env perl
# META: module=stdlib class=parity title=tied filehandle TIEHANDLE/PRINT/PRINTF/READLINE/GETC/EOF/CLOSE
use strict;
use warnings;

{
    package MemHandle;
    sub TIEHANDLE { bless { buf => "", pos => 0, closed => 0 }, shift }
    sub PRINT     { my $s = shift; $s->{buf} .= join("", @_); 1 }
    sub PRINTF    { my $s = shift; my $fmt = shift; $s->{buf} .= sprintf($fmt, @_); 1 }
    sub READLINE  {
        my $s = shift;
        return undef if $s->{pos} >= length($s->{buf});
        my $idx = index($s->{buf}, "\n", $s->{pos});
        if ($idx >= 0) {
            my $line = substr($s->{buf}, $s->{pos}, $idx - $s->{pos} + 1);
            $s->{pos} = $idx + 1;
            return $line;
        }
        my $rest = substr($s->{buf}, $s->{pos});
        $s->{pos} = length($s->{buf});
        return $rest;
    }
    sub GETC  { my $s = shift; return undef if $s->{pos} >= length($s->{buf}); substr($s->{buf}, $s->{pos}++, 1) }
    sub EOF   { $_[0]->{pos} >= length($_[0]->{buf}) ? 1 : 0 }
    sub CLOSE { $_[0]->{closed} = 1; 1 }
}

print "1..6\n";
tie *MH, "MemHandle";
print MH "line1\n";
printf MH "val=%03d\n", 42;
print(tied(*MH)->{buf} eq "line1\nval=042\n" ? "ok 1 - PRINT and PRINTF captured\n" : "not ok 1\n");

my $l1 = <MH>;
print($l1 eq "line1\n" ? "ok 2 - READLINE returns first line\n" : "not ok 2\n");
my $ch = getc(MH);
print($ch eq "v" ? "ok 3 - GETC reads single char\n" : "not ok 3\n");
my $l2 = <MH>;
print($l2 eq "al=042\n" ? "ok 4 - READLINE reads remainder of line 2\n" : "not ok 4\n");
print(eof(MH) ? "ok 5 - EOF true at end of buffer\n" : "not ok 5\n");
close(MH);
print(tied(*MH)->{closed} == 1 ? "ok 6 - CLOSE hook invoked\n" : "not ok 6\n");
