#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 04: Complete Forth Compiler & Bytecode VM in Pure Perl
# Supports colon definitions (: NAME ... ;), IF/ELSE/THEN, BEGIN/UNTIL, DO/LOOP,
# stack ops, variables, recursion, running prime counting + Fibonacci + factorial in Forth.

my %DICT;
my @STACK;
my @RSTACK;
my @OUT;
my %VARS;

sub compile_forth {
    my ($src) = @_;
    my @toks = grep { length($_) } split(/\s+/, $src);
    my $i = 0;
    my @top;
    while ($i < @toks) {
        my $t = uc($toks[$i++]);
        if ($t eq ':') {
            my $name = uc($toks[$i++]);
            my @body;
            my @cf_stack;
            while ($i < @toks) {
                my $w = uc($toks[$i++]);
                last if $w eq ';';
                if ($w eq 'IF') {
                    push @cf_stack, ['IF', scalar(@body)];
                    push @body, ['JZ', 0];
                } elsif ($w eq 'ELSE') {
                    my $f = pop @cf_stack;
                    push @cf_stack, ['ELSE', scalar(@body)];
                    push @body, ['JMP', 0];
                    $body[$f->[1]][1] = scalar(@body);
                } elsif ($w eq 'THEN') {
                    my $f = pop @cf_stack;
                    $body[$f->[1]][1] = scalar(@body);
                } elsif ($w eq 'BEGIN') {
                    push @cf_stack, ['BEGIN', scalar(@body)];
                } elsif ($w eq 'UNTIL') {
                    my $f = pop @cf_stack;
                    push @body, ['JZ', $f->[1]];
                } elsif ($w eq 'DO') {
                    push @body, ['DO'];
                    push @cf_stack, ['DO', scalar(@body)];
                } elsif ($w eq 'LOOP') {
                    my $f = pop @cf_stack;
                    push @body, ['LOOP', $f->[1]];
                } elsif ($w =~ /^-?\d+$/) {
                    push @body, ['LIT', int($w)];
                } else {
                    push @body, ['CALL', $w];
                }
            }
            $DICT{$name} = \@body;
        } elsif ($t eq 'VARIABLE') {
            my $vn = uc($toks[$i++]);
            $VARS{$vn} = 0;
            $DICT{$vn} = [['VAR', $vn]];
        } elsif ($t =~ /^-?\d+$/) {
            push @top, ['LIT', int($t)];
        } else {
            push @top, ['CALL', $t];
        }
    }
    return \@top;
}

sub exec_code {
    my ($code) = @_;
    my $ip = 0;
    my $len = scalar(@$code);
    while ($ip < $len) {
        my $ins = $code->[$ip++];
        my $op  = $ins->[0];
        if ($op eq 'LIT') {
            push @STACK, $ins->[1];
        } elsif ($op eq 'VAR') {
            push @STACK, $ins->[1];
        } elsif ($op eq 'JZ') {
            $ip = $ins->[1] unless pop @STACK;
        } elsif ($op eq 'JMP') {
            $ip = $ins->[1];
        } elsif ($op eq 'DO') {
            my $idx = pop @STACK;
            my $lim = pop @STACK;
            push @RSTACK, $lim, $idx;
        } elsif ($op eq 'LOOP') {
            my $idx = pop(@RSTACK) + 1;
            my $lim = $RSTACK[-1];
            if ($idx < $lim) {
                push @RSTACK, $idx;
                $ip = $ins->[1];
            } else {
                pop @RSTACK;
            }
        } elsif ($op eq 'CALL') {
            my $w = $ins->[1];
            if ($w eq '+')       { my $b = pop @STACK; $STACK[-1] += $b; }
            elsif ($w eq '-')    { my $b = pop @STACK; $STACK[-1] -= $b; }
            elsif ($w eq '*')    { my $b = pop @STACK; $STACK[-1] *= $b; }
            elsif ($w eq '/')    { my $b = pop @STACK; $STACK[-1] = int($STACK[-1] / $b); }
            elsif ($w eq 'MOD')  { my $b = pop @STACK; $STACK[-1] = $STACK[-1] % $b; }
            elsif ($w eq 'DUP')  { push @STACK, $STACK[-1]; }
            elsif ($w eq 'DROP') { pop @STACK; }
            elsif ($w eq 'SWAP') { ($STACK[-1], $STACK[-2]) = ($STACK[-2], $STACK[-1]); }
            elsif ($w eq 'OVER') { push @STACK, $STACK[-2]; }
            elsif ($w eq 'ROT')  { my ($a,$b,$c) = splice(@STACK, -3); push @STACK, $b, $c, $a; }
            elsif ($w eq '1+')   { $STACK[-1]++; }
            elsif ($w eq '1-')   { $STACK[-1]--; }
            elsif ($w eq '=')    { my $b = pop @STACK; $STACK[-1] = ($STACK[-1] == $b) ? 1 : 0; }
            elsif ($w eq '<')    { my $b = pop @STACK; $STACK[-1] = ($STACK[-1] < $b)  ? 1 : 0; }
            elsif ($w eq '>')    { my $b = pop @STACK; $STACK[-1] = ($STACK[-1] > $b)  ? 1 : 0; }
            elsif ($w eq '0=')   { $STACK[-1] = ($STACK[-1] == 0) ? 1 : 0; }
            elsif ($w eq 'I')    { push @STACK, $RSTACK[-1]; }
            elsif ($w eq '!')    { my $v = pop @STACK; $VARS{$v} = pop @STACK; }
            elsif ($w eq '@')    { my $v = pop @STACK; push @STACK, $VARS{$v}; }
            elsif ($w eq '.')    { push @OUT, pop(@STACK); }
            elsif (exists $DICT{$w}) {
                exec_code($DICT{$w});
            } else {
                die "Unknown Forth word: $w\n";
            }
        }
    }
}

my $program = <<'FORTH';
VARIABLE PCOUNT
VARIABLE PSUM

: SQUARE DUP * ;

: ISPRIME
  DUP 2 < IF DROP 0 ELSE
  DUP 2 = IF DROP 1 ELSE
  DUP 2 MOD 0= IF DROP 0 ELSE
    3
    BEGIN
      OVER OVER SQUARE < IF DROP DROP 1 1 ELSE
      OVER OVER MOD 0= IF DROP DROP 0 1 ELSE
        2 + 0
      THEN THEN
    UNTIL
  THEN THEN THEN ;

: COUNTPRIMES
  0 PCOUNT !
  0 PSUM !
  2000 2 DO
    I ISPRIME IF
      PCOUNT @ 1+ PCOUNT !
      PSUM @ I + PSUM !
    THEN
  LOOP
  PCOUNT @ . PSUM @ . ;

: FIB
  DUP 2 < IF ELSE
    1- DUP FIB SWAP 1- FIB +
  THEN ;

: FACT
  1 SWAP 1+ 1 DO I * LOOP ;

COUNTPRIMES
18 FIB .
12 FACT .
FORTH

my $entry = compile_forth($program);
exec_code($entry);
print "forth_out=", join(' ', @OUT), "\n";
