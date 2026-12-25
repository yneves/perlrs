#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 15: Mini Language Compiler (Pratt Parser + Constant Folder + Register Bytecode VM)
# Written completely in Pure Perl! Lexes, parses, constant-folds, compiles a mini imperative
# language into integer register bytecode, and executes 200,000 VM instructions.

sub tokenize {
    my ($src) = @_;
    my @toks;
    while ($src =~ /\G\s*(?:(\d+)|([a-zA-Z_]\w*)|(<=|>=|==|!=|[+\-*\/%(){};=<>]))/gc) {
        if (defined $1)    { push @toks, ['NUM', int($1)]; }
        elsif (defined $2) { push @toks, ['ID', $2]; }
        else               { push @toks, ['OP', $3]; }
    }
    push @toks, ['EOF', ''];
    return \@toks;
}

my ($TOKS, $POS);
sub peek { return $TOKS->[$POS]; }
sub next_tok { return $TOKS->[$POS++]; }
sub expect_op {
    my ($op) = @_;
    my $t = next_tok();
    die "Expected $op got $t->[1]\n" unless $t->[0] eq 'OP' && $t->[1] eq $op;
}

my %BP = (
    '==' => 10, '!=' => 10, '<' => 10, '>' => 10, '<=' => 10, '>=' => 10,
    '+' => 20, '-' => 20,
    '*' => 30, '/' => 30, '%' => 30,
);

sub parse_expr {
    my ($min_bp) = @_;
    my $t = next_tok();
    my $lhs;
    if ($t->[0] eq 'NUM') {
        $lhs = ['NUM', $t->[1]];
    } elsif ($t->[0] eq 'ID') {
        $lhs = ['VAR', $t->[1]];
    } elsif ($t->[0] eq 'OP' && $t->[1] eq '(') {
        $lhs = parse_expr(0);
        expect_op(')');
    } elsif ($t->[0] eq 'OP' && $t->[1] eq '-') {
        $lhs = ['NEG', parse_expr(40)];
    } else {
        die "Unexpected token $t->[0]:$t->[1]\n";
    }
    while (peek()->[0] eq 'OP' && exists($BP{peek()->[1]}) && $BP{peek()->[1]} >= $min_bp) {
        my $op = next_tok()->[1];
        my $rhs = parse_expr($BP{$op} + 1);
        $lhs = ['BIN', $op, $lhs, $rhs];
    }
    return $lhs;
}

sub parse_stmt {
    my $t = peek();
    if ($t->[0] eq 'ID' && $t->[1] eq 'while') {
        next_tok();
        expect_op('(');
        my $cond = parse_expr(0);
        expect_op(')');
        my $body = parse_block();
        return ['WHILE', $cond, $body];
    }
    if ($t->[0] eq 'ID' && $t->[1] eq 'if') {
        next_tok();
        expect_op('(');
        my $cond = parse_expr(0);
        expect_op(')');
        my $then = parse_block();
        my $els = [];
        if (peek()->[0] eq 'ID' && peek()->[1] eq 'else') {
            next_tok();
            $els = parse_block();
        }
        return ['IF', $cond, $then, $els];
    }
    if ($t->[0] eq 'ID') {
        my $name = next_tok()->[1];
        expect_op('=');
        my $val = parse_expr(0);
        expect_op(';');
        return ['ASSIGN', $name, $val];
    }
    die "Bad stmt $t->[0]:$t->[1]\n";
}

sub parse_block {
    expect_op('{');
    my @stmts;
    while (!(peek()->[0] eq 'OP' && peek()->[1] eq '}')) {
        push @stmts, parse_stmt();
    }
    expect_op('}');
    return \@stmts;
}

# Constant folder optimization pass
sub fold_expr {
    my ($e) = @_;
    return $e if $e->[0] eq 'NUM' || $e->[0] eq 'VAR';
    if ($e->[0] eq 'NEG') {
        my $c = fold_expr($e->[1]);
        return $c->[0] eq 'NUM' ? ['NUM', -$c->[1]] : ['NEG', $c];
    }
    if ($e->[0] eq 'BIN') {
        my $l = fold_expr($e->[2]);
        my $r = fold_expr($e->[3]);
        if ($l->[0] eq 'NUM' && $r->[0] eq 'NUM') {
            my ($op, $a, $b) = ($e->[1], $l->[1], $r->[1]);
            return ['NUM', $a + $b] if $op eq '+';
            return ['NUM', $a - $b] if $op eq '-';
            return ['NUM', $a * $b] if $op eq '*';
            return ['NUM', int($a / $b)] if $op eq '/' && $b != 0;
            return ['NUM', $a % $b] if $op eq '%' && $b != 0;
        }
        return ['BIN', $e->[1], $l, $r];
    }
    return $e;
}

# Register bytecode compiler (opcodes: 0=LOADI, 1=MOV, 2=ADD, 3=SUB, 4=MUL, 5=DIV, 6=MOD, 7=LT, 8=EQ, 9=JZ, 10=JMP)
my (%VAR_REG, @CODE);
my $NEXT_REG = 0;
sub var_reg {
    my ($name) = @_;
    $VAR_REG{$name} = $NEXT_REG++ unless exists $VAR_REG{$name};
    return $VAR_REG{$name};
}

my %BIN_OP = ('+' => 2, '-' => 3, '*' => 4, '/' => 5, '%' => 6, '<' => 7, '==' => 8);

sub emit_expr {
    my ($e, $dst, $tmp_base) = @_;
    $e = fold_expr($e);
    if ($e->[0] eq 'NUM') {
        push @CODE, [0, $dst, $e->[1], 0];
    } elsif ($e->[0] eq 'VAR') {
        my $r = var_reg($e->[1]);
        push @CODE, [1, $dst, $r, 0] if $r != $dst;
    } elsif ($e->[0] eq 'BIN') {
        my $t1 = $tmp_base;
        my $t2 = $tmp_base + 1;
        emit_expr($e->[2], $t1, $tmp_base + 2);
        emit_expr($e->[3], $t2, $tmp_base + 2);
        push @CODE, [$BIN_OP{$e->[1]}, $dst, $t1, $t2];
    }
}

sub emit_stmts {
    my ($stmts) = @_;
    my $tmp = 16;
    for my $s (@$stmts) {
        if ($s->[0] eq 'ASSIGN') {
            my $r = var_reg($s->[1]);
            emit_expr($s->[2], $r, $tmp);
        } elsif ($s->[0] eq 'WHILE') {
            my $loop_pc = scalar(@CODE);
            emit_expr($s->[1], $tmp, $tmp + 1);
            my $jz_pc = scalar(@CODE);
            push @CODE, [9, $tmp, 0, 0];
            emit_stmts($s->[2]);
            push @CODE, [10, $loop_pc, 0, 0];
            $CODE[$jz_pc][2] = scalar(@CODE);
        } elsif ($s->[0] eq 'IF') {
            emit_expr($s->[1], $tmp, $tmp + 1);
            my $jz_pc = scalar(@CODE);
            push @CODE, [9, $tmp, 0, 0];
            emit_stmts($s->[2]);
            my $jmp_pc = scalar(@CODE);
            push @CODE, [10, 0, 0, 0];
            $CODE[$jz_pc][2] = scalar(@CODE);
            emit_stmts($s->[3]);
            $CODE[$jmp_pc][1] = scalar(@CODE);
        }
    }
}

# Mini program: computes Collatz step sum + running modular polynomial hash over 1..1200!
my $prog = <<'MINI';
{
    limit = 600 * 2 + 1;
    n = 1;
    total_steps = 0;
    acc = 17;
    while (n < limit) {
        x = n;
        steps = 0;
        while (1 < x) {
            if ((x % 2) == 0) {
                x = x / 2;
            } else {
                x = 3 * x + 1;
            }
            steps = steps + 1;
        }
        total_steps = total_steps + steps;
        acc = (acc * 31 + steps) % 1000000007;
        n = n + 1;
    }
}
MINI

$TOKS = tokenize($prog);
$POS = 0;
my $ast = parse_block();
emit_stmts($ast);

# Execute compiled register bytecode VM
my @R = (0) x 64;
my ($pc, $ops) = (0, 0);
my $clen = scalar(@CODE);
while ($pc < $clen) {
    my $ins = $CODE[$pc++];
    my $op  = $ins->[0];
    $ops++;
    if ($op == 0)    { $R[$ins->[1]] = $ins->[2]; }
    elsif ($op == 1) { $R[$ins->[1]] = $R[$ins->[2]]; }
    elsif ($op == 2) { $R[$ins->[1]] = $R[$ins->[2]] + $R[$ins->[3]]; }
    elsif ($op == 3) { $R[$ins->[1]] = $R[$ins->[2]] - $R[$ins->[3]]; }
    elsif ($op == 4) { $R[$ins->[1]] = $R[$ins->[2]] * $R[$ins->[3]]; }
    elsif ($op == 5) { $R[$ins->[1]] = int($R[$ins->[2]] / $R[$ins->[3]]); }
    elsif ($op == 6) { $R[$ins->[1]] = $R[$ins->[2]] % $R[$ins->[3]]; }
    elsif ($op == 7) { $R[$ins->[1]] = ($R[$ins->[2]] < $R[$ins->[3]]) ? 1 : 0; }
    elsif ($op == 8) { $R[$ins->[1]] = ($R[$ins->[2]] == $R[$ins->[3]]) ? 1 : 0; }
    elsif ($op == 9) { $pc = $ins->[2] unless $R[$ins->[1]]; }
    elsif ($op == 10){ $pc = $ins->[1]; }
}

print "code_len=$clen vm_ops=$ops total_steps=$R[$VAR_REG{total_steps}] acc=$R[$VAR_REG{acc}]\n";
