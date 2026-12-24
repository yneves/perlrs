use strict;
use warnings;

# Classic 07 — Recursive-Descent Arithmetic Lexer, Parser & AST Evaluator
# Parses and evaluates 12,000 procedurally generated parenthesized expressions
# with precedence (+, -, *, /, unary -), folding AST nodes into a checksum.

my (@toks, $pos);

sub tokenize {
    my ($s) = @_;
    my @out;
    while ($s =~ /\G\s*(?:(\d+)|([\+\-\*\/\(\)]))/gc) {
        push @out, defined($1) ? $1 : $2;
    }
    return @out;
}

sub parse_expr;

sub parse_atom {
    my $t = $toks[$pos];
    if ($t eq '-') {
        $pos++;
        return ['neg', parse_atom()];
    }
    if ($t eq '(') {
        $pos++;
        my $node = parse_expr();
        $pos++; # consume ')'
        return $node;
    }
    $pos++;
    return ['num', int($t)];
}

sub parse_term {
    my $left = parse_atom();
    while ($pos < @toks && ($toks[$pos] eq '*' || $toks[$pos] eq '/')) {
        my $op = $toks[$pos++];
        my $right = parse_atom();
        $left = [$op, $left, $right];
    }
    return $left;
}

sub parse_expr {
    my $left = parse_term();
    while ($pos < @toks && ($toks[$pos] eq '+' || $toks[$pos] eq '-')) {
        my $op = $toks[$pos++];
        my $right = parse_term();
        $left = [$op, $left, $right];
    }
    return $left;
}

sub eval_ast {
    my ($n) = @_;
    my $tag = $n->[0];
    return $n->[1] if $tag eq 'num';
    return -eval_ast($n->[1]) if $tag eq 'neg';
    my $a = eval_ast($n->[1]);
    my $b = eval_ast($n->[2]);
    return $a + $b if $tag eq '+';
    return $a - $b if $tag eq '-';
    return $a * $b if $tag eq '*';
    return $b == 0 ? 0 : int($a / $b);
}

my $total = 0;
my $nodes = 0;
for (my $i = 1; $i <= 12_000; $i++) {
    my $a = ($i % 19) + 1;
    my $b = (($i * 3) % 17) + 2;
    my $c = (($i * 7) % 13) + 1;
    my $d = (($i * 5) % 11) + 1;
    my $expr = "(($a + $b) * ($c + 3) - -($d * 2)) / ($c + 1) + ($a * $d - $b)";
    @toks = tokenize($expr);
    $pos = 0;
    my $ast = parse_expr();
    my $val = eval_ast($ast);
    $total = ($total + $val) % 1_000_000_007;
    $nodes += scalar(@toks);
}

print "expr_calc count=12000 tokens=$nodes checksum=$total\n";
