use strict;
use warnings;

# Recursive-descent arithmetic expression parser + AST evaluator
my ($tokens, $pos);

sub tokenize {
    my ($s) = @_;
    my @t;
    while ($s =~ /\G(?:\s+|(\d+)|([+\-*\/()]))/gc) {
        push @t, $1 if defined $1;
        push @t, $2 if defined $2;
    }
    return \@t;
}

sub peek { $pos < @$tokens ? $tokens->[$pos] : undef }
sub take { return $tokens->[$pos++] }

sub parse_expr {
    my $left = parse_term();
    while (defined peek() && (peek() eq '+' || peek() eq '-')) {
        my $op = take();
        my $right = parse_term();
        $left = [ $op, $left, $right ];
    }
    return $left;
}

sub parse_term {
    my $left = parse_factor();
    while (defined peek() && (peek() eq '*' || peek() eq '/')) {
        my $op = take();
        my $right = parse_factor();
        $left = [ $op, $left, $right ];
    }
    return $left;
}

sub parse_factor {
    my $tok = peek();
    die "unexpected EOF\n" unless defined $tok;
    if ($tok eq '(') {
        take();
        my $inner = parse_expr();
        my $close = take();
        die "expected ')'\n" unless defined $close && $close eq ')';
        return $inner;
    }
    if ($tok eq '-') {
        take();
        return [ 'neg', parse_factor() ];
    }
    if ($tok =~ /^\d+$/) {
        take();
        return [ 'num', $tok + 0 ];
    }
    die "bad token $tok\n";
}

sub eval_ast {
    my ($node) = @_;
    my $op = $node->[0];
    return $node->[1] if $op eq 'num';
    return -eval_ast($node->[1]) if $op eq 'neg';
    my $a = eval_ast($node->[1]);
    my $b = eval_ast($node->[2]);
    return $a + $b if $op eq '+';
    return $a - $b if $op eq '-';
    return $a * $b if $op eq '*';
    if ($op eq '/') {
        die "div0\n" if $b == 0;
        return int($a / $b);
    }
    die "unknown op $op\n";
}

my $ok = 0;
my $errs = 0;
my $acc = 0;
my $div0_count = 0;

for my $i (1 .. 5000) {
    my $a = ($i * 7) % 19 + 1;
    my $b = ($i * 13) % 11;
    my $c = ($i * 3) % 7 + 1;
    my $s = ($i % 25 == 0)
        ? "($a + $b) / 0"
        : (($i % 41 == 0)
            ? "($a + * $b"
            : "(($a + $b) * $c) - (($a - $c) * 2) + (-$c)");
    eval {
        $tokens = tokenize($s);
        $pos = 0;
        my $ast = parse_expr();
        die "trailing\n" if $pos < @$tokens;
        my $val = eval_ast($ast);
        $acc += $val;
        $ok++;
    };
    if ($@) {
        $errs++;
        $div0_count++ if $@ =~ /div0/;
    }
}

# Dynamic string eval compiling a predicate
my $pred = eval 'sub { my ($x) = @_; return ($x % 3 == 0 && $x > 10) ? 1 : 0 }';
die "eval failed: $@" if $@;
my $pred_hits = scalar grep { $pred->($_) } (1 .. 100);

print "ok=$ok errs=$errs div0=$div0_count acc=$acc pred=$pred_hits\n";
