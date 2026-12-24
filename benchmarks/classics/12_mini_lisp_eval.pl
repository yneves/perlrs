use strict;
use warnings;

# Classic 12 — S-Expression Lisp Interpreter Written in Pure Perl 5
# Implements tokenization, recursive S-expr parsing, lexical environment chains,
# lambdas/closures, define, if, begin, recursion, and list processing — then
# evaluates factorial, Fibonacci, and higher-order sum-of-squares in Lisp!

sub lisp_tokenize {
    my ($src) = @_;
    $src =~ s/\(/ ( /g;
    $src =~ s/\)/ ) /g;
    return grep { length($_) } split /\s+/, $src;
}

sub lisp_read {
    my ($toks) = @_;
    my $t = shift @$toks;
    if ($t eq '(') {
        my @list;
        while ($toks->[0] ne ')') {
            push @list, lisp_read($toks);
        }
        shift @$toks;
        return \@list;
    }
    return ($t =~ /^-?\d+$/) ? int($t) : $t;
}

sub env_get {
    my ($env, $name) = @_;
    while (defined $env) {
        return $env->{vars}{$name} if exists $env->{vars}{$name};
        $env = $env->{outer};
    }
    die "Unbound symbol: $name";
}

sub lisp_eval;

sub lisp_eval {
    my ($x, $env) = @_;
    if (!ref($x)) {
        return ($x =~ /^-?\d+$/) ? $x : env_get($env, $x);
    }
    my $op = $x->[0];
    if (!ref($op)) {
        if ($op eq 'if') {
            my $cond = lisp_eval($x->[1], $env);
            return $cond ? lisp_eval($x->[2], $env) : lisp_eval($x->[3], $env);
        }
        if ($op eq 'define') {
            my $val = lisp_eval($x->[2], $env);
            $env->{vars}{ $x->[1] } = $val;
            return $val;
        }
        if ($op eq 'lambda') {
            my ($params, $body) = ($x->[1], $x->[2]);
            return sub {
                my @args = @_;
                my %vars;
                for (my $i = 0; $i < @$params; $i++) {
                    $vars{ $params->[$i] } = $args[$i];
                }
                return lisp_eval($body, { vars => \%vars, outer => $env });
            };
        }
        if ($op eq 'begin') {
            my $res = 0;
            for (my $i = 1; $i < @$x; $i++) {
                $res = lisp_eval($x->[$i], $env);
            }
            return $res;
        }
    }
    my $fn = lisp_eval($op, $env);
    my @args = map { lisp_eval($_, $env) } @{$x}[1 .. $#$x];
    return $fn->(@args);
}

my $global = {
    outer => undef,
    vars  => {
        '+'  => sub { $_[0] + $_[1] },
        '-'  => sub { $_[0] - $_[1] },
        '*'  => sub { $_[0] * $_[1] },
        '='  => sub { $_[0] == $_[1] ? 1 : 0 },
        '<'  => sub { $_[0] < $_[1] ? 1 : 0 },
        '<=' => sub { $_[0] <= $_[1] ? 1 : 0 },
    },
};

my $program = q{
(begin
  (define fact (lambda (n)
    (if (<= n 1) 1 (* n (fact (- n 1))))))
  (define fib (lambda (n)
    (if (<= n 1) n (+ (fib (- n 1)) (fib (- n 2))))))
  (define make-adder (lambda (k)
    (lambda (x) (+ x k))))
  (define sum-range (lambda (n acc)
    (if (<= n 0) acc (sum-range (- n 1) (+ acc (* n n))))))
  (define add7 (make-adder 7))
  (+ (+ (fact 12) (fib 19)) (+ (add7 35) (sum-range 80 0))))
};

my @toks = lisp_tokenize($program);
my $ast  = lisp_read(\@toks);
my $res  = 0;
for (my $run = 0; $run < 3; $run++) {
    $res = lisp_eval($ast, $global);
}

print "lisp result=$res fact12=", lisp_eval(['fact', 12], $global),
      " fib19=", lisp_eval(['fib', 19], $global), "\n";
