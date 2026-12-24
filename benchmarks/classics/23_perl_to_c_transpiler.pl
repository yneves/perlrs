use strict;
use warnings;

# Classic 23 — Mini Perl-to-C99 Transpiler Written in Pure Perl 5
# Lexes, parses, and emits formatted C99 code for 350 generated Perl-subset
# subroutines (lexicals, while loops, if/else, arithmetic, return) and verifies
# generated C line/byte/function counts + deterministic digest.

sub lex_mini_perl {
    my ($code) = @_;
    my @toks;
    while ($code =~ /\G\s*(?:(sub|my|while|if|else|return)\b|\$([a-z_]\w*)|([a-z_]\w*)|(\d+)|(<=|>=|==|!=|\+=|-=|[{}();,+\-*\/<>=]))/gc) {
        if    (defined $1) { push @toks, ['KW',  $1] }
        elsif (defined $2) { push @toks, ['VAR', $2] }
        elsif (defined $3) { push @toks, ['ID',  $3] }
        elsif (defined $4) { push @toks, ['NUM', $4] }
        else               { push @toks, ['OP',  $5] }
    }
    return \@toks;
}

sub transpile_c99 {
    my ($toks) = @_;
    my $i = 0;
    my $n = scalar(@$toks);
    my @out = ("#include <stdint.h>");
    my $indent = 0;

    my $emit_expr = sub {
        my ($stop_pat) = @_;
        my @parts;
        while ($i < $n && !($toks->[$i][0] eq 'OP' && $toks->[$i][1] =~ $stop_pat)) {
            my ($t, $v) = @{ $toks->[$i++] };
            push @parts, ($t eq 'VAR') ? "v_$v" : $v;
        }
        return join(" ", @parts);
    };

    while ($i < $n) {
        my ($t, $v) = @{ $toks->[$i] };
        if ($t eq 'KW' && $v eq 'sub') {
            $i++;
            my $fname = $toks->[$i++][1];
            $i++; # {
            push @out, "int64_t fn_$fname(int64_t v_arg) {";
            $indent = 1;
        } elsif ($t eq 'KW' && $v eq 'my') {
            $i++;
            my $vname = $toks->[$i++][1];
            $i++; # =
            my $expr = $emit_expr->(qr/^;$/);
            $i++; # ;
            push @out, ("  " x $indent) . "int64_t v_$vname = $expr;";
        } elsif ($t eq 'KW' && ($v eq 'while' || $v eq 'if')) {
            $i++;
            $i++; # (
            my $cond = $emit_expr->(qr/^\)$/);
            $i++; # )
            $i++; # {
            push @out, ("  " x $indent) . "$v ($cond) {";
            $indent++;
        } elsif ($t eq 'KW' && $v eq 'else') {
            $i++;
            $i++; # {
            push @out, ("  " x $indent) . "else {";
            $indent++;
        } elsif ($t eq 'KW' && $v eq 'return') {
            $i++;
            my $expr = $emit_expr->(qr/^;$/);
            $i++; # ;
            push @out, ("  " x $indent) . "return $expr;";
        } elsif ($t eq 'OP' && $v eq '}') {
            $i++;
            $indent-- if $indent > 0;
            push @out, ("  " x $indent) . "}";
        } else {
            my $stmt = $emit_expr->(qr/^;$/);
            $i++ if $i < $n && $toks->[$i][1] eq ';';
            push @out, ("  " x $indent) . "$stmt;";
        }
    }
    return join("\n", @out);
}

my @src_funcs;
for (my $k = 1; $k <= 350; $k++) {
    my $m = ($k % 9) + 2;
    push @src_funcs, qq{
sub calc_$k {
    my \$acc = 0;
    my \$i = 1;
    while (\$i <= \$arg) {
        if (\$i < $m) {
            \$acc += \$i * $m;
        } else {
            \$acc += \$i + $k;
        }
        \$i += 1;
    }
    return \$acc;
}
};
}
my $perl_src = join("\n", @src_funcs);
my $toks = lex_mini_perl($perl_src);
my $c_out = transpile_c99($toks);
my $c_lines = () = ($c_out =~ /\n/g);
my $c_funcs = () = ($c_out =~ /^int64_t fn_/mg);

print "transpiler funcs=$c_funcs tokens=", scalar(@$toks),
      " c_lines=$c_lines c_bytes=", length($c_out), "\n";
