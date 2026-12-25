#!/usr/bin/env perl
# META: module=lexer class=breaker title=Lexing and compiling a massive 80,000-token generated expression stream
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

# Build an 80,000+ token Perl source dynamically (1,000 statements x 80 tokens)
my @stmts = ("my \$acc = 0;");
my $expected = 0;
my $idx = 0;
for my $s (1 .. 1000) {
    my @terms;
    for my $j (1 .. 25) {
        $idx++;
        my $v = ($idx % 97) + 1;
        push @terms, (($idx & 1) ? "+ $v" : "- $v");
        $expected += (($idx & 1) ? $v : -$v);
    }
    push @stmts, "\$acc += 0 " . join(" ", @terms) . ";";
}
push @stmts, "\$acc;";
my $code = join("\n", @stmts);
my $got = eval $code;
ok(!$@, "80k-token arithmetic stream lexed and compiled without error");
is_num($got, $expected, "80k-token stream evaluated to exact checksum ($expected)");

# Also build a 10,000-element string/number hash literal
my @pairs;
for my $i (0 .. 4999) {
    push @pairs, "k_$i => $i";
}
my $hcode = "my %big = (" . join(", ", @pairs) . "); scalar(keys %big) + \$big{k_4999};";
my $hgot = eval $hcode;
ok(!$@, "15k-token hash literal lexed cleanly");
is_num($hgot, 5000 + 4999, "hash literal count + last value exact");

finish();
