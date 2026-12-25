#!/usr/bin/env perl
# META: module=lexer class=parity title=Quoted, escaped, punctuated, and blank-line heredoc delimiters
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

my $x = 42;
my $h1 = <<\END;
literal $x
END
is($h1, "literal \$x\n", "backslash-escaped bareword heredoc suppresses interp");

my $h2 = <<"END OF BLOCK!";
spaced $x
END OF BLOCK!
is($h2, "spaced 42\n", "double-quoted delimiter with spaces and punctuation");

my $h3 = <<'***';
stars $x
***
is($h3, "stars \$x\n", "punctuation-only single-quoted delimiter");

my $h4 = <<"_123_";
digits $x
_123_
is($h4, "digits 42\n", "alphanumeric underscore delimiter");

my $h5 = <<OUTER;
not OUTER yet
OUTER_NO
OUTER
is($h5, "not OUTER yet\nOUTER_NO\n", "partial prefix does not prematurely terminate heredoc");

finish();
