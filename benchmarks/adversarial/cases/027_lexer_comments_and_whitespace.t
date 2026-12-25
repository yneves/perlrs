#!/usr/bin/env perl
# META: module=lexer class=parity title=Hash comments vs regex, $#arr, q##, and tight token boundaries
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

my $x=1#immediate comment after integer
+2;
is_num($x, 3, "# immediately after token starts comment");

my @a = (10, 20, 30, 40);
is_num($#a, 3, "\$#a is last index, not comment");

my $s = "a#b#c";
ok($s =~ /#b#/, "# inside /.../ regex is literal");
ok($s =~ /a \# b # comment inside x regex
         /x, "# inside /.../x is comment while \\# is literal");

is(q#foo# . q#bar#, "foobar", "q#...# uses # as delimiter, not comment");

my $v = eval "my \$z = 10;\r\n\$z += 5;\r\n\$z";
is_num($v, 15, "CRLF line endings handled cleanly by lexer");

finish();
