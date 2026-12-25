#!/usr/bin/env perl
# META: module=lexer class=parity title=Pathological quote-like delimiters for q and qq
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

my $x = "OK";
is(q(a(b(c))d), "a(b(c))d", "nested parens in q()");
is(q{a{b{c}}d}, "a{b{c}}d", "nested braces in q{}");
is(q[a[b[c]]d], "a[b[c]]d", "nested brackets in q[]");
is(q<a<b<c>>d>, "a<b<c>>d", "nested angle brackets in q<>");
is(q!hello! . q|world| . q#hash#, "helloworldhash", "non-paired delimiters ! | #");
is(qq(val=$x (inner)), "val=OK (inner)", "qq() with nested parens and interpolation");
is(qq{val=$x {nested}}, "val=OK {nested}", "qq{} with nested braces and interpolation");
is(q'it\'s \\raw', "it's \\raw", "single-quote delimiter in q''");
is(qq!val=$x! . qq|:$x|, "val=OK:OK", "unpaired delimiters in qq!! and qq||");
is(q:colon:, "colon", "colon delimiter in q::");

finish();
