#!/usr/bin/env perl
# META: module=parser class=parity title=Postfix dereferencing ->@*, ->%*, ->$*, ->$#*, ->&*, and slices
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

my $s = 123;
my $sref = \$s;
is_num($sref->$*, 123, "postfix scalar deref ->\$*");

my $aref = [10, 20, 30, 40];
is(join(",", $aref->@*), "10,20,30,40", "postfix array deref ->\@*");
is_num($aref->$#*, 3, "postfix last-index deref ->\$#*");
is(join(",", $aref->@[1, 3]), "20,40", "postfix array slice ->\@[...]");
is(join(",", $aref->%[0, 2]), "0,10,2,30", "postfix array kv-slice ->%[...]");

my $href = { a => 1, b => 2, c => 3 };
is(join(",", sort keys $href->%*), "a,b,c", "postfix hash deref ->%*");
is(join(",", $href->@{qw(c a)}), "3,1", "postfix hash slice ->\@{...}");
is(join(",", $href->%{qw(a c)}), "a,1,c,3", "postfix hash kv-slice ->%{...}");

my $deep = { x => [ { y => [5, 6, 7] } ] };
is(join("+", $deep->{x}[0]{y}->@*), "5+6+7", "chained deep postfix deref");
is_num($deep->{x}[0]{y}->$#*, 2, "chained deep postfix last-index deref");

finish();
