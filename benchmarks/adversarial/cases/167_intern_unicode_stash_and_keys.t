#!/usr/bin/env perl
# META: module=intern class=parity title=Interning Unicode symbol names, package names, and hash keys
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

use utf8;
my %uh = (
    "café"   => 1,
    "naïve"  => 2,
    "日本語" => 3,
    "λ"      => 4,
    "😀"     => 5,
);
is_num(scalar(keys %uh), 5, "5 distinct Unicode hash keys");
is_num($uh{"café"} + $uh{"日本語"} + $uh{"😀"}, 9, "Unicode hash key lookup exact");

{
    no strict 'refs';
    ${"UniPkg::α"} = 11;
    ${"UniPkg::β"} = 22;
    *{"UniPkg::γ"} = sub { ${"UniPkg::α"} + ${"UniPkg::β"} };
}
is_num(UniPkg::γ(), 33, "Unicode dynamic stash symbols and sub work");

# Distinct from ASCII-looking keys
$uh{"cafe"} = 100;
is("$uh{'café'}:$uh{cafe}", "1:100", "café and cafe are distinct interned keys");

finish();
