#!/usr/bin/env perl
# META: module=compiler class=parity title=Key/value slices %h{...}, %a[...], and postfix ->%{...} / ->%[...]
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

my %h = (a => 10, b => 20, c => 30);
my @kv1 = %h{qw(c a)};
is(join(",", @kv1), "c,30,a,10", "%h{...} hash kv-slice");

my @kv_miss = %h{qw(a nope)};
is($kv_miss[0] . ":" . $kv_miss[1] . ":" . $kv_miss[2] . ":" . (defined($kv_miss[3]) ? "D" : "U"),
   "a:10:nope:U", "missing key in kv-slice produces undef value");

my @arr = qw(x y z w);
my @akv1 = %arr[3, 1];
is(join(",", @akv1), "3,w,1,y", "%arr[...] array kv-slice");

my $href = \%h;
my $aref = \@arr;
is(join(",", $href->%{qw(b c)}), "b,20,c,30", "postfix ->%{...} hash kv-slice");
is(join(",", $aref->%[0, 2]), "0,x,2,z", "postfix ->%[...] array kv-slice");

finish();
