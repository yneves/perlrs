#!/usr/bin/env perl
# META: module=parser class=parity title=Deep prefix and block dereferencing chains ($$$r, @{$h{k}}, &{$cr})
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

my $val = 99;
my $r1 = \$val;
my $r2 = \$r1;
my $r3 = \$r2;
my $r4 = \$r3;

is_num($$r1, 99, "\$\$r1");
is_num($$$r2, 99, "\$\$\$r2");
is_num($$$$r3, 99, "\$\$\$\$r3");
is_num($$$$$r4, 99, "5-level scalar ref deref");

my %h = (nums => [10, 20, 30]);
is(join(",", @{$h{nums}}), "10,20,30", "\@{\$h{nums}} block array deref");
is_num($#{$h{nums}}, 2, "\$#{\$h{nums}} last index deref");

my @a = ({ k => "hit" });
is(${$a[0]}{k}, "hit", "\${\$a[0]}{k} block hash elem deref");
is_num(scalar(keys %{$a[0]}), 1, "%{\$a[0]} block hash deref");

my $fn = sub { $_[0] + $_[1] };
is_num(&{$fn}(17, 25), 42, "&{\$fn}(...) block coderef deref");

my $aref = [7, 8, 9];
is_num($$aref[2], 9, "\$\$aref[2] prefix array elem deref");

finish();
