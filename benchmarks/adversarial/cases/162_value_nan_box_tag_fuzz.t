#!/usr/bin/env perl
# META: module=value class=parity title=Adversarial IEEE-754 NaN bit patterns matching NaN-box tags canonicalize safely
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

no warnings 'portable';
# Bit patterns that correspond to TAG_UNDEF, TAG_FALSE, TAG_INT, TAG_HEAP, TAG_SSTR
my @tag_bits = (
    0x7FFC000000000000,
    0x7FFC000000000001,
    0x7FFD00000000002A,
    0x7FFE000000000001,
    0xFFF8000000000000,
    0xFFFE000000004142,
    0x7FF8000000000000,
    0x7FFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
);

my $all_nan = 1;
my $all_defined = 1;
for my $bits (@tag_bits) {
    my $f = unpack("d", pack("Q<", $bits));
    $all_defined = 0 if !defined($f);
    $all_nan = 0 if ($f == $f); # NaN must not equal itself
    $all_nan = 0 if ref($f) ne ""; # must NEVER spoof a heap ref!
}
ok($all_defined, "all adversarial NaN bit patterns stay defined (never spoof undef)");
ok($all_nan, "all adversarial NaN bit patterns canonicalize as IEEE-754 NaN");

# Normal negative and positive infinities must NOT be corrupted
my $pinf = unpack("d", pack("Q<", 0x7FF0000000000000));
my $ninf = unpack("d", pack("Q<", 0xFFF0000000000000));
ok($pinf > 1e308 && $ninf < -1e308, "+Inf (0x7FF0...) and -Inf (0xFFF0...) preserved exact");

finish();
