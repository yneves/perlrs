#!/usr/bin/env perl
# META: module=lexer class=parity title=Disambiguation of << left-shift vs heredoc and <fh> readline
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

my $a = 1;
is_num($a << 4, 16, "\$a << 4 is bitshift");
is_num($a<<5, 32, "\$a<<5 without spaces is bitshift");
is_num(3 << 3, 24, "3 << 3 is bitshift");

my $sh = 2;
is_num($a << $sh, 4, "\$a << \$sh is bitshift");

my $hd = <<END;
shift_not_here
END
is($hd, "shift_not_here\n", "<<END after = is heredoc");

my $data = "lineA\nlineB\n";
open(my $fh, "<", \$data) or die $!;
my $l1 = <$fh>;
my $l2 = <$fh>;
close($fh);
is("$l1$l2", "lineA\nlineB\n", "<\$fh> reads from scalar in-memory handle");

finish();
