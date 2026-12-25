#!/usr/bin/env perl
# META: module=lexer class=parity title=Nested interpolation, babycart, escapes, and case folds in heredocs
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

my @nums = (10, 20, 30);
my %map = (k => "val");
my $res = <<END;
first=$nums[0]
elem=$nums[1]
last=$nums[-1]
ref=${\( "hi" . "!" )}
hash=$map{k}
case=\Ufoo\E-\LBAR\E-\uabc-\lXYZ
esc=\$nums[0] \@nums
END
my $exp = "first=10\nelem=20\nlast=30\nref=hi!\nhash=val\ncase=FOO-bar-Abc-xYZ\nesc=\$nums[0] \@nums\n";
is($res, $exp, "complex interpolation inside heredoc");

my $qmeta = <<END;
\Qa.b[c]*d?\E
END
is($qmeta, "a\\.b\\[c\\]\\*d\\?\n", "\\Q...\\E quotemeta inside heredoc");

my $inner = eval 'my $n = 9; <<E' . "\nval=\$n\nE\n";
is($inner, "val=9\n", "heredoc inside eval string");

finish();
