#!/usr/bin/env perl
# META: module=compiler class=breaker title=Subroutine with 220 simultaneously live lexical variables in algebraic frame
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

my @decl;
my @terms;
my $exp = 0;
for my $i (1 .. 220) {
    push @decl, "my \$v$i = $i;";
    push @terms, "(\$v$i * " . (($i % 5) + 1) . ")";
    $exp += $i * (($i % 5) + 1);
}
my $src = "sub wide_frame {\n" . join("\n", @decl) . "\nmy \$s = " . join(" + ", @terms) . ";\nreturn \$s;\n}";
eval $src;
ok(!$@, "220-live-lexical subroutine compiled cleanly");
is_num(wide_frame(), $exp, "220-live-lexical frame computed exact checksum ($exp)");
is_num(wide_frame() + wide_frame(), $exp * 2, "repeated calls to wide frame deterministic");

finish();
