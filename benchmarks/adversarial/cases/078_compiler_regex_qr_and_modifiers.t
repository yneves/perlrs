#!/usr/bin/env perl
# META: module=compiler class=parity title=qr// compiled regexes, embedded modifiers, and dynamic interpolation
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

my $ci = qr/hello/i;
ok("HELLO world" =~ /^$ci/, "qr//i preserves case-insensitive modifier when interpolated");
ok("HELLO world" !~ /^$ci WORLD$/, "outer case sensitivity still applies outside \$ci");

my $pat = "foo";
my $r1 = qr/$pat/;
$pat = "bar";
ok("foo" =~ $r1 && "bar" !~ $r1, "qr// freezes pattern at creation time");

my @matched;
for my $word (qw(cat dog bird)) {
    push @matched, $word if "my dog ran" =~ /\b$word\b/;
}
is(join(",", @matched), "dog", "dynamic regex interpolation recompiles per iteration");

my $multi = qr/^line2$/m;
ok("line1\nline2\nline3" =~ $multi, "qr//m multiline anchor preserved");

finish();
