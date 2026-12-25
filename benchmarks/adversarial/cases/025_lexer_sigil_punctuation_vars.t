#!/usr/bin/env perl
# META: module=lexer class=parity title=Punctuation and caret special variables lexing and scoping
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

ok($$ > 0, "\$\$ PID is positive");
ok(defined($^O) && length($^O) > 0, "\$^O OS name defined");
ok(defined($0) && length($0) > 0, "\$0 program name defined");

{
    local $/ = ":";
    local $, = "|";
    local $" = ";";
    is($/, ":", "local \$/ lexed and set");
    is($,, "|", "local \$, lexed and set");
    is($", ";", "local \$\" lexed and set");
}
is($/, "\n", "\$/ restored");

eval { die "err_msg\n"; };
is($@, "err_msg\n", "\$@ captures eval error");

my $s = 42;
my $r = \$s;
is_num($$r, 42, "\$\$r dereferences scalar ref (not PID)");
is_num(${$r}, 42, "\${\$r} block deref");

finish();
