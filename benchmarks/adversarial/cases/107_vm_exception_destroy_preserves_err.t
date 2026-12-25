#!/usr/bin/env perl
# META: module=vm class=parity title=DESTROY with local $@ protects outer exception during unwind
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

package SafeDtor;
sub new { bless {}, $_[0] }
sub DESTROY {
    local $@;
    eval { die "dtor_internal\n"; };
}

package main;
eval {
    my $g = SafeDtor->new();
    die "outer_critical\n";
};
is($@, "outer_critical\n", "local \$@ in DESTROY protects outer exception");

my @trace;
eval {
    eval {
        die "level2\n";
    };
    push @trace, "c2:" . ($@ =~ s/\n//r);
    die "level1\n";
};
push @trace, "c1:" . ($@ =~ s/\n//r);
is(join("|", @trace), "c2:level2|c1:level1", "nested eval blocks catch and rethrow cleanly");

my $ok_after = eval { 123 };
is("$ok_after|$@", "123|", "successful eval resets \$@ to empty string");

finish();
