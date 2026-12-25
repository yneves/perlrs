#!/usr/bin/env perl
# META: module=vm class=parity title=AUTOLOAD dynamic method dispatch, stub installation, and goto &$AUTOLOAD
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

package AutoHost;
our $AUTOLOAD;
our $auto_calls = 0;

sub new { bless { base => $_[1] }, $_[0] }
sub DESTROY {}

sub AUTOLOAD {
    $auto_calls++;
    my $full = $AUTOLOAD;
    (my $meth = $full) =~ s/.*:://;
    if ($meth =~ /^mul_(\d+)$/) {
        my $k = $1;
        no strict 'refs';
        *{$full} = sub { my ($self, $x) = @_; ($self->{base} + $x) * $k };
        goto &{$full};
    }
    die "Unknown method $meth\n";
}

package main;
my $h = AutoHost->new(5);
is_num($h->mul_3(2), 21, "AUTOLOAD synthesized and tail-called mul_3");
is_num($h->mul_3(10), 45, "second call hits installed stub directly");
is_num($AutoHost::auto_calls, 1, "AUTOLOAD only ran once for cached mul_3");
is_num($h->mul_10(1), 60, "AUTOLOAD synthesized mul_10");
is_num($AutoHost::auto_calls, 2, "AUTOLOAD count is 2");

eval { $h->no_such_method(); };
ok($@ =~ /Unknown method no_such_method/, "AUTOLOAD throws on unrecognized method");

finish();
