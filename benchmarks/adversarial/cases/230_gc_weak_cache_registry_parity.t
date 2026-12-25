#!/usr/bin/env perl
# META: module=gc class=parity title=Weak-value object cache auto-expires dropped entries
use strict;
use warnings;
use Scalar::Util qw(weaken);

package CacheEntry;
our $destroyed = 0;
sub new { bless { k => $_[1], v => $_[2] }, $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..5\n";

my %cache;
sub register {
    my ($obj) = @_;
    $cache{ $obj->{k} } = $obj;
    weaken($cache{ $obj->{k} });
}
sub fetch {
    my ($k) = @_;
    return defined($cache{$k}) ? $cache{$k}{v} : undef;
}

my $live1 = CacheEntry->new("k1", "v1");
register($live1);
{
    my $ephem = CacheEntry->new("k2", "v2");
    register($ephem);
    print +(fetch("k2") eq "v2" ? "ok 1" : "not ok 1"), " - ephemeral entry readable while in scope\n";
}

print +(!defined(fetch("k2")) ? "ok 2" : "not ok 2"), " - ephemeral entry auto-expired from weak cache\n";
print +($CacheEntry::destroyed == 1 ? "ok 3" : "not ok 3"), " - ephemeral entry ran DESTROY\n";
print +(fetch("k1") eq "v1" ? "ok 4" : "not ok 4"), " - rooted entry still hits weak cache\n";
undef $live1;
print +(!defined(fetch("k1")) && $CacheEntry::destroyed == 2 ? "ok 5" : "not ok 5"), " - rooted entry expired and destroyed on drop\n";
