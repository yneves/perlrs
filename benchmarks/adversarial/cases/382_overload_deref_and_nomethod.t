#!/usr/bin/env perl
# META: module=stdlib class=parity title=overload @{}, %{}, string, num dereferencing and overload::Overloaded/StrVal
use strict;
use warnings;

{
    package ProxyAH;
    use overload
        '@{}' => sub { $_[0]->{arr} },
        '""'  => sub { "ProxyAH($_[0]->{tag})" },
        '0+'  => sub { scalar @{$_[0]->{arr}} },
        fallback => 1;
    sub new { bless { tag => $_[1], arr => [10,20,30] }, $_[0] }
}
{
    package ProxyMap;
    use overload
        '%{}' => sub { $_[0]->[0] },
        '""'  => sub { "ProxyMap" },
        fallback => 1;
    sub new { bless [{ k => 99, m => 7 }], $_[0] }
}

print "1..6\n";
my $p = ProxyAH->new("P1");
my $m = ProxyMap->new();
print(join("-", @$p) eq "10-20-30" ? "ok 1 - array deref overload\n" : "not ok 1\n");
print($p->[1] == 20 ? "ok 2 - arrow index via array deref\n" : "not ok 2\n");
print($m->{k} == 99 && $m->{m} == 7 ? "ok 3 - hash deref overload\n" : "not ok 3\n");
print("$p" eq "ProxyAH(P1)" && ($p + 0) == 3 ? "ok 4 - string and numeric overloads coexist with deref\n" : "not ok 4\n");
print(scalar(@$p) == 3 && $p->[2] == 30 ? "ok 5 - scalar \@\$p and last element via array overload\n" : "not ok 5\n");
print(join(",", sort keys %$m) eq "k,m" ? "ok 6 - keys %\$m iterates overloaded hashref\n" : "not ok 6\n");
