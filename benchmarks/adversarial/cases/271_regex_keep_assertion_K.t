#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Keep assertion \K in matching and global substitution
use strict;
use warnings;

print "1..5\n";

my $s = "prefix123_target";
print +($s =~ /prefix\d+_\K\w+/ && $& eq "target" ? "ok 1" : "not ok 1"), " - \\K drops variable-length prefix from \$&\n";

my $cfg = "host=old1 port=80 host=old2";
$cfg =~ s/\bhost=\K\w+/new_host/g;
print +($cfg eq "host=new_host port=80 host=new_host" ? "ok 2" : "not ok 2"), " - s///g with \\K replaces only value after key=\n";

my $kv = "a:10 b:200 c:3";
my @vals = ($kv =~ /[a-z]+:\K\d+/g);
print +(join(",", @vals) eq "10,200,3" ? "ok 3" : "not ok 3"), " - /g with \\K extracts values directly\n";

my $cap = "foo=bar";
print +($cap =~ /(\w+)=\K(\w+)/ && $1 eq "foo" && $2 eq "bar" && $& eq "bar" ? "ok 4" : "not ok 4"), " - captures before \\K still populated in \$1\n";

my $tag = "id=100, id=200";
$tag =~ s/id=\K\d+/0/g;
print +($tag eq "id=0, id=0" ? "ok 5" : "not ok 5"), " - repeated \\K substitution updates all numeric ids\n";
