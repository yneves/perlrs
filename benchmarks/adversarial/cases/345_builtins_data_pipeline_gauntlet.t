#!/usr/bin/env perl
# META: module=builtins class=parity title=Combined builtins gauntlet: pack -> vec XOR -> unpack -> sprintf %vx -> Schwartzian sort
use strict;
use warnings;

print "1..4\n";

my @records = (
    { id => 300, score => 88, tag => "charlie" },
    { id => 100, score => 95, tag => "alpha"   },
    { id => 200, score => 95, tag => "bravo"   },
    { id => 400, score => 72, tag => "delta"   },
);

# 1. Pack each record into binary frame and XOR-mask every byte with 0x5A via vec()
my @frames;
for my $r (@records) {
    my $bin = pack("n C C/a*", $r->{id}, $r->{score}, $r->{tag});
    for my $i (0 .. length($bin) - 1) {
        vec($bin, $i, 8) = vec($bin, $i, 8) ^ 0x5A;
    }
    push @frames, $bin;
}

# 2. Unmask via vec(), unpack, and sort by score desc then id asc via Schwartzian transform
my @decoded = map {
    my $buf = $_;
    for my $i (0 .. length($buf) - 1) {
        vec($buf, $i, 8) = vec($buf, $i, 8) ^ 0x5A;
    }
    my ($id, $sc, $tag) = unpack("n C C/a*", $buf);
    { id => $id, score => $sc, tag => $tag };
} @frames;

my @ranked = map  { $_->[0] }
             sort { $b->[1] <=> $a->[1] || $a->[2] <=> $b->[2] }
             map  { [ $_, $_->{score}, $_->{id} ] } @decoded;

my $order = join(",", map { "$_->{tag}:$_->{score}" } @ranked);
print +($order eq "alpha:95,bravo:95,charlie:88,delta:72" ? "ok 1" : "not ok 1"), " - full pack->vec->unpack->Schwartzian pipeline exact\n";

my @high = grep { $_->{score} >= 88 } @ranked;
print +(scalar(@high) == 3 ? "ok 2" : "not ok 2"), " - grep filtered top 3 scores\n";

my $digest = unpack("H*", pack("n3", map { $_->{id} } @high));
print +($digest eq "006400c8012c" ? "ok 3" : "not ok 3"), " - packed big-endian ID hex digest exact\n";

my $check = 0;
$check += $_->{score} for @decoded;
print +($check == 350 ? "ok 4" : "not ok 4"), " - decoded score checksum == 350\n";
