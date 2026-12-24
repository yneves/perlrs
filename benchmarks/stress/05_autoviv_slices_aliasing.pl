use strict;
use warnings;

# 1. Deep autovivification vs non-autovivifying exists
my %tree;
my $e1 = exists $tree{a}{b}{c} ? 1 : 0;
my $k1 = scalar keys %tree;
$tree{x}{y}{z} = 42;
my $e2 = exists $tree{x}{y}{z} ? 1 : 0;
my $e3 = exists $tree{x}{y}{missing} ? 1 : 0;
my $k2 = scalar keys %tree;
print "autoviv=$e1:$k1:$e2:$e3:$k2:" . join(",", sort keys %{$tree{x}{y}}) . "\n";

# 2. Hash/array slices and %h{@keys} kv slice (Perl 5.20+)
my %scores = (alice => 10, bob => 25, carol => 18, dave => 30);
my @sel = qw(dave alice carol);
print "hslice=", join(",", @scores{@sel}), "\n";
my %sub = %scores{@sel};
print "kvslice=", join(",", map { "$_=$sub{$_}" } sort keys %sub), "\n";
my @arr = (10, 20, 30, 40, 50);
@arr[1, 3] = (200, 400);
print "aslice=", join(",", @arr), "\n";

# 3. `for` aliasing mutates elements in place
my @words = ("  alpha ", " beta  ", "  gamma");
for (@words) {
    s/^\s+|\s+$//g;
    $_ = uc($_) . "!";
}
print "alias=", join("|", @words), "\n";

# 4. Nested $_ localization across for/map/grep
my @outer = (1, 2, 3);
my @nested_out;
for (@outer) {
    my $o = $_;
    my @inner = map { $_ * $o } grep { $_ % 2 == 1 } (1 .. 5);
    push @nested_out, "$_:" . join("-", @inner);
}
print "topic=", join(";", @nested_out), "\n";

# 5. splice with negative offsets and lengths
my @sp = (0 .. 9);
my @rem1 = splice(@sp, -3, 2, 99, 100);
my @rem2 = splice(@sp, 2, -2);
print "splice_r1=", join(",", @rem1), " r2=", join(",", @rem2), " left=", join(",", @sp), "\n";

# 6. delete slice
my @del = delete @scores{qw(bob dave)};
print "del=", join(",", @del), " rem=", join(",", sort keys %scores), "\n";

# 7. each() reset via keys()
my %eh = (p => 1, q => 2, r => 3);
my ($ek1) = each %eh;
my $cnt_keys = scalar keys %eh; # resets iterator
my @seen;
while (my ($k, $v) = each %eh) {
    push @seen, "$k=$v";
}
print "each_reset=$cnt_keys:" . join(",", sort @seen) . "\n";
