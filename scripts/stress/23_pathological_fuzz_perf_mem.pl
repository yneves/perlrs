use strict;
use warnings;
use Scalar::Util qw(weaken);

# 1. Deep recursion (depth 600, repeated 40x = 24,000 calls)
{
    no warnings 'recursion';
    sub deep_rec {
        my ($d, $acc) = @_;
        return $acc if $d <= 0;
        return deep_rec($d - 1, ($acc * 3 + $d) & 0x7fffffff);
    }
}

my $rec_sum = 0;
for my $round (1 .. 40) {
    $rec_sum = ($rec_sum + deep_rec(600, $round)) & 0x7fffffff;
}

# 2. Large hash churn (100k keys, deletes, rehash)
my %churn;
for my $i (0 .. 99999) {
    $churn{"k$i"} = ($i * 2654435761) & 0xffffffff;
}
for (my $i = 0; $i < 100000; $i += 2) {
    delete $churn{"k$i"};
}
for (my $i = 0; $i < 60000; $i += 2) {
    $churn{"r$i"} = $i + 7;
}
my $h_cnt = scalar keys %churn;
my $h_probe = ($churn{"k1"} // 0) + ($churn{"r100"} // 0) + ($churn{"k99999"} // 0);
%churn = ();

# 3. Linear-time regex alternation on large text (no catastrophic backtracking)
my $big_ab = ("ab" x 25000) . "c";
my $ab_match = ($big_ab =~ /^(?:a|b)+c$/) ? 1 : 0;

my $corpus = ("alpha12 beta34 gamma56 delta78 epsilon90 zeta11 eta22 theta33 ") x 1500;
my $alt_hits = 0;
while ($corpus =~ /\b(?:alpha|beta|gamma|delta|epsilon|zeta|eta|theta)\d+\b/g) {
    $alt_hits++;
}

# 4. Tight substr / concat mutation loops
my $buf = "0123456789abcdef" x 4096; # 64KB
my $sub_acc = 0;
for my $i (0 .. 29999) {
    my $off = ($i * 13) % 65500;
    my $rep = sprintf("%04x", $i & 0xffff);
    substr($buf, $off, 4, $rep);
    my $slice = substr($buf, ($off + 7) % 65500, 4);
    $sub_acc = ($sub_acc + ord($slice)) & 0x7fffffff;
}
my $grown = "";
$grown .= "xy" for (1 .. 15000);
my $grown_len = length($grown);

# 5. Cyclic graph waves freed deterministically via weaken + unweakened cycles
my $destroyed = 0;
{
    package WaveNode;
    sub new { bless { id => $_[1], next => undef }, $_[0] }
    sub DESTROY { $destroyed++ }
}

for my $wave (1 .. 3) {
    for my $i (1 .. 4000) {
        my $n1 = WaveNode->new($i);
        my $n2 = WaveNode->new($i);
        my $n3 = WaveNode->new($i);
        $n1->{next} = $n2;
        $n2->{next} = $n3;
        $n3->{next} = $n1;
        weaken($n3->{next});
    }
}

# 6. 10-class polymorphic OO dispatch loop
BEGIN {
    for my $cid (0 .. 9) {
        no strict 'refs';
        my $pkg = "Poly$cid";
        my $base = $cid + 1;
        *{"${pkg}::new"} = sub { bless { k => $base }, $_[0] };
        *{"${pkg}::step"} = sub {
            my ($self, $x) = @_;
            return (($x ^ $self->{k}) + $cid * 3) & 0xffff;
        };
    }
}
my @objs = map { ("Poly$_")->new() } (0 .. 9);
my $oo_acc = 0;
for my $i (0 .. 79999) {
    $oo_acc = ($oo_acc + $objs[$i % 10]->step($i)) & 0x7fffffff;
}

print "rec=$rec_sum|hash=$h_cnt:$h_probe|re=$ab_match:$alt_hits|sub=$sub_acc:$grown_len|wave=$destroyed|oo=$oo_acc\n";
