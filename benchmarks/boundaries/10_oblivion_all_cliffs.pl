use strict;
use warnings;

# Stage 10 (BOSS LEVEL — Oblivion Combo):
# Combines ALL 4 cliffs in a single script:
#  1) 500,000,000 integer loop iterations (50 * sum(1..10M))
#  2) 2,000,000 cyclic hash+closure+payload objects (512B payloads = > 2.5 GB leak in classic Perl 5)
#  3) 10,000-char adversarial ReDoS validation (^([a-z]+-?[a-z]+)+$)
#  4) 50 MB global regex substitution (s/\b[a-z]{4}\b/XXXX/g)

# 1) 500M numeric compute
my $num_chk = 0;
for (my $r = 0; $r < 50; $r++) {
    my $s = 0;
    for (my $i = 1; $i <= 10_000_000; $i++) {
        $s += $i;
    }
    $num_chk += ($s % 1_000_000_007);
}

# 2) 2M cyclic graphs & closures
for (my $i = 0; $i < 1_000_000; $i++) {
    my $a = { id => $i, pad => "x" x 256 };
    my $b = { id => $i, up => $a, pad => "y" x 256 };
    $a->{down} = $b;
}
for (my $i = 0; $i < 1_000_000; $i++) {
    my $buf = "z" x 512;
    my $f;
    $f = sub { return length($buf) if $_[0]; $f->(1) };
}

# 3) 10,000-char ReDoS validation
my $redos_bad = ("a" x 10_000) . "!";
my $redos_ok  = ("ab-" x 100) . "cd";
my $r1 = ($redos_bad =~ /^([a-z]+-?[a-z]+)+$/) ? 1 : 0;
my $r2 = ($redos_ok  =~ /^([a-z]+-?[a-z]+)+$/) ? 1 : 0;

# 4) 50 MB regex rewrite
my $big = ("the quick brown fox jumps over 12345 lazy dogs\n") x 1_000_000;
my $subs = ($big =~ s/\b[a-z]{4}\b/XXXX/g);

print "stage=10 num=$num_chk cycles=2000000 redos=$r1:$r2 subs=$subs\n";
