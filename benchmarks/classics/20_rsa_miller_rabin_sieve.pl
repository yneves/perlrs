use strict;
use warnings;

# Classic 20 — Sieve of Eratosthenes + Miller-Rabin Primality + Toy RSA Codec
# 1) Sieve of Eratosthenes up to 400,000 using vec() bitset
# 2) Deterministic Miller-Rabin primality verification on 10,000 candidates
# 3) Modular exponentiation (powmod) + RSA encrypt/decrypt roundtrip of text

sub powmod {
    my ($base, $exp, $mod) = @_;
    my $res = 1;
    $base %= $mod;
    while ($exp > 0) {
        if ($exp & 1) {
            $res = ($res * $base) % $mod;
        }
        $exp >>= 1;
        $base = ($base * $base) % $mod;
    }
    return $res;
}

sub is_prime_mr {
    my ($n) = @_;
    return 0 if $n < 2;
    return 1 if $n == 2 || $n == 3;
    return 0 if ($n & 1) == 0;
    my $d = $n - 1;
    my $s = 0;
    while (($d & 1) == 0) { $d >>= 1; $s++; }
    for my $a (2, 7, 61) {
        next if $a >= $n;
        my $x = powmod($a, $d, $n);
        next if $x == 1 || $x == $n - 1;
        my $comp = 1;
        for (my $r = 1; $r < $s; $r++) {
            $x = ($x * $x) % $n;
            if ($x == $n - 1) { $comp = 0; last; }
        }
        return 0 if $comp;
    }
    return 1;
}

# Part 1: Sieve of Eratosthenes up to 400,000 + compact 4096-bit vec() check
my $LIM = 400_000;
my @comp = (0) x ($LIM + 1);
my $lim_sqrt = int(sqrt($LIM));
for (my $p = 2; $p <= $lim_sqrt; $p++) {
    next if $comp[$p];
    for (my $m = $p * $p; $m <= $LIM; $m += $p) {
        $comp[$m] = 1;
    }
}
my ($prime_cnt, $last_prime) = (0, 2);
my $vec_bits = "";
my $vec_cnt = 0;
for (my $i = 2; $i <= $LIM; $i++) {
    if (!$comp[$i]) {
        $prime_cnt++;
        $last_prime = $i;
        if ($i < 4096) {
            vec($vec_bits, $i, 1) = 1;
        }
    }
}
for (my $i = 2; $i < 4096; $i++) {
    $vec_cnt++ if vec($vec_bits, $i, 1);
}

# Part 2: Miller-Rabin check on 5,000 odd numbers around 1,000,000
my $mr_primes = 0;
for (my $n = 1_000_001; $n < 1_010_001; $n += 2) {
    $mr_primes++ if is_prime_mr($n);
}

# Part 3: Toy RSA roundtrip (p=1009, q=1013, n=1022117, phi=1020096, e=17, d=1200113%phi=180017)
my ($p, $q) = (1009, 1013);
my $n = $p * $q;
my $phi = ($p - 1) * ($q - 1);
my $e = 17;
my $d = 180017; # (17 * 180017) % 1020096 == 1
my $msg = "Just another Perl hacker!";
my @enc = map { powmod(ord($_), $e, $n) } split //, $msg;
my $dec = join("", map { chr(powmod($_, $d, $n)) } @enc);
my $rsa_ok = ($dec eq $msg) ? 1 : 0;

print "crypto sieve_primes=$prime_cnt vec_4k=$vec_cnt last=$last_prime mr_primes=$mr_primes rsa_ok=$rsa_ok msg=[$dec]\n";
