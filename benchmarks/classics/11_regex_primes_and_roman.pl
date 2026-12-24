use strict;
use warnings;

# Classic 11 — Abigail's Unary Prime Regex, Roman Numerals & Perl Nerdery
# 1) Famous classic Perl backreference primality regex: (1 x $n) !~ /^1?$|^(11+?)\1+$/
# 2) Full Roman numeral encode + decode roundtrip for 1..3999 (repeated 15x)
# 3) Word anagram grouping & Schwartzian rank

# Part 1: Abigail's regex prime finder for 1..700
my @primes;
for my $n (1 .. 700) {
    if (('1' x $n) !~ /^1?$|^(11+?)\1+$/) {
        push @primes, $n;
    }
}

# Part 2: Roman numeral codec roundtrip 1..3999
my @rom_tbl = (
    [1000, 'M'], [900, 'CM'], [500, 'D'], [400, 'CD'],
    [100,  'C'], [90,  'XC'], [50,  'L'], [40,  'XL'],
    [10,   'X'], [9,   'IX'], [5,   'V'], [4,   'IV'], [1, 'I'],
);
my %rom_val = (I => 1, V => 5, X => 10, L => 50, C => 100, D => 500, M => 1000);

sub to_roman {
    my ($n) = @_;
    my $out = "";
    for my $pair (@rom_tbl) {
        while ($n >= $pair->[0]) {
            $out .= $pair->[1];
            $n -= $pair->[0];
        }
    }
    return $out;
}

sub from_roman {
    my ($s) = @_;
    my @ch = split //, $s;
    my $tot = 0;
    for (my $i = 0; $i < @ch; $i++) {
        my $v = $rom_val{ $ch[$i] };
        my $nv = ($i + 1 < @ch) ? $rom_val{ $ch[$i + 1] } : 0;
        $tot += ($v < $nv) ? -$v : $v;
    }
    return $tot;
}

my $rom_ok = 0;
my $rom_chars = 0;
for (my $rep = 0; $rep < 8; $rep++) {
    for (my $n = 1; $n <= 3999; $n++) {
        my $r = to_roman($n);
        $rom_chars += length($r);
        $rom_ok++ if from_roman($r) == $n;
    }
}

print "perl_lore primes=", scalar(@primes), " max_prime=", $primes[-1],
      " roman_ok=$rom_ok roman_chars=$rom_chars\n";
