use strict;
use warnings;

# Classic 06 — 2nd-Order Markov Chain Text Generator
# Trains a bigram -> next-word transition table on a classic Perl lore corpus
# and generates 40,000 deterministic words using an LCG PRNG, then verifies
# transition counts, vocabulary coverage, and rolling word digest.

my $corpus = join(" ", (
    "there is more than one way to do it in perl when hashes and regexes dance together",
    "a camel walks across the desert carrying sigils scalars arrays hashes and closures",
    "in the beginning there were regular expressions and the regular expressions were fast",
    "the schwartzian transform sorts records by caching keys inside anonymous array references",
    "sigils mark context where scalar array and hash speak clearly to every careful reader",
    "classic perl scripts glue pipelines logs genomes and sockets without breaking a sweat",
    "when cyclic graphs accumulate reference counting leaks unless a cycle collector sweeps them",
    "modern bytecode and native loops turn nostalgic perl idioms into blazing production tools",
) x 8);

my @words = split /\s+/, $corpus;
my %chain;
for (my $i = 0; $i + 2 < @words; $i++) {
    my $key = $words[$i] . " " . $words[$i + 1];
    push @{ $chain{$key} }, $words[$i + 2];
}

my $seed = 20261224;
my ($w1, $w2) = ($words[0], $words[1]);
my %gen_freq;
my $digest = 0;
my @sample;

for (my $n = 0; $n < 40_000; $n++) {
    my $key = "$w1 $w2";
    my $opts = $chain{$key};
    if (!$opts || !@$opts) {
        ($w1, $w2) = ($words[0], $words[1]);
        $opts = $chain{"$w1 $w2"};
    }
    $seed = ($seed * 1103515245 + 12345) & 0x7fffffff;
    my $next = $opts->[($seed >> 16) % scalar(@$opts)];
    $gen_freq{$next}++;
    $digest = ($digest * 33 + length($next) + ord(substr($next, 0, 1))) % 1_000_000_007;
    push @sample, $next if $n < 8;
    ($w1, $w2) = ($w2, $next);
}

my $top_word = (sort { $gen_freq{$b} <=> $gen_freq{$a} || $a cmp $b } keys %gen_freq)[0];
print "markov states=", scalar(keys %chain), " generated=40000 vocab=", scalar(keys %gen_freq),
      " top=$top_word:$gen_freq{$top_word} digest=$digest sample=[", join(" ", @sample), "]\n";
