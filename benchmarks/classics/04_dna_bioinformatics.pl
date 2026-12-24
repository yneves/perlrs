use strict;
use warnings;

# Classic 04 — BioPerl-Style DNA Genome Pipeline
# Generates a deterministic 480 KB DNA sequence, computes reverse complement
# via tr///, GC ratio, codon-to-amino-acid translation, and 6-mer frequencies.

my @bases = qw(A C G T);
my $seed = 42;
my @chunks;
for (my $i = 0; $i < 12000; $i++) {
    my $chunk = "";
    for (my $j = 0; $j < 40; $j++) {
        $seed = ($seed * 1103515245 + 12345) & 0x7fffffff;
        $chunk .= $bases[($seed >> 16) & 3];
    }
    push @chunks, $chunk;
}
my $dna = join("", @chunks);
my $len = length($dna);

# Reverse complement
my $revcomp = reverse($dna);
$revcomp =~ tr/ACGT/TGCA/;

# GC count via tr///
my $gc = ($dna =~ tr/GC//);

# Codon translation on first 60,000 nt (20,000 codons)
my %codon = (
    ATG => 'M', TAA => '*', TAG => '*', TGA => '*',
    GCT => 'A', GCC => 'A', GCA => 'A', GCG => 'A',
    GGT => 'G', GGC => 'G', GGA => 'G', GGG => 'G',
    TTT => 'F', TTC => 'F', TTA => 'L', TTG => 'L',
    CTT => 'L', CTC => 'L', CTA => 'L', CTG => 'L',
    ATT => 'I', ATC => 'I', ATA => 'I', GTT => 'V',
    GTC => 'V', GTA => 'V', GTG => 'V', TCT => 'S',
    TCC => 'S', TCA => 'S', TCG => 'S', AGT => 'S', AGC => 'S',
    CCT => 'P', CCC => 'P', CCA => 'P', CCG => 'P',
    ACT => 'T', ACC => 'T', ACA => 'T', ACG => 'T',
    TAT => 'Y', TAC => 'Y', CAT => 'H', CAC => 'H',
    CAA => 'Q', CAG => 'Q', AAT => 'N', AAC => 'N',
    AAA => 'K', AAG => 'K', GAT => 'D', GAC => 'D',
    GAA => 'E', GAG => 'E', TGT => 'C', TGC => 'C',
    TGG => 'W', CGT => 'R', CGC => 'R', CGA => 'R', CGG => 'R',
    AGA => 'R', AGG => 'R',
);

my %aa_freq;
my $stops = 0;
for (my $pos = 0; $pos + 3 <= 60000; $pos += 3) {
    my $c = substr($dna, $pos, 3);
    my $aa = $codon{$c} // '?';
    $aa_freq{$aa}++;
    $stops++ if $aa eq '*';
}

# 6-mer frequency count across first 120,000 nt
my %kmer;
for (my $pos = 0; $pos + 6 <= 120000; $pos++) {
    $kmer{ substr($dna, $pos, 6) }++;
}
my @top3 = (sort { $kmer{$b} <=> $kmer{$a} || $a cmp $b } keys %kmer)[0..2];
my $top_str = join(",", map { "$_:$kmer{$_}" } @top3);
my $rc_head = substr($revcomp, 0, 12);

print "dna len=$len gc=$gc stops=$stops unique_6mers=", scalar(keys %kmer),
      " rc_head=$rc_head top3=$top_str\n";
