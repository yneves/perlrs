#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./target/release/perlrs}"
PERL="${PERL:-perl}"

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    cargo build --release
fi

echo "=== perlrs vs classic perl Benchmark Suite ==="
echo "perlrs: $BIN"
echo "perl:   $($PERL -e 'print $^V')"
echo ""

measure() {
    local label="$1"
    local cmd_a="$2"
    local cmd_b="$3"

    echo "--- $label ---"
    /usr/bin/time -l bash -c "$cmd_a" 2>&1 | awk '
        /real/ { printf "  perlrs  time: %ss\n", $1 }
        /maximum resident set size/ { printf "  perlrs  RSS : %.2f MB\n", $1 / 1048576 }
    '
    /usr/bin/time -l bash -c "$cmd_b" 2>&1 | awk '
        /real/ { printf "  perl    time: %ss\n", $1 }
        /maximum resident set size/ { printf "  perl    RSS : %.2f MB\n", $1 / 1048576 }
    '
    echo ""
}

# 1. Numeric loop
NUM_CODE='my $s = 0; for (my $i = 1; $i <= 5000000; $i++) { $s += $i } print "$s\n"'
measure "1. Numeric loop (sum 1..5,000,000)" "$BIN -e '$NUM_CODE'" "$PERL -e '$NUM_CODE'"

# 2. Hash word frequency
HASH_CODE='my %h; for my $i (1..200000) { $h{"k" . ($i % 5000)}++ } print scalar(keys %h), "\n"'
measure "2. Hash word frequency (200k inserts)" "$BIN -e '$HASH_CODE'" "$PERL -e '$HASH_CODE'"

# 3. Large-text regex search & substitution
RX_CODE='my $s = ("the quick brown fox jumps over 12345 lazy dogs\n") x 100000; my $c = ($s =~ s/\b[a-z]{4}\b/XXXX/g); print "$c\n"'
measure "3. Regex s///g on ~5MB text" "$BIN -e '$RX_CODE'" "$PERL -e '$RX_CODE'"

# 4. OO bless + method calls
OO_CODE='package C; sub new { bless { n => $_[1] }, $_[0] } sub inc { $_[0]->{n}++ } package main; my $c = C->new(0); for (my $i = 0; $i < 500000; $i++) { $c->inc() } print "$c->{n}\n"'
measure "4. OO bless + 500k method calls" "$BIN -e '$OO_CODE'" "$PERL -e '$OO_CODE'"

# 5. CLI one-liner -n -a
TMP_LOG=$(mktemp)
trap 'rm -f "$TMP_LOG"' EXIT
seq 1 50000 | awk '{print "user"$1%500" "$1" ok"}' > "$TMP_LOG"
measure "5. Log one-liner (-n -a, 50k lines)" "$BIN -n -a -e '\$s += \$F[1]; END { print \"\$s\\n\" }' $TMP_LOG" "$PERL -n -a -e '\$s += \$F[1]; END { print \"\$s\\n\" }' $TMP_LOG"

# 6. Cyclic object memory leak comparison
LEAK_CODE='for (my $i = 0; $i < 200000; $i++) { my $a = { x => "data" x 20 }; my $b = { y => $a }; $a->{z} = $b } print "done\n"'
measure "6. Cyclic graph memory leak test (200k cycles)" "$BIN -e '$LEAK_CODE'" "$PERL -e '$LEAK_CODE'"
