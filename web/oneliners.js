// Verified collection of classic Perl 5 one-liners runnable directly inside perlrs (WASM & CLI).
// Every entry is tested against web/pkg/perlrs.wasm by Node.js before publishing.

export const CATEGORIES = [
  { id: 'all', label: 'All (25)' },
  { id: 'folklore', label: 'Folklore & Art' },
  { id: 'regex', label: 'Regex Wizardry' },
  { id: 'text', label: 'Text & Logs' },
  { id: 'math', label: 'Math & Algo' },
  { id: 'tools', label: 'Unix & JSON' },
  { id: 'gc', label: 'Zero-Leak GC' },
];

export const ONELINERS = [
  // ── Folklore & Art ────────────────────────────────────────────────────────
  {
    id: 'japh',
    category: 'folklore',
    title: 'Just Another Perl Hacker (JAPH)',
    blurb: 'Classic Usenet signature tradition: reverses an encoded word list, transforms characters, and joins it into the iconic slogan.',
    flags: ['-e'],
    code: 'print join(" ", map { scalar reverse($_) } qw(tsuJ rehtona lreP rekcah)), "\\n"',
    stdin: '',
  },
  {
    id: 'mandelbrot',
    category: 'folklore',
    title: 'ASCII Mandelbrot Set',
    blurb: 'Renders the classic Mandelbrot fractal in pure arithmetic using Perl\'s compact nested loops and character palette indexing.',
    flags: ['-e'],
    code: 'for my $y (-11..11) { for my $x (-39..20) { my ($zr,$zi,$n)=(0,0,0); my ($cr,$ci)=($x/20,$y/10); while ($zr*$zr+$zi*$zi<4 && $n<32) { ($zr,$zi)=($zr*$zr-$zi*$zi+$cr,2*$zr*$zi+$ci); $n++ } print substr(" .:-=+*#%@", int($n/3.5), 1) } print "\\n" }',
    stdin: '',
  },
  {
    id: 'sierpinski',
    category: 'folklore',
    title: 'Sierpinski Triangle (Bitwise)',
    blurb: 'One bitwise AND check ($x & $y) == 0 draws a 16-row Sierpinski fractal straight to stdout.',
    flags: ['-e'],
    code: 'for my $y (0..15) { print " " x (15-$y); for my $x (0..$y) { print(($x & ($y-$x)) ? "  " : "* ") } print "\\n" }',
    stdin: '',
  },
  {
    id: 'fizzbuzz',
    category: 'folklore',
    title: 'Terse FizzBuzz (1..30)',
    blurb: 'Zero branches: string concatenation plus Perl\'s logical-or fallback prints Fizz, Buzz, FizzBuzz, or the number.',
    flags: ['-e'],
    code: 'print((("Fizz" x !($_%3)) . ("Buzz" x !($_%5)) || $_), "\\n") for 1..30',
    stdin: '',
  },

  // ── Regex Wizardry ────────────────────────────────────────────────────────
  {
    id: 'prime-regex',
    category: 'regex',
    title: 'Unary Prime Number Test (The Legend)',
    blurb: 'Abigail\'s famous Perl regex tests primality by turning n into n "1"s and asking the backtracking engine if it divides evenly.',
    flags: ['-le'],
    code: 'print join(" ", grep { (1 x $_) !~ /^1?$|^(11+?)\\1+$/ } 1..50)',
    stdin: '',
  },
  {
    id: 'palindromes',
    category: 'regex',
    title: 'Find Palindromic Words',
    blurb: 'Scans text and collects every word of 3+ letters that reads identically backwards.',
    flags: ['-ne'],
    code: 'for (split /\\W+/, lc) { print "$_\\n" if length >= 3 && $_ eq reverse($_) }',
    stdin: 'Madam in Eden saw a level kayak racecar near the noon civic rotor stats.',
  },
  {
    id: 'camel-to-snake',
    category: 'regex',
    title: 'CamelCase to snake_case',
    blurb: 'Uses regex capture substitution with /g to convert camelCase and PascalCase identifiers into snake_case.',
    flags: ['-pe'],
    code: 's/([a-z0-9])([A-Z])/$1_$2/g; $_ = lc($_)',
    stdin: 'parseHttpRequest\ngetUserProfileById\nClassicPerl5Runtime\ntokenStreamIndex\n',
  },
  {
    id: 'rot13',
    category: 'regex',
    title: 'ROT13 Cipher (tr///)',
    blurb: 'Perl\'s transliteration operator applies the classic Usenet spoiler cipher in a single pass.',
    flags: ['-pe'],
    code: 'tr/A-Za-z/N-ZA-Mn-za-m/',
    stdin: 'Whfg Nabgure Crey Unpxre!\nUryyb sebz Crey5 va JroNffrzoyl!\n',
  },
  {
    id: 'kv-extract',
    category: 'regex',
    title: 'Extract key=value Pairs from Logs',
    blurb: 'Uses a global regex loop to pull structured key=value fields out of messy log lines.',
    flags: ['-ne'],
    code: 'while (/([a-z_]+)=([^\\s]+)/g) { print "$1 => $2\\n" }',
    stdin: '2026-12-23T19:00Z INFO user=alice action=deploy status=200 ms=14\n2026-12-23T19:01Z WARN user=bob action=retry status=503 ms=412\n',
  },
  {
    id: 'email-harvest',
    category: 'regex',
    title: 'Extract & Dedupe Email Addresses',
    blurb: 'Combines regex matching with the classic seen-hash idiom to extract unique emails in order.',
    flags: ['-ne'],
    code: 'while (/([\\w.+-]+@[\\w.-]+\\.[a-z]{2,})/gi) { my $e = lc($1); print "$e\\n" unless $seen{$e}++ }',
    stdin: 'Contact Larry@perl.org, support@cpan.org, or LARRY@PERL.ORG.\nCc: dev-team@rust-lang.org, ops@yneves.com\n',
  },

  // ── Text & Logs ───────────────────────────────────────────────────────────
  {
    id: 'log-status',
    category: 'text',
    title: 'HTTP Access Log Status Counter',
    blurb: 'Classic ops one-liner: autosplits whitespace columns with -lane and tallies HTTP status codes.',
    flags: ['-lane'],
    code: '$c{$F[2]}++; END { print "$_: $c{$_}" for sort keys %c }',
    stdin: 'GET /index.html 200 12ms\nGET /docs.html 200 8ms\nPOST /login 401 31ms\nGET /wasm.bin 200 19ms\nGET /missing 404 4ms\nGET /api/v1 500 83ms\nGET /index.html 200 9ms\n',
  },
  {
    id: 'dedupe-order',
    category: 'text',
    title: 'Order-Preserving Dedupe (uniq without sort)',
    blurb: 'Probably the most pasted Perl one-liner in history: !$seen{$_}++ keeps first occurrence without reordering.',
    flags: ['-ne'],
    code: 'print unless $seen{$_}++',
    stdin: 'cherry\napple\nbanana\napple\ndate\ncherry\nelderberry\nbanana\n',
  },
  {
    id: 'csv-rollup',
    category: 'text',
    title: 'CSV Revenue Rollup (-F,)',
    blurb: 'Splits comma-separated rows, sums revenue per region, and formats aligned currency totals.',
    flags: ['-F,', '-lane'],
    code: 'next if $. == 1; $sum{$F[0]} += $F[2]; END { printf "%-8s $%8.2f\\n", $_, $sum{$_} for sort keys %sum }',
    stdin: 'region,product,amount\nwest,widget,120.50\neast,gadget,89.00\nwest,gadget,45.25\nnorth,widget,210.00\neast,widget,33.75\nnorth,gizmo,64.50\n',
  },
  {
    id: 'word-freq',
    category: 'text',
    title: 'Word Frequency Top 8 (-0777 slurp)',
    blurb: 'Slurps entire input into $_, counts lowercased words, and prints the top 8 by frequency.',
    flags: ['-0777', '-ne'],
    code: '$w{lc($_)}++ for split /\\W+/; delete $w{""}; my @t = sort { $w{$b} <=> $w{$a} || $a cmp $b } keys %w; printf "%2d  %s\\n", $w{$_}, $_ for @t[0..7]',
    stdin: 'There is more than one way to do it. Perl makes easy things easy and hard things possible. Easy, fast, possible, and more than one way to do it with Perl!',
  },
  {
    id: 'line-numbers',
    category: 'text',
    title: 'Number Non-Empty Lines (-pe)',
    blurb: 'Uses Perl\'s line-counter punctuation variable $. inside an auto-printing -pe filter.',
    flags: ['-pe'],
    code: 's/^/sprintf("%3d | ", ++$n)/e if /\\S/',
    stdin: 'use strict;\nuse warnings;\n\nsub greet {\n    my ($name) = @_;\n    return "hello, $name";\n}\n',
  },

  // ── Math & Algo ───────────────────────────────────────────────────────────
  {
    id: 'sieve',
    category: 'math',
    title: 'Sieve of Eratosthenes (<= 100)',
    blurb: 'Computes all primes up to 100 using an array mark table in a single line.',
    flags: ['-le'],
    code: 'my ($n,@c)=(100); for my $i (2..$n) { next if $c[$i]; push @p,$i; for (my $j=$i*$i; $j<=$n; $j+=$i) { $c[$j]=1 } } print join(" ", @p)',
    stdin: '',
  },
  {
    id: 'fibonacci-phi',
    category: 'math',
    title: 'Fibonacci & Golden Ratio Convergence',
    blurb: 'Parallel list swap ($a,$b)=($b,$a+$b) generates Fibonacci numbers and watches their ratio converge to phi.',
    flags: ['-e'],
    code: 'my ($a,$b)=(1,1); for (1..14) { printf "%2d: %4d  ratio=%.8f\\n", $_, $a, $b/$a; ($a,$b)=($b,$a+$b) }',
    stdin: '',
  },
  {
    id: 'matrix-transpose',
    category: 'math',
    title: 'Transpose a Matrix (-ane)',
    blurb: 'Reads whitespace-delimited rows into a 2D column array and prints rows as columns.',
    flags: ['-ane'],
    code: 'push @{$m[$_]}, $F[$_] for 0..$#F; END { print join(" ", @$_), "\\n" for @m }',
    stdin: '1 2 3 4\n5 6 7 8\n9 10 11 12\n',
  },
  {
    id: 'anagrams',
    category: 'math',
    title: 'Group Anagrams by Signature',
    blurb: 'Hashes each word by its sorted letters to cluster every anagram family cleanly.',
    flags: ['-e'],
    code: 'my %g; push @{$g{join "", sort split //, $_}}, $_ for qw(listen silent enlist stone tones notes evil vile live dust); print join(", ", @$_), "\\n" for grep { @$_ > 1 } values %g',
    stdin: '',
  },
  {
    id: 'roman',
    category: 'math',
    title: 'Decimal to Roman Numerals',
    blurb: 'Greedy subtraction loop converts years into classic Roman numerals.',
    flags: ['-e'],
    code: 'my @r=([1000,"M"],[900,"CM"],[500,"D"],[400,"CD"],[100,"C"],[90,"XC"],[50,"L"],[40,"XL"],[10,"X"],[9,"IX"],[5,"V"],[4,"IV"],[1,"I"]); for my $y (1987,1999,2024,2026) { my ($n,$s)=($y,""); for my $p (@r) { while ($n>=$p->[0]) { $s.=$p->[1]; $n-=$p->[0] } } print "$y => $s\\n" }',
    stdin: '',
  },

  // ── Unix & JSON ───────────────────────────────────────────────────────────
  {
    id: 'json-query',
    category: 'tools',
    title: 'JSON Decode & Pretty Print (-MJSON::PP)',
    blurb: 'Decodes JSON from stdin with perlrs\'s built-in zero-overhead JSON codec and emits sorted pretty JSON.',
    flags: ['-MJSON::PP', '-0777', '-ne'],
    code: 'my $d = decode_json($_); print "runtime=$d->{runtime} speedup=$d->{speedup}x\\n"; print JSON::PP->new->pretty->encode($d)',
    stdin: '{"runtime":"perlrs","lang":"Rust","speedup":33.3,"features":["wasm","cycle-gc","arm64-jit"],"leaks":0}',
  },
  {
    id: 'hexdump',
    category: 'tools',
    title: 'Hex Dump (xxd-style)',
    blurb: 'Uses Perl\'s unpack("H2") and printable ASCII folding to format a clean 16-byte-per-row hex dump.',
    flags: ['-0777', '-ne'],
    code: 'my $s=$_; for (my $i=0; $i<length($s); $i+=16) { my $c=substr($s,$i,16); my $h=join(" ", map { sprintf("%02x", ord($_)) } split //, $c); my $a=$c; $a=~s/[^\\x20-\\x7e]/./g; printf "%04x: %-47s  %s\\n", $i, $h, $a }',
    stdin: 'Just Another Perl Hacker\n0123456789ABCDEF\n',
  },
  {
    id: 'histogram',
    category: 'tools',
    title: 'ASCII Bar Chart Histogram',
    blurb: 'Turns numeric label/value pairs into a proportional Unicode/ASCII bar chart scaled to the max entry.',
    flags: ['-lane'],
    code: 'push @k,$F[0]; $v{$F[0]}=$F[1]; $max=$F[1] if $F[1]>$max; END { for (@k) { my $w=int(30*$v{$_}/($max||1)); printf "%-10s |%-30s| %s\\n", $_, "#" x $w, $v{$_} } }',
    stdin: 'num_loop 33.3\nregex_sub 4.8\nring_gc 4.5\noo_calls 3.4\nhash_freq 2.8\nlog_parse 2.4\n',
  },

  // ── Zero-Leak GC ──────────────────────────────────────────────────────────
  {
    id: 'gc-cycles',
    category: 'gc',
    title: '50,000 Cyclic Hash Rings (Zero Leaks)',
    blurb: 'Classic Perl 5 leaks every self-referencing pair unless weakened. perlrs\'s Bacon-Rajan cycle collector reclaims them automatically.',
    flags: ['--gc-stats', '-e'],
    code: 'for (1..50000) { my $a={}; my $b={}; $a->{n}=$b; $b->{n}=$a } print "created & freed 50,000 cyclic hash pairs\\n"',
    stdin: '',
  },
  {
    id: 'gc-closures',
    category: 'gc',
    title: '10,000 Self-Capturing Closures + DESTROY',
    blurb: 'Creates 10,000 closure reference cycles, then demonstrates deterministic DESTROY execution on scope exit (matching perl v5.34.1).',
    flags: ['--gc-stats', '-e'],
    code: 'for (1..10000) { my $f; $f = sub { return $f } } { package Guard; sub new { bless { n => $_[1] }, $_[0] } sub DESTROY { print "DESTROY $_[0]->{n}\\n" } package main; my $g1 = Guard->new("outer"); my $g2 = Guard->new("inner"); } print "scope exited cleanly\\n"',
    stdin: '',
  },
];

export function formatCliCommand(flags, code, bin = 'perlrs') {
  const f = (flags || []).filter(Boolean);
  const flagStr = f.length ? `${f.join(' ')} ` : '';
  const escaped = (code || '').replace(/'/g, "'\\''");
  return `${bin} ${flagStr}'${escaped}'`;
}
