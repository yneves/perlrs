# `perlrs` Benchmark & Stress Suites

All performance, parity, and boundary suites live under `benchmarks/` (**190 total workloads** across 6 suites) and compare `./target/release/perlrs` head-to-head against classic C `/usr/bin/perl` (`v5.34.1`) on identical pure Perl 5 code.

## Directory Layout

```text
benchmarks/
├── run-all.sh      # Run all 6 suites (or any single suite: micro | classics | hardcore | oneliners | boundaries | stress)
├── bench.sh        # 50-workload core micro/macro suite (asserts >= 2x faster & lighter RSS)
├── classics/       # 25 classic Perl 5 programs (Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, JSON, ...)
│   ├── run.sh
│   └── 01..25_*.pl
├── hardcore/       # 15 hardcore zero-dep Perl systems/algorithms (SHA-256, AES-128, CHIP-8, Forth, Chess Perft, DPLL SAT, Reed-Solomon, B-Tree, 3D Donut, NFA, LZ77, PDE/MC, Compiler+VM)
│   ├── run.sh
│   └── 01..15_*.pl
├── oneliners/      # 50 classic & hardcore crazy one-liners (3-SAT regex, recursive (?1) parens, Rule 110, 1-line Life/BF/8-Queens/Y-Combinator/Base64/Quine/JAPHs)
│   └── run.sh
├── boundaries/     # 25 escalating cliff scripts pushing classic Perl 5 past timeout / 1 GB OOM
│   ├── run.sh
│   └── 01..25_*.pl
└── stress/         # 24 differential parity stress scripts + 14-check CLI flag suite
    ├── run.sh
    └── 01..25_*.pl
```

## Quickstart

```bash
# Run everything (190 workloads across all 6 suites)
./benchmarks/run-all.sh

# Or run individual suites
./benchmarks/run-all.sh micro --assert-2x
./benchmarks/run-all.sh classics --runs 3
./benchmarks/run-all.sh hardcore --runs 3
./benchmarks/run-all.sh oneliners
./benchmarks/run-all.sh boundaries --timeout 8 --max-rss-mb 1024
./benchmarks/run-all.sh stress

# Filter a single script or test pure bytecode mode (--no-jit)
./benchmarks/classics/run.sh spectral
./benchmarks/boundaries/run.sh --no-jit 17_
```

---

## 1. Boundary Stress Suite (`benchmarks/boundaries/run.sh`)

Identical guardrails on both engines: **8.0 s timeout** and **1,024 MB live RSS cap** (polled every 15 ms; peak RSS via `os.wait4` `ru_maxrss`; warm stages where both engines finish `OK` use median of 5 interleaved A/B trials).

**Result (macOS ARM64, JIT):** Classic Perl 5 survived **4 / 25**; `perlrs` survived **25 / 25** (**21 / 25** classic Perl 5 runtime/memory cliffs surpassed while `perlrs` finished cleanly).

| Stage | Workload | Perl 5 | `perlrs` | Speedup | Peak RSS (`perl` vs `perlrs`) | Verdict |
|---|---|---|---:|---:|---:|---|
| `01_warm_cyclic_200k.pl` | 200k cyclic pairs + 50k self-closures | `OK` (0.088s) | `0.067s` | **1.33×** | `175.8M` vs `9.3M` (**18.84×**) | Exact |
| `02_heavy_oo_dispatch_40m.pl` | 40M polymorphic OO calls (3 classes) | `OK` (2.645s) | `0.748s` | **3.54×** | `4.8M` vs `3.8M` (`1.25×`) | Exact |
| `03_heavy_regex_subst_100mb.pl` | ~94 MB `s/\b[a-z]{4}\b/XXXX/g` (6M hits) | `OK` (0.898s) | `0.173s` | **5.18×** | `186.0M` vs `183.7M` (`1.01×`) | Exact |
| `04_heavy_hash_crunch_5m.pl` | 5M dynamic hash updates (10k keys) | `OK` (0.259s) | `0.064s` | **4.06×** | `6.2M` vs `4.7M` (`1.32×`) | Exact |
| `05_cliff_numeric_1b.pl` | 1B integer loop iterations | `TIMEOUT` (>8.0s) | `0.257s` | **> 31.1×** | `4.7M` vs `3.5M` (`1.33×`) | **Perl 5 timed out** |
| `06_cliff_cyclic_trees_2m.pl` | 2M cyclic parent-child tree pairs | `OOM_CAP` (0.282s*) | `0.172s` | `1.64×`* | `> 1033M` vs `7.5M` (**> 136.8×**) | **Perl 5 OOM (>1 GB)** |
| `07_cliff_closure_leaks_2m.pl` | 2M self-capturing closures (512 B) | `OOM_CAP` (0.260s*) | `0.318s` | *early kill* | `> 1121M` vs `5.5M` (**> 203.0×**) | **Perl 5 OOM (>1 GB)** |
| `08_cliff_redos_5k.pl` | 20 slug/ID ReDoS checks up to 5k chars | `TIMEOUT` (>8.0s) | `0.024s` | **> 341.2×** | `4.7M` vs `4.6M` (`1.02×`) | **Perl 5 timed out** |
| `09_cliff_stateful_service_1_5m.pl` | 1.5M cyclic daemon requests + guards | `OOM_CAP` (0.384s*) | `1.623s` | *early kill* | `> 1054M` vs `7.1M` (**> 147.5×**) | **Perl 5 OOM (>1 GB)** |
| `10_oblivion_all_cliffs.pl` | 500M loop + 2M cycles + 10k ReDoS + 50 MB `s///g` | `OOM_CAP` (7.976s*) | `0.450s` | **17.73×*** | `> 1051M` vs `98.5M` (**> 10.6×**) | **Perl 5 OOM (>1 GB)** |
| `11_cliff_quad_cyclic_dom_1m.pl` | 1M quad-linked cyclic DOM trees | `OOM_CAP` (0.443s*) | `0.889s` | *early kill* | `> 1064M` vs `6.6M` (**> 160.7×**) | **Perl 5 OOM (>1 GB)** |
| `12_cliff_multi_redos_validators.pl` | Multi-pattern path/token/slug ReDoS pack | `TIMEOUT` (>8.0s) | `0.022s` | **> 365.7×** | `4.7M` vs `4.7M` (`1.01×`) | **Perl 5 timed out** |
| `13_cliff_event_bus_pubsub_1m.pl` | 1M EventBus pub/sub closure lifecycles | `OOM_CAP` (0.612s*) | `1.711s` | *early kill* | `> 1060M` vs `6.8M` (**> 155.9×**) | **Perl 5 OOM (>1 GB)** |
| `14_cliff_collatz_2m.pl` | Collatz (`3n+1`) `1..2,000,000` (277.2M steps) | `TIMEOUT` (>8.0s) | `1.378s` | **> 5.8×** | `4.7M` vs `3.6M` (`1.30×`) | **Perl 5 timed out** |
| `15_cliff_lcg_500m.pl` | 500M integer LCG bitwise/branch stream | `TIMEOUT` (>8.0s) | `4.108s` | **> 1.9×** | `4.6M` vs `3.6M` (`1.27×`) | **Perl 5 timed out** |
| `16_supernova_multi_cliff.pl` | 1M Collatz + 1M cyclic DOM + 6k ReDoS + 60 MB `s///g` | `OOM_CAP` (6.045s*) | `1.011s` | **5.98×*** | `> 1078M` vs `118.1M` (**> 9.1×**) | **Perl 5 OOM (>1 GB)** |
| `17_cliff_mandelbrot_hi_res.pl` | 1200×700 × 400-iter FP Mandelbrot (82.9M iters) | `TIMEOUT` (>8.0s) | `1.392s` | **> 5.7×** | `4.7M` vs `3.7M` (`1.28×`) | **Perl 5 timed out** |
| `18_cliff_lru_cache_1_5m.pl` | 1.5M doubly-linked LRU cache evictions | `OOM_CAP` (0.351s*) | `0.296s` | `1.19×`* | `> 1045M` vs `7.7M` (**> 136.2×**) | **Perl 5 OOM (>1 GB)** |
| `19_cliff_regex_header_bomb.pl` | 8k-char HTTP header/cookie/host ReDoS workload | `TIMEOUT` (>8.0s) | `0.023s` | **> 349.4×** | `4.8M` vs `4.5M` (`1.05×`) | **Perl 5 timed out** |
| `20_big_bang_ultimate_gauntlet.pl` | 500M Int + FP Mandelbrot + 1.5M cycles + ReDoS + 60 MB `s///g` | `TIMEOUT` (>8.0s) | `0.827s` | **> 9.7×** | `4.8M`† vs `123.9M`† | **Perl 5 timed out** |
| `21_cliff_fp_series_newton.pl` | 120M Nilakantha π series + 200k×20 Newton sqrt (F64 JIT) | `TIMEOUT` (>8.0s) | `0.897s` | **> 8.9×** | `4.7M` vs `3.8M` (`1.25×`) | **Perl 5 timed out** |
| `22_cliff_cyclic_cfg_1m.pl` | 1M cyclic 3-block compiler CFG graphs | `OOM_CAP` (0.481s*) | `3.348s` | *early kill* | `> 1052M` vs `6.4M` (**> 164.6×**) | **Perl 5 OOM (>1 GB)** |
| `23_cliff_redos_json_10k.pl` | 10k-char JSON/JWT/kebab/snake ReDoS test pack | `TIMEOUT` (>8.0s) | `0.019s` | **> 421.5×** | `4.8M` vs `4.7M` (`1.03×`) | **Perl 5 timed out** |
| `24_cliff_poly_gc_jit_storm.pl` | 1M Collatz + Mandelbrot + 1.25M poly OO cycles + 60 MB `s///g` | `OOM_CAP` (7.255s*) | `1.278s` | **5.68×*** | `> 1032M` vs `129.1M` (**> 8.0×**) | **Perl 5 OOM (>1 GB)** |
| `25_heat_death_final_boss.pl` | All 6 cliffs combined (Int + F64 + Cycles + ReDoS + OO + `s///g`) | `TIMEOUT` (>8.0s) | `1.481s` | **> 5.4×** | `4.7M`† vs `134.8M`† | **Perl 5 timed out** |

\* On `OOM_CAP` stages, classic Perl 5 was killed mid-run after blowing past 1,024 MB RSS; `perlrs` completed 100% of iterations with flat RSS.  
† On multi-cliff `TIMEOUT` stages (Stages 10, 20, and 25), classic Perl 5 timed out before completing all phases (so Perl 5's peak RSS reflects partial execution only, while `perlrs` finished 100% of phases).

---

## 2. Classic Perl 5 Benchmarks (`benchmarks/classics/run.sh`)

25 representative real-world and algorithmic Perl 5 programs asserting **100% byte-for-byte `stdout` + exit-code parity** vs `perl v5.34.1` (median of 5 interleaved runs; note: `12_mini_lisp_eval.pl` omits Perl 5's 24 `Deep recursion` stderr warnings):

**Summary:** **25 / 25 `stdout`+rc EXACT** (25 / 25 faster JIT, 25 / 25 faster `--no-jit` min `1.18×`, 0 wall-time speed losses) | **`1.74×` JIT / `1.60×` no-JIT geomean speedup** | **`1.18×` lighter geomean RSS**. Zero-loss refers to wall-time speed; `4/25` JIT classics use slightly more peak RSS than Perl 5 (`14_markdown_to_html.pl` (0.79×), `23_perl_to_c_transpiler.pl` (0.93×), `11_regex_primes_and_roman.pl` (0.95×), `03_brainfuck_vm.pl` (0.99×)); `5/25` `--no-jit` (adds `04_dna_bioinformatics.pl` (0.98×)).

| Script | Description | Perl 5 | `perlrs` | Speedup | Peak RSS | Parity |
|---|---|---:|---:|---:|---:|---|
| `01_mandelbrot_ascii.pl` | 360×180 ASCII Mandelbrot fractal (ARM64 F64 JIT) | `0.300s` | `0.043s` | **6.99×** | `4.77M` vs `4.09M` (`1.16×`) | `EXACT` |
| `02_conway_life_torus.pl` | Conway's Game of Life (64×64 torus, 220 gens) | `0.254s` | `0.106s` | **2.39×** | `5.33M` vs `4.19M` (`1.27×`) | `EXACT` |
| `03_brainfuck_vm.pl` | Brainfuck VM (Hello World + 292k compute steps) | `0.034s` | `0.018s` | **1.90×** | `4.86M` vs `4.92M` (`0.99×`) | `EXACT` |
| `04_dna_bioinformatics.pl` | BioPerl DNA revcomp (`tr///`), codons & 6-mers (480 KB) | `0.053s` | `0.044s` | **1.22×** | `8.61M` vs `8.61M` (`1.00×`) | `EXACT` |
| `05_apache_log_analytics.pl` | 100k Apache Combined Log parse + p95 + Schwartzian | `0.090s` | `0.070s` | **1.29×** | `9.19M` vs `5.56M` (**1.65×**) | `EXACT` |
| `06_markov_chain_novel.pl` | 2nd-order Markov chain text generator (40k words) | `0.017s` | `0.014s` | **1.21×** | `4.91M` vs `4.33M` (`1.13×`) | `EXACT` |
| `07_recursive_expr_calc.pl` | Recursive-descent lexer, parser & AST eval (12k exprs) | `0.192s` | `0.141s` | **1.36×** | `4.78M` vs `4.30M` (`1.11×`) | `EXACT` |
| `08_lzw_codec_roundtrip.pl` | Lossless LZW codec roundtrip (151 KB, 6.89× ratio) | `0.031s` | `0.023s` | **1.35×** | `9.31M` vs `6.91M` (**1.35×**) | `EXACT` |
| `09_dijkstra_maze_solver.pl` | Binary-heap Dijkstra on weighted 80×80 grid (4 runs) | `0.048s` | `0.030s` | **1.57×** | `5.55M` vs `4.47M` (`1.24×`) | `EXACT` |
| `10_nbody_solar_sim.pl` | 5-body Jovian solar system leapfrog sim (150k steps) | `0.654s` | `0.454s` | **1.44×** | `4.72M` vs `4.06M` (`1.16×`) | `EXACT` |
| `11_regex_primes_and_roman.pl` | Abigail's prime regex + 31,992 Roman numeral roundtrips | `0.076s` | `0.059s` | **1.28×** | `4.95M` vs `5.20M` (`0.95×`) | `EXACT` |
| `12_mini_lisp_eval.pl` | S-expression Lisp interpreter (`lambda`, `fact(12)`, `fib(19)`) | `0.213s` | `0.160s` | **1.34×** | `5.52M` vs `4.75M` (`1.16×`) | `EXACT` |
| `13_raytracer_spheres.pl` | 3D sphere raytracer + checkered floor + shadows (180×100) | `0.051s` | `0.026s` | **1.95×** | `4.80M` vs `4.36M` (`1.10×`) | `EXACT` |
| `14_markdown_to_html.pl` | Regex-powered Markdown-to-HTML compiler (157 KB) | `0.011s` | `0.009s` | **1.29×** | `6.95M` vs `8.80M` (`0.79×`) | `EXACT` |
| `15_json_parser_and_query.pl` | Recursive-descent `\G` JSON parser & aggregator (2k docs) | `0.040s` | `0.026s` | **1.53×** | `4.92M` vs `4.80M` (`1.03×`) | `EXACT` |
| `16_sudoku_solver.pl` | Bitmask + MRV Sudoku solver (incl. World's Hardest) | `0.101s` | `0.077s` | **1.32×** | `5.08M` vs `4.52M` (`1.12×`) | `EXACT` |
| `17_mini_sql_engine.pl` | In-memory SQL `SELECT/WHERE/GROUP BY/ORDER BY` (25k rows) | `0.040s` | `0.028s` | **1.41×** | `19.77M` vs `17.14M` (`1.15×`) | `EXACT` |
| `18_cooley_tukey_fft.pl` | 2048-pt Radix-2 Cooley-Tukey FFT + inverse roundtrip (8×) | `0.083s` | `0.030s` | **2.78×** | `5.31M` vs `4.27M` (`1.25×`) | `EXACT` |
| `19_huffman_codec_pack.pl` | Huffman tree + `pack("B*")` / `unpack("B*")` codec (58 KB) | `0.037s` | `0.028s` | **1.31×** | `13.30M` vs `6.86M` (**1.94×**) | `EXACT` |
| `20_rsa_miller_rabin_sieve.pl` | 400k Sieve + `vec()` + Miller-Rabin + Toy RSA roundtrip | `0.056s` | `0.023s` | **2.45×** | `23.28M` vs `11.00M` (**2.12×**) | `EXACT` |
| `21_connect4_alphabeta.pl` | Connect-4 alpha-beta minimax solver + transposition table | `0.051s` | `0.035s` | **1.46×** | `5.17M` vs `4.33M` (`1.19×`) | `EXACT` |
| `22_wolfenstein_dda_raycaster.pl` | ASCII Wolfenstein 3D DDA raycaster (40 frames, 4,800 rays) | `0.011s` | `0.006s` | **1.66×** | `4.75M` vs `4.27M` (`1.11×`) | `EXACT` |
| `23_perl_to_c_transpiler.pl` | Mini Perl-to-C99 lexer/parser/transpiler (350 subs) | `0.015s` | `0.012s` | **1.26×** | `10.69M` vs `11.52M` (`0.93×`) | `EXACT` |
| `24_aho_corasick_scanner.pl` | Aho-Corasick multi-pattern DFA threat scanner (204 KB) | `0.039s` | `0.027s` | **1.44×** | `5.98M` vs `5.50M` (`1.09×`) | `EXACT` |
| `25_spectral_norm_and_matmul.pl` | Spectral-Norm (N=120) + 72×72 dense MatMul (ARM64 FloatFor JIT) | `0.087s` | `0.009s` | **9.27×** | `5.47M` vs `4.30M` (`1.27×`) | `EXACT` |

---

## 3. Core 50-Workload Suite (`benchmarks/bench.sh`) & Differential Stress Suite (`benchmarks/stress/run.sh`)

- **`benchmarks/bench.sh --assert-2x`:** **50 / 50 PASS** (`2.06×–33.93×` faster JIT, `2.12×–5.24×` faster `PERLRS_NO_JIT=1`, strictly lighter RSS on every workload).
- **`benchmarks/stress/run.sh` (also accessible via `scripts/stress-compare.sh`):** **25 / 25 PASS (JIT)** & **25 / 25 PASS (`--no-jit`)** (24 differential parity `.pl` scripts including `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8 + 14 CLI flag checks).

---

## 4. Hardcore Pure-Perl Suite (`benchmarks/hardcore/run.sh`) & 50 Crazy One-Liners (`benchmarks/oneliners/run.sh`)

- **`benchmarks/hardcore/run.sh` (15 zero-dep systems & algorithms):** **15 / 15 `EXACT` parity (JIT & `--no-jit`)**, **`1.45×` JIT / `1.53×` `--no-jit` geomean speedup**, and **lighter peak RSS on 12/15 workloads (`1.06×` geomean)** across pure-Perl FIPS 180-4 SHA-256 + PoW (`1.68×` / `1.82×`), FIPS-197 AES-128-CTR (`1.24×`), CHIP-8 CPU emulator (`2.55×` / `3.62×`), Forth compiler & VM (`1.41×`), Chess 0x88 Perft(3) (`1.21×` / `1.31×`), DPLL SAT solver (`1.09×` / `1.20×`), GF(256) Reed-Solomon 5-byte ECC (`0.96×`, 200/200 recovered), Order-16 B-Tree storage engine (`2.06×` / `2.41×`), BSP Dungeon + A* + LOS (`1.43×`), 3D ASCII Donut Z-buffer rasterizer (`1.87×` / `1.94×`), Tarjan SCC + Edmonds-Karp Max-Flow (`1.17×` / `1.22×`), Thompson NFA regex engine in Perl (`1.05×` / `1.20×`), LZ77 hash-chain codec (`0.97×` / `1.04×`), Black-Scholes Greeks + PDE + Box-Muller Monte Carlo (`1.37×`), and Pratt Compiler + Register Bytecode VM (`2.95×` / `3.21×`).
- **`benchmarks/oneliners/run.sh` (50 classic & hardcore one-liners, also live in `web/oneliners.js` + `scripts/verify-wasm.mjs`):** **50 / 50 `EXACT` parity** and **50 / 50 faster than C `perl v5.34.1` (`2.26×` geomean)** — including NP-complete 3-SAT in one regex, recursive balanced-parens `(?1)` and recursive palindrome regexes, 1-line Rule 110, Conway's Life, Brainfuck VM (`PERL!`), 8-Queens (92 solutions via `__SUB__`), Z/Y-combinator, zero-dep Base64 codec, RPN calculator, Levenshtein DP, Schwartzian Transform, cryptic XOR/`vec()` JAPHs, self-reproducing Quine, `formline`/`$^A` invoice, and `given`/`when`/`continue` smartmatch router.
