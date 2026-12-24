# `perlrs` Benchmark & Gauntlet Suites

All performance, parity, and boundary suites live under `benchmarks/` (**125 total workloads** across 4 suites) and compare `./target/release/perlrs` head-to-head against classic C `/usr/bin/perl` (`v5.34.1`) on identical pure Perl 5 code.

## Directory Layout

```text
benchmarks/
├── run-all.sh      # Run all 4 suites (or any single suite: micro | classics | boundaries | stress)
├── bench.sh        # 50-workload core micro/macro suite (asserts >= 2x faster & lighter RSS)
├── classics/       # 25 iconic classic Perl 5 programs (Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, JSON, ...)
│   ├── run.sh
│   └── 01..25_*.pl
├── boundaries/     # 25 escalating cliff scripts pushing classic Perl 5 past timeout / 1 GB OOM
│   ├── run.sh
│   └── 01..25_*.pl
└── stress/         # 24 hairy differential parity stress scripts + 14-check CLI flag suite
    ├── run.sh
    └── 01..25_*.pl
```

## Quickstart

```bash
# Run everything (125 workloads across all 4 suites)
./benchmarks/run-all.sh

# Or run individual suites
./benchmarks/run-all.sh micro --assert-2x
./benchmarks/run-all.sh classics --runs 3
./benchmarks/run-all.sh boundaries --timeout 8 --max-rss-mb 1024
./benchmarks/run-all.sh stress

# Filter a single script or test pure bytecode mode (--no-jit)
./benchmarks/classics/run.sh spectral
./benchmarks/boundaries/run.sh --no-jit 17_
```

---

## 1. Boundary Gauntlet (`benchmarks/boundaries/run.sh`)

Identical guardrails on both engines: **8.0 s timeout** and **1,024 MB live RSS cap** (polled every 15 ms; peak RSS via `os.wait4` `ru_maxrss`).

**Result (macOS ARM64, JIT):** Classic Perl 5 survived **4 / 25**; `perlrs` survived **25 / 25** (**21 / 25** classic Perl 5 cliffs broken while `perlrs` finished cleanly).

| Stage | Workload | Perl 5 | `perlrs` | Speedup | Peak RSS (`perl` vs `perlrs`) | Verdict |
|---|---|---|---:|---:|---:|---|
| `01_warm_cyclic_200k.pl` | 200k cyclic pairs + 50k self-closures | `OK` (0.113s) | `0.067s` | **1.68×** | `175.9M` vs `9.4M` (**18.70×**) | Exact |
| `02_heavy_oo_dispatch_40m.pl` | 40M polymorphic OO calls (3 classes) | `OK` (2.808s) | `0.772s` | **3.64×** | `4.7M` vs `3.8M` (`1.21×`) | Exact |
| `03_heavy_regex_subst_100mb.pl` | ~94 MB `s/\b[a-z]{4}\b/XXXX/g` (6M hits) | `OK` (0.989s) | `0.221s` | **4.48×** | `185.9M` vs `183.7M` (`1.01×`) | Exact |
| `04_heavy_hash_crunch_5m.pl` | 5M dynamic hash updates (10k keys) | `OK` (0.267s) | `0.067s` | **3.99×** | `6.2M` vs `4.7M` (`1.31×`) | Exact |
| `05_cliff_numeric_1b.pl` | 1B integer loop iterations | `TIMEOUT` (>8.0s) | `0.309s` | **> 25.9×** | `4.7M` vs `3.7M` (`1.28×`) | **Perl 5 timed out** |
| `06_cliff_cyclic_trees_2m.pl` | 2M cyclic parent-child tree pairs | `OOM_CAP` (0.339s*) | `0.214s` | `1.58×`* | `> 1030M` vs `7.7M` (**> 133.9×**) | **Perl 5 OOM (>1 GB)** |
| `07_cliff_closure_leaks_2m.pl` | 2M self-capturing closures (512 B) | `OOM_CAP` (0.310s*) | `0.418s` | *early kill* | `> 1084M` vs `5.6M` (**> 193.1×**) | **Perl 5 OOM (>1 GB)** |
| `08_cliff_redos_5k.pl` | 20 slug/ID ReDoS checks up to 5k chars | `TIMEOUT` (>8.0s) | `0.022s` | **> 370.6×** | `4.9M` vs `4.7M` (`1.03×`) | **Perl 5 timed out** |
| `09_cliff_stateful_service_1_5m.pl` | 1.5M cyclic daemon requests + guards | `OOM_CAP` (0.484s*) | `2.011s` | *early kill* | `> 1060M` vs `7.2M` (**> 147.4×**) | **Perl 5 OOM (>1 GB)** |
| `10_oblivion_all_cliffs.pl` | 500M loop + 2M cycles + 10k ReDoS + 50 MB `s///g` | `TIMEOUT` (>8.0s) | `0.785s` | **> 10.1×** | `4.8M` vs `98.8M` (`0.05×`) | **Perl 5 timed out** |
| `11_cliff_quad_cyclic_dom_1m.pl` | 1M quad-linked cyclic DOM trees | `OOM_CAP` (0.734s*) | `1.341s` | *early kill* | `> 1031M` vs `6.7M` (**> 153.1×**) | **Perl 5 OOM (>1 GB)** |
| `12_cliff_multi_redos_validators.pl` | Multi-pattern path/token/slug ReDoS pack | `TIMEOUT` (>8.0s) | `0.024s` | **> 341.2×** | `4.9M` vs `4.8M` (`1.02×`) | **Perl 5 timed out** |
| `13_cliff_event_bus_pubsub_1m.pl` | 1M EventBus pub/sub closure lifecycles | `OOM_CAP` (0.636s*) | `1.810s` | *early kill* | `> 1037M` vs `6.9M` (**> 151.1×**) | **Perl 5 OOM (>1 GB)** |
| `14_cliff_collatz_2m.pl` | Collatz (`3n+1`) `1..2,000,000` (277.2M steps) | `TIMEOUT` (>8.0s) | `1.348s` | **> 5.9×** | `4.6M` vs `3.7M` (`1.24×`) | **Perl 5 timed out** |
| `15_cliff_lcg_500m.pl` | 500M integer LCG bitwise/branch stream | `TIMEOUT` (>8.0s) | `4.653s` | **> 1.7×** | `4.6M` vs `3.7M` (`1.25×`) | **Perl 5 timed out** |
| `16_supernova_multi_cliff.pl` | 1M Collatz + 1M cyclic DOM + 6k ReDoS + 60 MB `s///g` | `OOM_CAP` (5.980s*) | `1.056s` | **5.66×*** | `> 1034M` vs `118.2M` (**> 8.7×**) | **Perl 5 OOM (>1 GB)** |
| `17_cliff_mandelbrot_hi_res.pl` | 1200×700 × 400-iter FP Mandelbrot (82.9M iters) | `TIMEOUT` (>8.0s) | `1.401s` | **> 5.7×** | `4.7M` vs `3.8M` (`1.23×`) | **Perl 5 timed out** |
| `18_cliff_lru_cache_1_5m.pl` | 1.5M doubly-linked LRU cache evictions | `OOM_CAP` (0.371s*) | `0.299s` | `1.24×`* | `> 1074M` vs `7.8M` (**> 137.4×**) | **Perl 5 OOM (>1 GB)** |
| `19_cliff_regex_header_bomb.pl` | 8k-char HTTP header/cookie/host ReDoS bomb | `TIMEOUT` (>8.0s) | `0.023s` | **> 352.6×** | `4.8M` vs `4.6M` (`1.04×`) | **Perl 5 timed out** |
| `20_big_bang_ultimate_gauntlet.pl` | 500M Int + FP Mandelbrot + 1.5M cycles + ReDoS + 60 MB `s///g` | `TIMEOUT` (>8.0s) | `0.828s` | **> 9.6×** | `4.8M`† vs `123.9M`† | **Perl 5 timed out** |
| `21_cliff_fp_series_newton.pl` | 120M Nilakantha π series + 200k×20 Newton sqrt (F64 JIT) | `TIMEOUT` (>8.0s) | `0.903s` | **> 8.8×** | `4.6M` vs `3.8M` (`1.20×`) | **Perl 5 timed out** |
| `22_cliff_cyclic_cfg_1m.pl` | 1M cyclic 3-block compiler CFG graphs | `OOM_CAP` (0.477s*) | `3.337s` | *early kill* | `> 1044M` vs `6.5M` (**> 161.4×**) | **Perl 5 OOM (>1 GB)** |
| `23_cliff_redos_json_10k.pl` | 10k-char JSON/JWT/kebab/snake ReDoS bomb pack | `TIMEOUT` (>8.0s) | `0.023s` | **> 352.9×** | `4.8M` vs `4.7M` (`1.03×`) | **Perl 5 timed out** |
| `24_cliff_poly_gc_jit_storm.pl` | 1M Collatz + Mandelbrot + 1.25M poly OO cycles + 60 MB `s///g` | `OOM_CAP` (7.032s*) | `1.228s` | **5.73×*** | `> 1055M` vs `129.0M` (**> 8.1×**) | **Perl 5 OOM (>1 GB)** |
| `25_heat_death_final_boss.pl` | All 6 cliffs combined (Int + F64 + Cycles + ReDoS + OO + `s///g`) | `TIMEOUT` (>8.0s) | `1.481s` | **> 5.4×** | `4.7M`† vs `134.8M`† | **Perl 5 timed out** |

\* On `OOM_CAP` stages, classic Perl 5 was killed mid-run after blowing past 1,024 MB RSS; `perlrs` completed 100% of iterations with flat RSS.  
† On multi-cliff `TIMEOUT` stages (such as Stages 20 and 25), classic Perl 5 timed out in Phase 1 before allocating the cyclic graphs or 60–65 MB buffers.

---

## 2. Iconic Classic Perl 5 Benchmarks (`benchmarks/classics/run.sh`)

25 realistic, nostalgic, and algorithmic Perl 5 programs asserting **100% exact byte-for-byte stdout parity** vs `perl v5.34.1` (median of 3 interleaved runs):

**Summary:** **25 / 25 EXACT PARITY** (25 / 25 faster than `perl v5.34.1`, 0 speed losses) | **`1.73×` geomean speedup** | **`1.16×` lighter geomean RSS**

| Script | Description | Perl 5 | `perlrs` | Speedup | Peak RSS | Parity |
|---|---|---:|---:|---:|---:|---|
| `01_mandelbrot_ascii.pl` | 360×180 ASCII Mandelbrot fractal (ARM64 F64 JIT) | `0.351s` | `0.053s` | **6.64×** | `4.67M` vs `4.06M` (`1.15×`) | `EXACT` |
| `02_conway_life_torus.pl` | Conway's Game of Life (64×64 torus, 220 gens) | `0.393s` | `0.159s` | **2.47×** | `5.41M` vs `4.23M` (`1.28×`) | `EXACT` |
| `03_brainfuck_vm.pl` | Brainfuck VM (Hello World + 292k compute steps) | `0.052s` | `0.025s` | **2.05×** | `4.86M` vs `4.98M` (`0.97×`) | `EXACT` |
| `04_dna_bioinformatics.pl` | BioPerl DNA revcomp (`tr///`), codons & 6-mers (480 KB) | `0.104s` | `0.091s` | **1.14×** | `8.50M` vs `8.81M` (`0.96×`) | `EXACT` |
| `05_apache_log_analytics.pl` | 100k Apache Combined Log parse + p95 + Schwartzian | `0.245s` | `0.153s` | **1.60×** | `9.08M` vs `5.83M` (**1.56×**) | `EXACT` |
| `06_markov_chain_novel.pl` | 2nd-order Markov chain text generator (40k words) | `0.045s` | `0.040s` | **1.13×** | `4.94M` vs `4.38M` (`1.13×`) | `EXACT` |
| `07_recursive_expr_calc.pl` | Recursive-descent lexer, parser & AST eval (12k exprs) | `0.373s` | `0.312s` | **1.20×** | `4.97M` vs `4.84M` (`1.03×`) | `EXACT` |
| `08_lzw_codec_roundtrip.pl` | Lossless LZW codec roundtrip (151 KB, 6.89× ratio) | `0.226s` | `0.135s` | **1.67×** | `9.20M` vs `7.50M` (`1.23×`) | `EXACT` |
| `09_dijkstra_maze_solver.pl` | Binary-heap Dijkstra on weighted 80×80 grid (4 runs) | `0.156s` | `0.099s` | **1.58×** | `5.66M` vs `4.50M` (`1.26×`) | `EXACT` |
| `10_nbody_solar_sim.pl` | 5-body Jovian solar system leapfrog sim (150k steps) | `1.148s` | `0.769s` | **1.49×** | `4.86M` vs `4.09M` (`1.19×`) | `EXACT` |
| `11_regex_primes_and_roman.pl` | Abigail's prime regex + 31,992 Roman numeral roundtrips | `0.160s` | `0.133s` | **1.21×** | `4.84M` vs `4.77M` (`1.02×`) | `EXACT` |
| `12_mini_lisp_eval.pl` | S-expression Lisp interpreter (`lambda`, `fact(12)`, `fib(19)`) | `1.104s` | `0.861s` | **1.28×** | `5.55M` vs `5.73M` (`0.97×`) | `EXACT` |
| `13_raytracer_spheres.pl` | 3D sphere raytracer + checkered floor + shadows (180×100) | `0.115s` | `0.069s` | **1.66×** | `4.84M` vs `4.33M` (`1.12×`) | `EXACT` |
| `14_markdown_to_html.pl` | Regex-powered Markdown-to-HTML compiler (157 KB) | `0.024s` | `0.018s` | **1.30×** | `7.09M` vs `8.94M` (`0.79×`) | `EXACT` |
| `15_json_parser_and_query.pl` | Recursive-descent `\G` JSON parser & aggregator (2k docs) | `0.074s` | `0.046s` | **1.61×** | `4.92M` vs `4.98M` (`0.99×`) | `EXACT` |
| `16_sudoku_solver.pl` | Bitmask + MRV Sudoku solver (incl. World's Hardest) | `0.151s` | `0.121s` | **1.25×** | `5.12M` vs `4.50M` (`1.14×`) | `EXACT` |
| `17_mini_sql_engine.pl` | In-memory SQL `SELECT/WHERE/GROUP BY/ORDER BY` (25k rows) | `0.061s` | `0.045s` | **1.36×** | `18.33M` vs `17.30M` (`1.06×`) | `EXACT` |
| `18_cooley_tukey_fft.pl` | 2048-pt Radix-2 Cooley-Tukey FFT + inverse roundtrip (8×) | `0.149s` | `0.055s` | **2.69×** | `5.36M` vs `4.25M` (`1.26×`) | `EXACT` |
| `19_huffman_codec_pack.pl` | Huffman tree + `pack("B*")` / `unpack("B*")` codec (58 KB) | `0.104s` | `0.079s` | **1.31×** | `13.28M` vs `7.53M` (**1.76×**) | `EXACT` |
| `20_rsa_miller_rabin_sieve.pl` | 400k Sieve + `vec()` + Miller-Rabin + Toy RSA roundtrip | `0.234s` | `0.102s` | **2.29×** | `23.20M` vs `10.83M` (**2.14×**) | `EXACT` |
| `21_connect4_alphabeta.pl` | Connect-4 alpha-beta minimax solver + transposition table | `0.106s` | `0.081s` | **1.32×** | `5.25M` vs `4.33M` (`1.21×`) | `EXACT` |
| `22_wolfenstein_dda_raycaster.pl` | ASCII Wolfenstein 3D DDA raycaster (40 frames, 4,800 rays) | `0.022s` | `0.013s` | **1.63×** | `4.80M` vs `4.30M` (`1.12×`) | `EXACT` |
| `23_perl_to_c_transpiler.pl` | Mini Perl-to-C99 lexer/parser/transpiler (350 subs) | `0.029s` | `0.028s` | **1.06×** | `10.77M` vs `11.64M` (`0.92×`) | `EXACT` |
| `24_aho_corasick_scanner.pl` | Aho-Corasick multi-pattern DFA threat scanner (204 KB) | `0.083s` | `0.059s` | **1.40×** | `5.98M` vs `5.61M` (`1.07×`) | `EXACT` |
| `25_spectral_norm_and_matmul.pl` | Spectral-Norm (N=120) + 72×72 dense MatMul (ARM64 FloatFor JIT) | `0.309s` | `0.026s` | **11.69×** | `5.39M` vs `4.25M` (`1.27×`) | `EXACT` |

---

## 3. Core 50-Workload Suite (`benchmarks/bench.sh`) & Hairy Stress Suite (`benchmarks/stress/run.sh`)

- **`benchmarks/bench.sh --assert-2x`:** **50 / 50 PASS** (`2.17×–32.80×` faster JIT, `2.13×–5.18×` faster `PERLRS_NO_JIT=1`, strictly lighter RSS on every workload).
- **`benchmarks/stress/run.sh` (also accessible via `scripts/stress-compare.sh`):** **25 / 25 PASS (JIT)** & **25 / 25 PASS (`--no-jit`)** (24 hairy `.pl` parity scripts including `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8 + 14 CLI flag checks).
