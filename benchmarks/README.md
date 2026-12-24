# `perlrs` Benchmark & Gauntlet Suites

All performance, parity, and boundary suites live under `benchmarks/` (**115 total workloads** across 4 suites) and compare `./target/release/perlrs` head-to-head against classic C `/usr/bin/perl` (`v5.34.1`) on identical pure Perl 5 code.

## Directory Layout

```text
benchmarks/
├── run-all.sh      # Run all 4 suites (or any single suite: micro | classics | boundaries | stress)
├── bench.sh        # 50-workload core micro/macro suite (asserts >= 2x faster & lighter RSS)
├── classics/       # 20 iconic classic Perl 5 programs (Mandelbrot, FFT, Raytracer, Sudoku, Lisp, ...)
│   ├── run.sh
│   └── 01..20_*.pl
├── boundaries/     # 20 escalating cliff scripts pushing classic Perl 5 past timeout / 1 GB OOM
│   ├── run.sh
│   └── 01..20_*.pl
└── stress/         # 24 hairy differential parity stress scripts + 14-check CLI flag suite
    ├── run.sh
    └── 01..25_*.pl
```

## Quickstart

```bash
# Run everything (115 workloads across all 4 suites)
./benchmarks/run-all.sh

# Or run individual suites
./benchmarks/run-all.sh micro --assert-2x
./benchmarks/run-all.sh classics --runs 3
./benchmarks/run-all.sh boundaries --timeout 8 --max-rss-mb 1024
./benchmarks/run-all.sh stress

# Filter a single script or test pure bytecode mode (--no-jit)
./benchmarks/classics/run.sh mandelbrot
./benchmarks/boundaries/run.sh --no-jit 17_
```

---

## 1. Boundary Gauntlet (`benchmarks/boundaries/run.sh`)

Identical guardrails on both engines: **8.0 s timeout** and **1,024 MB live RSS cap** (polled every 15 ms; peak RSS via `os.wait4` `ru_maxrss`).

**Result (macOS ARM64, JIT):** Classic Perl 5 survived **4 / 20**; `perlrs` survived **20 / 20** (**16 / 20** classic Perl 5 cliffs broken while `perlrs` finished cleanly).

| Stage | Workload | Perl 5 | `perlrs` | Speedup | Peak RSS (`perl` vs `perlrs`) | Verdict |
|---|---|---|---:|---:|---:|---|
| `01_warm_cyclic_200k.pl` | 200k cyclic pairs + 50k self-closures | `OK` (0.085s) | `0.065s` | **1.31×** | `175.9M` vs `9.5M` (**18.58×**) | Exact |
| `02_heavy_oo_dispatch_40m.pl` | 40M polymorphic OO calls (3 classes) | `OK` (2.674s) | `0.772s` | **3.46×** | `4.6M` vs `3.9M` (`1.19×`) | Exact |
| `03_heavy_regex_subst_100mb.pl` | ~94 MB `s/\b[a-z]{4}\b/XXXX/g` (6M hits) | `OK` (0.902s) | `0.189s` | **4.77×** | `186.0M` vs `183.8M` (`1.01×`) | Exact |
| `04_heavy_hash_crunch_5m.pl` | 5M dynamic hash updates (10k keys) | `OK` (0.233s) | `0.062s` | **3.78×** | `6.2M` vs `5.0M` (`1.24×`) | Exact |
| `05_cliff_numeric_1b.pl` | 1B integer loop iterations | `TIMEOUT` (>8.0s) | `0.251s` | **> 31.97×** | `4.7M` vs `3.8M` (`1.26×`) | **Perl 5 timed out** |
| `06_cliff_cyclic_trees_2m.pl` | 2M cyclic parent-child tree pairs | `OOM_CAP` (0.283s*) | `0.186s` | `1.52×`* | `> 1069M` vs `7.9M` (**> 135.6×**) | **Perl 5 OOM (>1 GB)** |
| `07_cliff_closure_leaks_2m.pl` | 2M self-capturing closures (512 B) | `OOM_CAP` (0.255s*) | `0.335s` | *early kill* | `> 1111M` vs `5.7M` (**> 193.8×**) | **Perl 5 OOM (>1 GB)** |
| `08_cliff_redos_5k.pl` | 20 slug/ID ReDoS checks up to 5k chars | `TIMEOUT` (>8.0s) | `0.019s` | **> 412.4×** | `4.9M` vs `4.8M` (`1.01×`) | **Perl 5 timed out** |
| `09_cliff_stateful_service_1_5m.pl` | 1.5M cyclic daemon requests + guards | `OOM_CAP` (0.361s*) | `1.645s` | *early kill* | `> 1030M` vs `7.3M` (**> 141.1×**) | **Perl 5 OOM (>1 GB)** |
| `10_oblivion_all_cliffs.pl` | 500M loop + 2M cycles + 10k ReDoS + 50 MB `s///g` | `OOM_CAP` (7.955s*) | `0.463s` | **17.19×** | `> 1044M` vs `98.8M` (**> 10.6×**) | **Perl 5 OOM (>1 GB)** |
| `11_cliff_quad_cyclic_dom_1m.pl` | 1M quad-linked cyclic DOM trees | `OOM_CAP` (0.436s*) | `0.874s` | *early kill* | `> 1068M` vs `6.8M` (**> 157.1×**) | **Perl 5 OOM (>1 GB)** |
| `12_cliff_multi_redos_validators.pl` | Multi-pattern path/token/slug ReDoS pack | `TIMEOUT` (>8.0s) | `0.022s` | **> 361.0×** | `4.8M` vs `4.8M` (`1.00×`) | **Perl 5 timed out** |
| `13_cliff_event_bus_pubsub_1m.pl` | 1M EventBus pub/sub closure lifecycles | `OOM_CAP` (0.544s*) | `1.624s` | *early kill* | `> 1054M` vs `6.8M` (**> 154.3×**) | **Perl 5 OOM (>1 GB)** |
| `14_cliff_collatz_2m.pl` | Collatz (`3n+1`) `1..2,000,000` (277.2M steps) | `TIMEOUT` (>8.0s) | `0.754s` | **> 10.62×** | `4.7M` vs `3.8M` (`1.24×`) | **Perl 5 timed out** |
| `15_cliff_lcg_500m.pl` | 500M integer LCG bitwise/branch stream | `TIMEOUT` (>8.0s) | `2.457s` | **> 3.26×** | `4.7M` vs `3.8M` (`1.25×`) | **Perl 5 timed out** |
| `16_supernova_multi_cliff.pl` | 1M Collatz + 1M cyclic DOM + 6k ReDoS + 60 MB `s///g` | `OOM_CAP` (6.050s*) | `0.832s` | **7.27×** | `> 1070M` vs `118.5M` (**> 9.0×**) | **Perl 5 OOM (>1 GB)** |
| `17_cliff_mandelbrot_hi_res.pl` | 1200×700 × 400-iter FP Mandelbrot (82.9M iters) | `TIMEOUT` (>8.0s) | `0.629s` | **> 12.75×** | `4.7M` vs `3.9M` (`1.22×`) | **Perl 5 timed out** |
| `18_cliff_lru_cache_1_5m.pl` | 1.5M doubly-linked LRU cache evictions | `OOM_CAP` (0.346s*) | `0.320s` | `1.08×`* | `> 1042M` vs `7.9M` (**> 131.7×**) | **Perl 5 OOM (>1 GB)** |
| `19_cliff_regex_header_bomb.pl` | 8k-char HTTP header/cookie/host ReDoS bomb | `TIMEOUT` (>8.0s) | `0.023s` | **> 355.8×** | `4.7M` vs `4.8M` (`0.97×`) | **Perl 5 timed out** |
| `20_big_bang_ultimate_gauntlet.pl` | 500M Int + FP Mandelbrot + 1.5M cycles + ReDoS + 60 MB `s///g` | `TIMEOUT` (>8.0s) | `0.551s` | **> 14.53×** | `4.8M`† vs `123.9M`† | **Perl 5 timed out** |

\* On `OOM_CAP` stages, classic Perl 5 was killed mid-run after blowing past 1,024 MB RSS; `perlrs` completed 100% of iterations with flat RSS.  
† On Stage 20, classic Perl 5 timed out in Phase 1 (500M loop) before reaching the cyclic allocations or 60 MB buffer.

---

## 2. Iconic Classic Perl 5 Benchmarks (`benchmarks/classics/run.sh`)

20 realistic, nostalgic, and algorithmic Perl 5 programs asserting **100% exact byte-for-byte stdout parity** vs `perl v5.34.1` (median of 3 interleaved runs):

**Summary:** **20 / 20 EXACT PARITY** | **`1.32×` geomean speedup** | **`1.10×` lighter geomean RSS**

| Script | Description | Perl 5 | `perlrs` | Speedup | Peak RSS | Parity |
|---|---|---:|---:|---:|---:|---|
| `01_mandelbrot_ascii.pl` | 360×180 ASCII Mandelbrot fractal (ARM64 F64 JIT) | `0.305s` | `0.025s` | **12.03×** | `4.69M` vs `4.67M` (`1.00×`) | `EXACT` |
| `02_conway_life_torus.pl` | Conway's Game of Life (64×64 torus, 220 gens) | `0.264s` | `0.132s` | **1.99×** | `5.27M` vs `4.28M` (`1.23×`) | `EXACT` |
| `03_brainfuck_vm.pl` | Brainfuck VM (Hello World + 292k compute steps) | `0.034s` | `0.019s` | **1.82×** | `4.70M` vs `5.17M` (`0.91×`) | `EXACT` |
| `04_dna_bioinformatics.pl` | BioPerl DNA revcomp (`tr///`), codons & 6-mers (480 KB) | `0.055s` | `0.075s` | `0.73×` | `8.45M` vs `8.75M` (`0.97×`) | `EXACT` |
| `05_apache_log_analytics.pl` | 100k Apache Combined Log parse + p95 + Schwartzian | `0.095s` | `0.074s` | **1.28×** | `9.14M` vs `5.84M` (**1.56×**) | `EXACT` |
| `06_markov_chain_novel.pl` | 2nd-order Markov chain text generator (40k words) | `0.017s` | `0.020s` | `0.87×` | `5.02M` vs `4.53M` (`1.11×`) | `EXACT` |
| `07_recursive_expr_calc.pl` | Recursive-descent lexer, parser & AST eval (12k exprs) | `0.189s` | `0.186s` | **1.02×** | `4.97M` vs `4.50M` (`1.10×`) | `EXACT` |
| `08_lzw_codec_roundtrip.pl` | Lossless LZW codec roundtrip (151 KB, 6.89× ratio) | `0.031s` | `0.021s` | **1.46×** | `9.41M` vs `6.98M` (**1.35×**) | `EXACT` |
| `09_dijkstra_maze_solver.pl` | Binary-heap Dijkstra on weighted 80×80 grid (4 runs) | `0.051s` | `0.070s` | `0.72×` | `5.38M` vs `4.55M` (`1.18×`) | `EXACT` |
| `10_nbody_solar_sim.pl` | 5-body Jovian solar system leapfrog sim (150k steps) | `0.654s` | `0.573s` | **1.14×** | `4.84M` vs `4.12M` (`1.17×`) | `EXACT` |
| `11_regex_primes_and_roman.pl` | Abigail's prime regex + 31,992 Roman numeral roundtrips | `0.076s` | `0.074s` | **1.03×** | `4.95M` vs `5.61M` (`0.88×`) | `EXACT` |
| `12_mini_lisp_eval.pl` | S-expression Lisp interpreter (`lambda`, `fact(12)`, `fib(19)`) | `0.205s` | `0.246s` | `0.84×` | `5.47M` vs `6.36M` (`0.86×`) | `EXACT` |
| `13_raytracer_spheres.pl` | 3D sphere raytracer + checkered floor + shadows (180×100) | `0.053s` | `0.037s` | **1.44×** | `4.78M` vs `4.97M` (`0.96×`) | `EXACT` |
| `14_markdown_to_html.pl` | Regex-powered Markdown-to-HTML compiler (157 KB) | `0.011s` | `0.008s` | **1.31×** | `6.98M` vs `9.20M` (`0.76×`) | `EXACT` |
| `15_json_parser_and_query.pl` | Recursive-descent `\G` JSON parser & aggregator (2k docs) | `0.039s` | `0.057s` | `0.68×` | `4.80M` vs `5.67M` (`0.85×`) | `EXACT` |
| `16_sudoku_solver.pl` | Bitmask + MRV Sudoku solver (incl. World's Hardest) | `0.100s` | `0.079s` | **1.27×** | `4.95M` vs `5.00M` (`0.99×`) | `EXACT` |
| `17_mini_sql_engine.pl` | In-memory SQL `SELECT/WHERE/GROUP BY/ORDER BY` (25k rows) | `0.039s` | `0.058s` | `0.67×` | `18.23M` vs `22.25M` (`0.82×`) | `EXACT` |
| `18_cooley_tukey_fft.pl` | 2048-pt Radix-2 Cooley-Tukey FFT + inverse roundtrip (8×) | `0.083s` | `0.030s` | **2.78×** | `5.33M` vs `4.25M` (`1.25×`) | `EXACT` |
| `19_huffman_codec_pack.pl` | Huffman tree + `pack("B*")` / `unpack("B*")` codec (58 KB) | `0.037s` | `0.034s` | **1.08×** | `13.25M` vs `7.00M` (**1.89×**) | `EXACT` |
| `20_rsa_miller_rabin_sieve.pl` | 400k Sieve + `vec()` + Miller-Rabin + Toy RSA roundtrip | `0.051s` | `0.024s` | **2.11×** | `23.27M` vs `11.66M` (**2.00×**) | `EXACT` |

---

## 3. Core 50-Workload Suite (`benchmarks/bench.sh`) & Hairy Stress Suite (`benchmarks/stress/run.sh`)

- **`benchmarks/bench.sh --assert-2x`:** **50 / 50 PASS** (`>= 2×` faster and strictly lighter RSS on every benchmark, both JIT and `PERLRS_NO_JIT=1`).
- **`benchmarks/stress/run.sh` (also accessible via `scripts/stress-compare.sh`):** **25 / 25 PASS** (24 hairy `.pl` parity scripts including `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8 + 14 CLI flag checks).
