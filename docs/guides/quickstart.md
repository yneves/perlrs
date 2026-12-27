# Quickstart — install, one-liners, hardened sandboxing, and WASM

This guide gets you from installation to running Classic Perl 5 scripts, hardened
sandboxes, cycle GC diagnostics, and the local WebAssembly workbench.

## Prerequisites

- **Prebuilt binaries:** None for static Linux `musl` (`x86_64`, `aarch64`, `i686`,
  `armv7`, `riscv64gc`), macOS (`10.15+` Intel / `11.0+` Apple Silicon), Windows, or WASI.
- **Building from source:** Stable Rust toolchain `>= 1.82` (`cargo`).
- **Differential parity and benchmarks:** System `/usr/bin/perl` (`v5.34.1` reference) and
  `python3`.
- **WebAssembly rebuilds:** `rustup target add wasm32-unknown-unknown`.

## 1. Install `perlrs`

Download a release archive from [GitHub Releases](https://github.com/yneves/perlrs/releases/latest)
and verify its checksum:

```bash
shasum -a 256 -c SHA256SUMS.txt
```

Or build and install from source:

```bash
cargo install --git https://github.com/yneves/perlrs
perlrs -V
```

For older Linux distributions (RHEL/CentOS 6+, Debian 8+, Ubuntu 14.04+, Alpine, or
`FROM scratch` containers), use the static `*-unknown-linux-musl` release binary described
in [`docs/portability.md`](../portability.md).

## 2. Run Classic Perl 5 one-liners

```bash
perlrs -e 'print "Just another Perl hacker\n"'
perlrs -lane '$c{$F[2]}++; END { print "$_: $c{$_}\n" for sort keys %c }' access.log
perlrs -F, -lane '$sum{$F[0]} += $F[2]; END { printf "%s: %.2f\n", $_, $sum{$_} for sort keys %sum }' sales.csv
```

Inspect cycle garbage collection or register bytecode disassembly at any time:

```bash
perlrs --gc-stats -e 'for (1..50000) { my $a={}; my $b={}; $a->{n}=$b; $b->{n}=$a }'
perlrs --disasm -e 'my $s=0; $s+=$_ for 1..10; print "$s\n"'
```

## 3. Run untrusted scripts in hardened or sandboxed mode

`perlrs` ships three layered CLI restriction modes backed by the `SysOps` capability trait
([`docs/architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md)):

```bash
# Default-deny OS sandbox (blocks FS, network, DNS, exec, IPC, DBM, signals, host %ENV)
perlrs --sandboxed -e 'print 2 + 2, "\n"'

# Hardened mode with explicit execution step and heap limits
perlrs --hardened --max-steps 1000000 --max-heap 16777216 -e 'print "bounded\n"'

# Restricted mode (allows basic FS while blocking exec, raw syscall, IPC, and escape hatches)
perlrs --restricted -e 'print "restricted\n"'

# Classic Perl 5 taint mode (-T)
perlrs -T -e 'print "taint active\n"'
```

For embedded Rust hosts, build with the unwind-safe hardened profile and inject
`DenyAllSysOps` or a custom `SysOps` policy through `RunConfig::hardened()`:

```bash
cargo build --profile hardened
```

## 4. Run the local WebAssembly workbench

```bash
./scripts/build-wasm.sh
bash scripts/verify-wasm.sh
python3 -m http.server 8765 --bind 127.0.0.1 --directory web
```

Open `http://127.0.0.1:8765/` in a browser (do not open `web/index.html` over `file://`,
because `WebAssembly.instantiateStreaming` and Web Workers require an HTTP origin).

## Troubleshooting

- **`perlrs` binary not found after `cargo install`:** Add `~/.cargo/bin` to `PATH`.
- **Runaway script in browser workbench:** Click **Stop** or wait 5 seconds for automatic
  Web Worker termination and respawn.
- **Need legacy Unix or 32-bit static builds:** See [`docs/portability.md`](../portability.md).

## See also

[`contributing.md`](contributing.md) for local verification gates,
[`../architecture/overview.md`](../architecture/overview.md) for system architecture, and
[`../../SECURITY.md`](../../SECURITY.md) for security boundaries.
