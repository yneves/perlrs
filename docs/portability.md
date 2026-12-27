# Cross-Platform and Legacy-System Portability Guide

`perlrs` is designed to run Classic Perl 5 workloads on both current hardware and older operating systems, including older Linux distributions with legacy glibc versions, 32-bit x86 and ARM machines, big-endian Unix servers, BSDs, Windows, macOS, and WebAssembly runtimes.

## Design Principles for Legacy and Diverse Systems

- **Zero external C library dependencies:** `crypt(3)`, binary DBM storage, regular expressions, Unicode tables, and POSIX timezone parsing are implemented in pure Rust. `perlrs` never links against `-lcrypt`, `-lgdbm`, `-lpcre`, or external shared libraries.
- **Static `musl` Linux binaries:** Release builds include statically linked Linux `musl` binaries (`x86_64`, `aarch64`, `i686`, `armv7`, `riscv64gc`). Static binaries have zero `glibc` version coupling and run on RHEL 6/7/8/9, CentOS 6/7, Debian 8+, Ubuntu 14.04+, Alpine Linux, BusyBox, and `FROM scratch` containers (Linux kernel `>= 3.2`).
- **64-bit integer parity on 32-bit hardware:** The NaN-boxed `Value` representation uses 64-bit values everywhere (`ivsize=8`, `use64bitint=define`), while `%Config{ptrsize}` (`4` or `8`) and `%Config{byteorder}` (`12345678` little-endian or `87654321` big-endian) accurately report the host target.
- **No mandatory 64-bit hardware atomics:** Global sequence counters use `PortableAtomicU64` (native `AtomicU64` when `target_has_atomic = "64"`, with a `Mutex` fallback on 32-bit architectures without 64-bit atomics such as 32-bit PowerPC). Pending signals use lock-free `[AtomicU32; 2]` for async-signal safety on every 32-bit and 64-bit CPU.
- **Target-native OS constants:** `Errno`, `%!`, `POSIX`, `Fcntl`, `IPC::SysV`, `TIOCGWINSZ`, `sockaddr` headers, and `ioctl` masks derive from target `libc` definitions rather than assuming Linux or macOS layouts.
- **Graceful degradation:** Optional OS syscalls unavailable on a platform (such as SysV IPC on Android/Windows/WASM or `syscall(2)` on OpenBSD/Solaris/illumos) return a standard catchable `ENOSYS` error (`$!`) instead of failing to compile or crashing.
- **Minimum Supported Rust Version (MSRV):** Rust `1.82` (2021 edition), declared in `Cargo.toml` and all workspace crates.

## Support Matrix (23 Verified Targets)

All 23 targets below are mechanically checked under `RUSTFLAGS="-D warnings"` via [`scripts/check-targets.sh`](../scripts/check-targets.sh).

### Tier 1 — Native CI Tested and Prebuilt Releases

| Target Triple | OS / Environment | Minimum OS Baseline | Release Artifact |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-musl` | Static Linux x86_64 (zero glibc) | Linux kernel 3.2+ (RHEL/CentOS 6+, Debian 8+, Alpine) | `.tar.gz` |
| `x86_64-unknown-linux-gnu` | Linux x86_64 (glibc) | Ubuntu 24.04 / glibc 2.38+ | `.tar.gz` |
| `aarch64-unknown-linux-musl` | Static Linux ARM64 (zero glibc) | Linux kernel 4.1+ (Graviton, Raspberry Pi 4/5, Alpine) | `.tar.gz` |
| `aarch64-unknown-linux-gnu` | Linux ARM64 (glibc) | Ubuntu 24.04 / glibc 2.38+ | `.tar.gz` |
| `aarch64-apple-darwin` | macOS Apple Silicon | macOS 11.0+ (`MACOSX_DEPLOYMENT_TARGET=11.0`) | `.tar.gz` |
| `x86_64-apple-darwin` | macOS Intel | macOS 10.15+ (`MACOSX_DEPLOYMENT_TARGET=10.15`) | `.tar.gz` |
| `x86_64-pc-windows-msvc` | Windows 64-bit | Windows 10+ / Server 2016+ | `.zip` |
| `wasm32-unknown-unknown` | Browser / Web Worker WASM | Any WebAssembly 1.0 browser or runtime | `.tar.gz` |

### Tier 2 — Cross-Built Prebuilt Releases and CI Compile-Verified

| Target Triple | OS / Architecture | Typical Legacy or Specialized Systems | Release Artifact |
| --- | --- | --- | --- |
| `i686-unknown-linux-musl` | Static Linux 32-bit x86 (SSE2) | Legacy 32-bit x86 servers, industrial PCs, thin clients | `.tar.gz` |
| `armv7-unknown-linux-musleabihf` | Static Linux 32-bit ARMv7 hard-float | Raspberry Pi 2/3, NAS appliances, embedded Linux | `.tar.gz` |
| `riscv64gc-unknown-linux-musl` | Static Linux RISC-V 64-bit | RISC-V boards and servers | `.tar.gz` |
| `i686-pc-windows-msvc` | Windows 32-bit x86 | Legacy 32-bit Windows environments | `.zip` |
| `aarch64-pc-windows-msvc` | Windows ARM64 | Snapdragon and ARM64 Windows devices | `.zip` |
| `wasm32-wasip1` | Standalone WASI Preview 1 CLI | Wasmtime, Wasmer, Wazero (native WASI clock and stdio) | `.tar.gz` |

### Tier 3 — CI Compile-Verified (`-D warnings`) for Building From Source

| Target Triple | OS / Architecture | Notes |
| --- | --- | --- |
| `i586-unknown-linux-musl` | Static Linux 32-bit Pentium (no SSE2) | Older x86 CPUs without SSE2 instructions |
| `arm-unknown-linux-musleabi` | Static Linux 32-bit ARMv6 soft-float | Raspberry Pi 1/Zero and legacy ARMv6 devices |
| `powerpc64-unknown-linux-gnu` | Linux PowerPC 64-bit **Big-Endian** | IBM POWER big-endian servers (`byteorder=87654321`) |
| `powerpc-unknown-linux-gnu` | Linux PowerPC 32-bit **Big-Endian** | Legacy 32-bit PowerPC without 64-bit hardware atomics |
| `s390x-unknown-linux-gnu` | Linux IBM Z **Big-Endian** | IBM mainframe Linux (`byteorder=87654321`) |
| `x86_64-unknown-freebsd` | FreeBSD x86_64 | BSD `sockaddr`, `ioctl`, and `errno` conventions |
| `x86_64-unknown-netbsd` | NetBSD x86_64 | Native `FD_SETSIZE = 256` and `__errno()` support |
| `x86_64-unknown-illumos` | illumos (SmartOS, OmniOS, OpenIndiana) | Native `___errno()` and graceful `ENOSYS` for absent `syscall` |
| `x86_64-pc-solaris` | Oracle Solaris x86_64 | POSIX `fcntl(F_SETLK/F_SETLKW)` backend for `flock` |
| `aarch64-linux-android` | Android / Termux ARM64 | Bionic `__errno()` and clean `ENOSYS` for SysV IPC |
| `x86_64-pc-windows-gnu` | Windows MinGW-w64 | GNU toolchain builds on Windows and Linux cross-hosts |

OpenBSD (`openbsd`), DragonFly BSD (`dragonfly`), AIX (`aix`), Haiku (`haiku`), and GNU/Hurd (`hurd`) also have explicit `errno_ptr()`, `ioctl`, `sockaddr`, `flock`, and `syscall` guards in `src/platform.rs` and `src/perlfunc_ext.rs` for building from source on native toolchains.

## Running on Legacy Linux Systems

When deploying on older Linux distributions (CentOS 7, RHEL 7/8, Debian 9/10/11, Ubuntu 18.04/20.04, Alpine, or minimal containers), choose the static **`musl`** archive instead of the `gnu` archive:

```bash
# Example: static x86_64 binary with zero shared-library requirements
tar -xzf perlrs-<tag>-x86_64-unknown-linux-musl.tar.gz
./perlrs-<tag>-x86_64-unknown-linux-musl/perlrs -V
```

To build a static `musl` binary from source on Linux:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl --bin perlrs
```

## Running on Standalone WASI Runtimes

```bash
rustup target add wasm32-wasip1
cargo build --release --locked --target wasm32-wasip1 --bin perlrs
wasmtime target/wasm32-wasip1/release/perlrs.wasm -- -e 'print "hello from WASI: ", $^O, "\n"'
```

## Local Cross-Target Verification

Install the cross-compilation standard libraries once and verify all 23 targets under `RUSTFLAGS="-D warnings"`:

```bash
bash scripts/check-targets.sh --install
RUSTFLAGS="-D warnings" cargo test --test portability
```

## Related Documentation

- Project overview and installation: [`README.md`](../README.md)
- ISO compliance registry: [`docs/iso/README.md`](iso/README.md)
- Benchmark suites: [`benchmarks/README.md`](../benchmarks/README.md)
