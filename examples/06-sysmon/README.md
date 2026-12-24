# 06-sysmon — SysMon 2000 Unix Ops Console & Language Workbench

A Year-2000 zero-dependency Unix Operations Console (classic Webmin / BigBrother / MRTG table chrome + `<pre>` ASCII `format`/`write` reports) built exclusively on Classic Perl 5 language primitives and low-level POSIX interfaces.

## Features
- **Live POSIX Database Inspector (`lib/SysMon/PosixDB.pm`):** Enumerates and queries users (`getpw*`), groups (`getgr*`), hosts (`gethost*`), networks (`getnet*`), protocols (`getproto*`), services (`getserv*`), process times/priority/pgrp, DES `crypt(3)` tags, and POSIX filesystem probes (`opendir`/`readdir`/`rewinddir`/`seekdir`/`telldir`, `chown`/`link`/`symlink`/`readlink`/`truncate`/`umask`/`utime`).
- **Classic Perl Report & DBM Engine (`lib/SysMon/Report.pm`):** Classic `format`/`write`/`formline` (`$^A`) ASCII Ops reports, persistent binary DBM store (`dbmopen`/`dbmclose`), `tie`/`tied`/`untie` audit trail, `overload` metrics, C3 MRO (`use mro 'c3'`, `next::method`), `eval`, `evalbytes`, `do`, `qx//`, `readpipe`, `goto &sub`, and `local` dynamic scoping.
- **Signal Math & Lexical Analytics (`lib/SysMon/TextMath.pm`):** Math/bit/string/byte ops, `\u`/`\l`/`\U`/`\L`/`\E` case modes, dynamic `qr//` & `s///ge`, KV/hash slices, `given`/`when`/`default`/`break`/`continue` with arrayref smartmatch.
- **Low-Level POSIX I/O, Sockets & SysV IPC (`lib/SysMon/LowLevel.pm`):** Raw TCP sockets (`socket`/`bind`/`listen`/`connect`/`accept`/`send`/`recv`/`shutdown`), `socketpair`, `fcntl`, `fork`/`wait`, and SysV `shm*`/`sem*`/`msg*` probes.

## Quickstart
```bash
# Self-test on perlrs and Classic C perl
./target/release/perlrs examples/06-sysmon/server.pl --self-test
perl examples/06-sysmon/server.pl --self-test

# Launch live HTTP server
./target/release/perlrs examples/06-sysmon/server.pl --port 8086
```
