use std::fs;

use crate::bytecode::disassemble;
use crate::compiler::Compiler;
use crate::gc::GcStats;
use crate::intern::{Interner, SymId};
use crate::parser::Parser;
use crate::stdlib;
use crate::vm::Vm;

#[derive(Clone, Debug, Default)]
pub struct RunConfig {
    pub eval_exprs: Vec<String>,
    pub script_path: Option<String>,
    pub script_args: Vec<String>,
    pub loop_n: bool,
    pub loop_p: bool,
    pub autosplit: bool,
    pub field_sep: Option<String>,
    pub line_end: bool,
    pub irs_override: Option<Option<String>>, // Some(None) => slurp (-0777)
    pub inplace_ext: Option<String>,
    pub extract_script: Option<String>,
    pub inc_dirs: Vec<String>,
    pub preload_mods: Vec<(String, Option<String>)>,
    pub warnings: bool,
    pub taint_mode: i8,
    pub unicode_flags: Option<u32>,
    pub unicode_raw: Option<String>,
    pub check_only: bool,
    pub switch_vars: bool,
    pub enable_features: bool,
    pub show_version: bool,
    pub show_version_long: bool,
    pub gc_stats: bool,
    pub disasm: bool,
}

impl RunConfig {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut cfg = RunConfig::default();
        let mut i = 0;

        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                i += 1;
                break;
            }
            if arg == "--gc-stats" {
                cfg.gc_stats = true;
                i += 1;
                continue;
            }
            if arg == "--disasm" {
                cfg.disasm = true;
                i += 1;
                continue;
            }
            if arg == "-" || !arg.starts_with('-') {
                break;
            }

            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'e' | 'E' => {
                        let sw = chars[j];
                        if sw == 'E' {
                            cfg.enable_features = true;
                        }
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            cfg.eval_exprs.push(rest);
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err(format!("Missing argument to -{}", sw));
                            }
                            cfg.eval_exprs.push(args[i].clone());
                        }
                        break;
                    }
                    'n' => cfg.loop_n = true,
                    'p' => cfg.loop_p = true,
                    'a' => {
                        cfg.autosplit = true;
                        cfg.loop_n = true;
                    }
                    'F' => {
                        cfg.autosplit = true;
                        cfg.loop_n = true;
                        let rest: String = chars[j + 1..].iter().collect();
                        let sep = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -F".to_owned());
                            }
                            args[i].clone()
                        };
                        let sep = if sep.starts_with('/') && sep.ends_with('/') && sep.len() >= 2 {
                            sep[1..sep.len() - 1].to_owned()
                        } else {
                            sep
                        };
                        cfg.field_sep = Some(sep);
                        break;
                    }
                    'l' => cfg.line_end = true,
                    '0' => {
                        let mut k = j + 1;
                        while k < chars.len() && ('0'..='7').contains(&chars[k]) {
                            k += 1;
                        }
                        let oct_str: String = chars[j + 1..k].iter().collect();
                        if oct_str.is_empty() {
                            cfg.irs_override = Some(Some("\0".to_owned()));
                        } else if let Ok(code) = u32::from_str_radix(&oct_str, 8) {
                            if code == 0 {
                                cfg.irs_override = Some(Some(String::new()));
                            } else if code >= 0o400 {
                                cfg.irs_override = Some(None);
                            } else if let Some(ch) = char::from_u32(code) {
                                cfg.irs_override = Some(Some(ch.to_string()));
                            }
                        }
                        j = k;
                        continue;
                    }
                    'i' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        cfg.inplace_ext = Some(rest);
                        break;
                    }
                    'I' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            cfg.inc_dirs.push(rest);
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -I".to_owned());
                            }
                            cfg.inc_dirs.push(args[i].clone());
                        }
                        break;
                    }
                    'M' | 'm' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let spec = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err(format!("Missing argument to -{}", chars[j]));
                            }
                            args[i].clone()
                        };
                        if let Some((m, imp)) = spec.split_once('=') {
                            cfg.preload_mods.push((m.to_owned(), Some(imp.to_owned())));
                        } else {
                            cfg.preload_mods.push((spec, None));
                        }
                        break;
                    }
                    'w' | 'W' => cfg.warnings = true,
                    'X' => cfg.warnings = false,
                    'c' => cfg.check_only = true,
                    'v' => cfg.show_version = true,
                    'V' => cfg.show_version_long = true,
                    's' => cfg.switch_vars = true,
                    'T' => cfg.taint_mode = 1,
                    'x' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        cfg.extract_script = Some(rest);
                        break;
                    }
                    't' => {
                        if cfg.taint_mode == 0 {
                            cfg.taint_mode = -1;
                        }
                    }
                    'U' | 'f' | 'S' => {}
                    'C' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let mask = parse_unicode_switch(&rest)?;
                        cfg.unicode_flags = Some(mask);
                        cfg.unicode_raw = Some(format!("C{}", rest));
                        break;
                    }
                    'd' | 'D' => break,
                    other => {
                        return Err(format!("Unrecognized switch: -{}", other));
                    }
                }
                j += 1;
            }
            i += 1;
        }

        if cfg.eval_exprs.is_empty() && i < args.len() {
            cfg.script_path = Some(args[i].clone());
            i += 1;
        }
        if i < args.len() {
            cfg.script_args = args[i..].to_vec();
        }
        Ok(cfg)
    }

    #[cold]
    #[inline(never)]
    fn apply_shebang_switches(&mut self, first_line: &str, script_name: &str) -> Result<(), String> {
        let rest = first_line.trim_start_matches("#!").trim();
        // Only parse shebang switches if the interpreter contains "perl" (classic Perl 5 rule)
        let mut parts = rest.split_whitespace();
        let Some(interp) = parts.next() else {
            return Ok(());
        };
        if !interp.contains("perl") {
            return Ok(());
        }
        let mut sw_args: Vec<String> = Vec::new();
        for tok in parts {
            if tok.starts_with('#') {
                break;
            }
            if tok == "--" {
                break;
            }
            if tok.starts_with('-') {
                sw_args.push(tok.to_owned());
            }
        }
        if sw_args.is_empty() {
            return Ok(());
        }
        match RunConfig::parse(&sw_args) {
            Ok(sb) => {
                if let Some(sb_u) = sb.unicode_flags {
                    let cli_u = self.unicode_flags.unwrap_or(0);
                    if sb_u != cli_u {
                        let raw = sb.unicode_raw.as_deref().unwrap_or("C");
                        return Err(format!(
                            "Too late for \"-{}\" option at {} line 1.",
                            raw, script_name
                        ));
                    }
                }
                if sb.loop_n { self.loop_n = true; }
                if sb.loop_p { self.loop_p = true; }
                if sb.autosplit { self.autosplit = true; }
                if sb.field_sep.is_some() && self.field_sep.is_none() { self.field_sep = sb.field_sep; }
                if sb.line_end { self.line_end = true; }
                if sb.irs_override.is_some() && self.irs_override.is_none() { self.irs_override = sb.irs_override; }
                if sb.inplace_ext.is_some() && self.inplace_ext.is_none() { self.inplace_ext = sb.inplace_ext; }
                if sb.warnings { self.warnings = true; }
                if sb.taint_mode != 0 && self.taint_mode == 0 { self.taint_mode = sb.taint_mode; }
                if sb.switch_vars { self.switch_vars = true; }
                if sb.enable_features { self.enable_features = true; }
                self.inc_dirs.extend(sb.inc_dirs);
                self.preload_mods.extend(sb.preload_mods);
            }
            Err(e) => {
                if e.contains("for -C option") {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub fn build_source(&mut self) -> Result<(String, String), String> {
        self.build_source_with_stdin(None)
    }

    fn build_source_with_stdin(&mut self, stdin_override: Option<&[u8]>) -> Result<(String, String), String> {
        let (mut body, name) = if !self.eval_exprs.is_empty() {
            let mut joined = String::new();
            for (idx, expr) in self.eval_exprs.iter().enumerate() {
                if idx > 0 {
                    if self.eval_exprs[idx - 1].starts_with("#!") {
                        joined.push('\n');
                    } else {
                        joined.push_str(";\n");
                    }
                }
                joined.push_str(expr);
            }
            (joined, "-e".to_owned())
        } else if let Some(ref p) = self.script_path {
            if p == "-" {
                if let Some(bytes) = stdin_override {
                    (String::from_utf8_lossy(bytes).into_owned(), "-".to_owned())
                } else {
                    use std::io::Read;
                    let mut s = String::new();
                    std::io::stdin()
                        .read_to_string(&mut s)
                        .map_err(|e| format!("Failed reading stdin: {}", e))?;
                    (s, "-".to_owned())
                }
            } else {
                let bytes = fs::read(p)
                    .map_err(|e| format!("Can't open perl script \"{}\": {}", p, e))?;
                let s = crate::vm::decode_perl_source_bytes(&bytes);
                (s, p.clone())
            }
        } else {
            if let Some(in_bytes) = stdin_override {
                (crate::vm::decode_perl_source_bytes(in_bytes), "-".to_owned())
            } else {
                use std::io::Read;
                let mut bytes = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("Failed reading stdin: {}", e))?;
                (crate::vm::decode_perl_source_bytes(&bytes), "-".to_owned())
            }
        };

        // Handle `-x[dir]` script extraction: skip everything up to first `#!...perl` line
        if let Some(ref xdir) = self.extract_script.clone() {
            if !self.eval_exprs.is_empty() {
                return Err("No Perl script found in input".to_owned());
            }
            let mut found_idx = None;
            let mut offset = 0usize;
            for line in body.split_inclusive('\n') {
                if line.starts_with("#!") && line.contains("perl") {
                    found_idx = Some(offset);
                    break;
                }
                offset += line.len();
            }
            let Some(start) = found_idx else {
                return Err("No Perl script found in input".to_owned());
            };
            body = body[start..].to_owned();
            if !xdir.is_empty() {
                std::env::set_current_dir(xdir)
                    .map_err(|e| format!("Can't chdir to {}: {}", xdir, e))?;
            }
        }

        // Parse and strip shebang line
        if body.starts_with("#!") {
            if let Some(nl) = body.find('\n') {
                let first_line = body[..nl].to_owned();
                self.apply_shebang_switches(&first_line, &name)?;
                body = body[nl..].to_owned();
            } else {
                let first_line = body.clone();
                self.apply_shebang_switches(&first_line, &name)?;
                body.clear();
            }
        }

        // Wrap body in `-n` / `-p` / `-a` / `-l` loop if requested (preserving __DATA__/__END__)
        if self.loop_n || self.loop_p {
            let (code_part, data_tail) = if let Some(pos) = body.find("\n__DATA__").or_else(|| body.find("\n__END__")) {
                (&body[..pos], &body[pos..])
            } else {
                (body.as_str(), "")
            };
            let mut preamble = String::new();
            if self.line_end {
                preamble.push_str("chomp;\n");
            }
            if self.autosplit {
                if let Some(ref sep) = self.field_sep {
                    let escaped = sep.replace('\\', "\\\\").replace('\'', "\\'");
                    preamble.push_str(&format!("@F = split('{}', $_);\n", escaped));
                } else {
                    preamble.push_str("@F = split(' ', $_);\n");
                }
            }
            let cont = if self.loop_p {
                " continue { print; }"
            } else {
                ""
            };
            body = format!("while (<>) {{\n{}{}\n}}{}{}", preamble, code_part, cont, data_tail);
        }

        Ok((body, name))
    }
}

fn format_check_error(err: &str, file_name: &str) -> String {
    let trimmed = err.trim_end();
    if let Some(line_str) = trimmed.strip_prefix("Unexpected token Eof at line ") {
        return format!(
            "syntax error at {} line {}, at EOF\n{} had compilation errors.\n",
            file_name,
            line_str.trim(),
            file_name
        );
    }
    if let Some(before_got) = trimmed.strip_suffix(", got Eof") {
        if let Some((_, line_str)) = before_got.rsplit_once(" at line ") {
            if line_str.trim().chars().all(|c| c.is_ascii_digit()) {
                return format!(
                    "syntax error at {} line {}, at EOF\n{} had compilation errors.\n",
                    file_name,
                    line_str.trim(),
                    file_name
                );
            }
        }
    }
    if trimmed.contains("had compilation errors.") {
        format!("{}\n", trimmed)
    } else {
        format!("{}\n{} had compilation errors.\n", trimmed, file_name)
    }
}

fn apply_config_to_vm(vm: &mut Vm, cfg: &RunConfig) -> Result<(), String> {
    let mut arg_idx = 0usize;
    if cfg.switch_vars {
        while arg_idx < cfg.script_args.len() {
            let a = &cfg.script_args[arg_idx];
            if a == "--" {
                arg_idx += 1;
                break;
            }
            if !a.starts_with('-') || a == "-" {
                break;
            }
            let body = &a[1..];
            if let Some((name, val)) = body.split_once('=') {
                let sym = vm.interner.intern(name);
                let sv = vm.heap.alloc_str(val.to_owned());
                vm.set_global_scalar(SymId::MAIN, sym, sv);
                vm.heap.release(sv);
            } else {
                let sym = vm.interner.intern(body);
                vm.set_global_scalar(SymId::MAIN, sym, crate::value::Value::from_i48_unchecked(1));
            }
            arg_idx += 1;
        }
    }
    vm.set_argv(&cfg.script_args[arg_idx..]);

    for dir in cfg.inc_dirs.iter().rev() {
        vm.prepend_inc(dir);
    }

    let warn_val = crate::value::Value::from_i48_unchecked(if cfg.warnings { 1 } else { 0 });
    vm.set_global_scalar(SymId::MAIN, SymId::WARNING_FLAG, warn_val);
    vm.taint_mode = cfg.taint_mode;
    let taint_sym = vm.interner.intern("^TAINT");
    vm.set_global_scalar(
        SymId::MAIN,
        taint_sym,
        crate::value::Value::from_i48_unchecked(cfg.taint_mode as i64),
    );
    let uni_mask = cfg.unicode_flags.unwrap_or(0);
    vm.unicode_flags = uni_mask;
    vm.main_file_name = cfg.script_path.clone().unwrap_or_else(|| "-e".to_owned());
    let uni_sym = vm.interner.intern("^UNICODE");
    vm.set_global_scalar(
        SymId::MAIN,
        uni_sym,
        crate::value::Value::from_i48_unchecked(uni_mask as i64),
    );
    if (uni_mask & 1) != 0 {
        let sym = vm.interner.intern("STDIN");
        if let Some(io_id) = vm.get_std_io(sym) {
            if let Some(crate::gc::HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.utf8_layer = true;
            }
        }
    }
    if (uni_mask & 2) != 0 {
        let sym = vm.interner.intern("STDOUT");
        if let Some(io_id) = vm.get_std_io(sym) {
            if let Some(crate::gc::HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.utf8_layer = true;
            }
        }
    }
    if (uni_mask & 4) != 0 {
        let sym = vm.interner.intern("STDERR");
        if let Some(io_id) = vm.get_std_io(sym) {
            if let Some(crate::gc::HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.utf8_layer = true;
            }
        }
    }

    if cfg.enable_features {
        vm.initial_current_sub = true;
        let _ = stdlib::load_module(vm, "feature", false, None, SymId::MAIN);
    }

    if cfg.line_end {
        let nl = vm.heap.alloc_str_slice("\n");
        vm.set_global_scalar(SymId::MAIN, SymId::ORS, nl);
        vm.heap.release(nl);
    }
    if let Some(ref irs) = cfg.irs_override {
        match irs {
            None => vm.set_global_scalar(SymId::MAIN, SymId::IRS, crate::value::Value::UNDEF),
            Some(s) => {
                let sv = vm.heap.alloc_str(s.clone());
                vm.set_global_scalar(SymId::MAIN, SymId::IRS, sv);
                vm.heap.release(sv);
            }
        }
    }
    for (mod_name, imp) in &cfg.preload_mods {
        if mod_name == "feature" {
            let items: Vec<&str> = imp
                .as_deref()
                .map(|s| s.split(',').filter(|x| !x.is_empty()).collect())
                .unwrap_or_default();
            if items.is_empty()
                || items.iter().any(|c| {
                    matches!(
                        *c,
                        "current_sub"
                            | ":5.16"
                            | ":5.18"
                            | ":5.20"
                            | ":5.22"
                            | ":5.24"
                            | ":5.26"
                            | ":5.28"
                            | ":5.30"
                            | ":5.32"
                            | ":5.34"
                            | ":all"
                    )
                })
            {
                vm.initial_current_sub = true;
            }
            if items.iter().any(|c| {
                matches!(
                    *c,
                    "bitwise" | ":5.28" | ":5.30" | ":5.32" | ":5.34" | ":all"
                )
            }) {
                vm.initial_bitwise = true;
            }
        } else if mod_name == "mro" {
            if imp
                .as_deref()
                .map(|s| s.split(',').any(|c| c == "c3"))
                .unwrap_or(false)
            {
                vm.initial_mro_c3 = true;
            }
        }
        let imp_args = imp.as_ref().map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(|x| vm.heap.alloc_str(x.to_owned()))
                .collect::<Vec<_>>()
        });
        stdlib::load_module(vm, mod_name, false, imp_args, SymId::MAIN)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct CapturedRun {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub disasm: Option<String>,
    pub stats: GcStats,
    pub regex_cache_len: usize,
}

/// Executes `perlrs` fully in-memory (no process exit, no host stdin/stdout/stderr),
/// suitable for embedding and WebAssembly.
#[cold]
#[inline(never)]
pub fn execute_captured(
    args: &[String],
    stdin: &[u8],
    max_output_bytes: Option<usize>,
) -> CapturedRun {
    let mut cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            };
        }
    };

    if cfg.show_version {
        return CapturedRun {
            stdout: format!(
                "\nThis is perlrs {}, a Classic Perl 5 runtime written in pure Rust\n\
                 (compatible with Perl 5 core semantics, Bacon-Rajan cycle collector, two-tier regex engine)\n\n",
                env!("CARGO_PKG_VERSION")
            ),
            exit_code: 0,
            ..Default::default()
        };
    }
    if cfg.show_version_long {
        return CapturedRun {
            stdout: format!(
                "Summary of perlrs {} (os={}, arch={})\n",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            exit_code: 0,
            ..Default::default()
        };
    }

    let (source, file_name) = match cfg.build_source_with_stdin(Some(stdin)) {
        Ok(pair) => pair,
        Err(e) => {
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            };
        }
    };

    if cfg.disasm {
        let prog = match Parser::parse_source(&source) {
            Ok(p) => p,
            Err(e) => {
                return CapturedRun {
                    stderr: format!("{}\n", e),
                    exit_code: 2,
                    ..Default::default()
                };
            }
        };
        let mut interner = Interner::new();
        let compiler = Compiler::new(&mut interner, &file_name);
        return match compiler.compile_program(&prog, SymId::MAIN) {
            Ok(compiled) => {
                let mut out = String::new();
                for sub in &compiled.subs {
                    out.push_str(&disassemble(sub, &interner));
                }
                CapturedRun {
                    disasm: Some(out),
                    exit_code: 0,
                    ..Default::default()
                }
            }
            Err(e) => CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            },
        };
    }

    if cfg.check_only {
        let mut vm = Vm::new();
        vm.set_program_name(&file_name);
        vm.set_stdin_bytes(stdin.to_vec());
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());
        vm.max_output_bytes = max_output_bytes;

        if let Err(e) = apply_config_to_vm(&mut vm, &cfg) {
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            };
        }

        let res = vm.check_syntax(&source, &file_name, cfg.warnings);
        let stdout =
            String::from_utf8_lossy(&vm.capture_stdout.take().unwrap_or_default()).into_owned();
        let mut stderr =
            String::from_utf8_lossy(&vm.capture_stderr.take().unwrap_or_default()).into_owned();
        let stats = vm.heap.stats;
        let regex_cache_len = vm.regex_cache.len();
        let exit_code = match res {
            Ok(()) => {
                stderr.push_str(&format!("{} syntax OK\n", file_name));
                0
            }
            Err(e) => {
                if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                    code_str.parse().unwrap_or(0)
                } else {
                    stderr.push_str(&format_check_error(&e, &file_name));
                    255
                }
            }
        };
        return CapturedRun {
            stdout,
            stderr,
            exit_code,
            disasm: None,
            stats,
            regex_cache_len,
        };
    }

    let mut vm = Vm::new();
    vm.set_program_name(&file_name);
    vm.set_stdin_bytes(stdin.to_vec());
    vm.capture_stdout = Some(Vec::new());
    vm.capture_stderr = Some(Vec::new());
    vm.max_output_bytes = max_output_bytes;

    if let Err(e) = apply_config_to_vm(&mut vm, &cfg) {
        return CapturedRun {
            stderr: format!("{}\n", e),
            exit_code: 2,
            ..Default::default()
        };
    }

    let res = vm.run_source(&source, &file_name);
    let stdout = String::from_utf8_lossy(&vm.capture_stdout.take().unwrap_or_default()).into_owned();
    let mut stderr =
        String::from_utf8_lossy(&vm.capture_stderr.take().unwrap_or_default()).into_owned();
    let stats = vm.heap.stats;
    let regex_cache_len = vm.regex_cache.len();
    if cfg.gc_stats {
        stderr.push_str(&format!(
            "[perlrs gc] allocs={} frees={} live={} peak_live={} cycles_collected={} cycle_runs={} destroys={} live_str_bytes={} regex_cache={}\n",
            stats.total_allocs,
            stats.total_frees,
            stats.live_objects,
            stats.peak_live_objects,
            stats.cycles_collected,
            stats.cycle_runs,
            stats.destroys_run,
            stats.live_string_bytes,
            regex_cache_len
        ));
    }
    let exit_code = match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                code_str.parse().unwrap_or(0)
            } else {
                stderr.push_str(&if e.ends_with('\n') {
                    e
                } else {
                    format!("{}\n", e)
                });
                vm.requested_exit.unwrap_or_else(|| vm.die_exit_code())
            }
        }
    };
    CapturedRun {
        stdout,
        stderr,
        exit_code,
        disasm: None,
        stats,
        regex_cache_len,
    }
}

pub fn execute_cli(args: &[String]) -> i32 {
    let mut cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };

    if cfg.show_version {
        println!(
            "\nThis is perlrs {}, a Classic Perl 5 runtime written in pure Rust\n\
             (compatible with Perl 5 core semantics, Bacon-Rajan cycle collector, two-tier regex engine)\n",
            env!("CARGO_PKG_VERSION")
        );
        return 0;
    }
    if cfg.show_version_long {
        println!(
            "Summary of perlrs {} (os={}, arch={})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return 0;
    }

    let (source, file_name) = match cfg.build_source() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };

    if cfg.disasm {
        return execute_cli_disasm(&source, &file_name);
    }

    if cfg.check_only {
        return execute_cli_check_only(&cfg, &source, &file_name);
    }

    let mut vm = Vm::new();
    vm.skip_exit_gc = !cfg.gc_stats;
    vm.set_program_name(&file_name);
    vm.inplace_ext = cfg.inplace_ext.clone();

    if let Err(e) = apply_config_to_vm(&mut vm, &cfg) {
        eprintln!("{}", e);
        return 2;
    }

    let res = vm.run_source(&source, &file_name);
    if cfg.gc_stats {
        let st = vm.heap.stats;
        eprintln!(
            "[perlrs gc] allocs={} frees={} live={} peak_live={} cycles_collected={} cycle_runs={} destroys={} live_str_bytes={} regex_cache={}",
            st.total_allocs,
            st.total_frees,
            st.live_objects,
            st.peak_live_objects,
            st.cycles_collected,
            st.cycle_runs,
            st.destroys_run,
            st.live_string_bytes,
            vm.regex_cache.len()
        );
    }
    let code = match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                code_str.parse().unwrap_or(0)
            } else {
                eprint!("{}", if e.ends_with('\n') { e } else { format!("{}\n", e) });
                vm.requested_exit.unwrap_or_else(|| vm.die_exit_code())
            }
        }
    };
    vm.heap.flush_all_io();
    crate::platform::os_flush_stdio();
    // Process is about to exit immediately via `std::process::exit(code)` in `main.rs`;
    // skip tearing down heap/interner allocations after END + DESTROY + IO flush completed.
    std::mem::forget(vm);
    code
}

#[cold]
#[inline(never)]
fn execute_cli_disasm(source: &str, file_name: &str) -> i32 {
    let prog = match Parser::parse_source(source) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let mut interner = Interner::new();
    let compiler = Compiler::new(&mut interner, file_name);
    match compiler.compile_program(&prog, SymId::MAIN) {
        Ok(compiled) => {
            for sub in &compiled.subs {
                print!("{}", disassemble(sub, &interner));
            }
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            2
        }
    }
}

#[cold]
#[inline(never)]
fn execute_cli_check_only(cfg: &RunConfig, source: &str, file_name: &str) -> i32 {
    let mut vm = Vm::new();
    vm.set_program_name(file_name);
    vm.inplace_ext = cfg.inplace_ext.clone();
    if let Some(ref ext) = cfg.inplace_ext {
        let sym = vm.interner.intern("^I");
        let v = vm.heap.alloc_str(ext.clone());
        vm.set_global_scalar(crate::intern::SymId::MAIN, sym, v);
        vm.heap.release(v);
    }
    if let Err(e) = apply_config_to_vm(&mut vm, cfg) {
        eprintln!("{}", e);
        return 2;
    }
    match vm.check_syntax(source, file_name, cfg.warnings) {
        Ok(()) => {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            eprintln!("{} syntax OK", file_name);
            0
        }
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                code_str.parse().unwrap_or(0)
            } else {
                eprint!("{}", format_check_error(&e, file_name));
                255
            }
        }
    }
}

#[cold]
#[inline(never)]
fn parse_unicode_switch(rest: &str) -> Result<u32, String> {
    if rest.is_empty() {
        return Ok(31); // I|O|E|i|o (classic Perl 5 bare `-C`)
    }
    if rest.chars().all(|c| c.is_ascii_digit()) {
        if rest.len() > 1 && rest.starts_with('0') {
            return Err(format!("Invalid number '{}' for -C option.", rest));
        }
        return rest
            .parse::<u32>()
            .map_err(|_| format!("Invalid number '{}' for -C option.", rest));
    }
    let mut mask: u32 = 0;
    for ch in rest.chars() {
        match ch {
            'I' => mask |= 1,
            'O' => mask |= 2,
            'E' => mask |= 4,
            'S' => mask |= 7,
            'i' => mask |= 8,
            'o' => mask |= 16,
            'D' => mask |= 24,
            'A' => mask |= 32,
            'L' => mask |= 64,
            'a' => mask |= 256,
            other => {
                return Err(format!("Unknown Unicode option letter '{}'\n", other));
            }
        }
    }
    Ok(mask)
}
