#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use crate::bytecode::disassemble;
use crate::compiler::Compiler;
use crate::gc::GcStats;
use crate::intern::{Interner, SymId};
use crate::parser::Parser;
use crate::stdlib;
use crate::sysops::{DenyAllSysOps, HostSysOps, RestrictedSysOps, SysOps};
use crate::vm::{ResourceBudget, Vm};

/// Conservative execution step limit used by hardened and sandboxed configs.
pub const HARDENED_MAX_STEPS: u64 = 10_000_000;
/// Conservative string allocation byte limit (16 MiB) used by hardened and sandboxed configs.
pub const HARDENED_MAX_STR_BYTES: usize = 16 * 1024 * 1024;
/// Conservative array length limit (1,000,000 elements) used by hardened and sandboxed configs.
pub const HARDENED_MAX_ARR_LEN: usize = 1_000_000;
/// Conservative call-depth limit used by hardened and sandboxed configs.
pub const HARDENED_MAX_DEPTH: usize = 256;
/// Conservative thread limit used by hardened configs.
pub const HARDENED_MAX_THREADS: usize = 4;
/// Conservative output byte limit (16 MiB) used by hardened configs.
pub const HARDENED_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Conservative heap byte limit (64 MiB) used by hardened configs.
pub const HARDENED_MAX_HEAP_BYTES: usize = 64 * 1024 * 1024;
/// Conservative heap byte limit (32 MiB) used by pure-compute sandboxed configs.
pub const SANDBOXED_MAX_HEAP_BYTES: usize = 32 * 1024 * 1024;

/// Returns the conservative [`ResourceBudget`] used by hardened configurations.
#[inline]
pub fn hardened_resource_budget() -> ResourceBudget {
    ResourceBudget {
        max_steps: HARDENED_MAX_STEPS,
        max_str_bytes: HARDENED_MAX_STR_BYTES,
        max_arr_len: HARDENED_MAX_ARR_LEN,
        max_depth: HARDENED_MAX_DEPTH,
        max_threads: HARDENED_MAX_THREADS,
        max_output_bytes: HARDENED_MAX_OUTPUT_BYTES,
    }
}

/// Returns the conservative [`ResourceBudget`] used by pure-compute sandboxed configurations.
#[inline]
pub fn sandboxed_resource_budget() -> ResourceBudget {
    ResourceBudget {
        max_steps: HARDENED_MAX_STEPS,
        max_str_bytes: HARDENED_MAX_STR_BYTES,
        max_arr_len: HARDENED_MAX_ARR_LEN,
        max_depth: HARDENED_MAX_DEPTH,
        max_threads: 0,
        max_output_bytes: 4 * 1024 * 1024,
    }
}

/// Returns `true` when effective UID/GID differs from real UID/GID (setuid/setgid),
/// matching Perl 5 (`perlsec`) automatic taint-mode activation.
#[inline]
pub const fn should_auto_enable_taint(uid: u32, euid: u32, gid: u32, egid: u32) -> bool {
    euid != uid || egid != gid
}

#[inline]
fn detect_setuid_setgid_taint() -> bool {
    should_auto_enable_taint(
        crate::platform::os_getuid(),
        crate::platform::os_geteuid(),
        crate::platform::os_getgid(),
        crate::platform::os_getegid(),
    )
}

/// Returns the name of the real seeded hash function used by `PerlHash`
/// (CSPRNG-seeded `hash_bytes_fast` initialized from OS entropy + `RandomState`).
#[inline]
pub const fn actual_hash_name() -> &'static str {
    "SEEDED_FASTHASH_RANDOMSTATE"
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashSeedConfig {
    pub seed: u64,
    pub seed_hex: String,
    pub perturb_mode: u8,
    pub mode_name: &'static str,
}

#[derive(Clone, Debug)]
pub struct PreloadMod {
    pub mod_name: String,
    pub negated: bool,
    pub call_import: bool,
    pub import_args: Option<String>,
    pub raw_tail: Option<String>,
    pub from_shebang: bool,
}

#[derive(Clone, Debug)]
pub enum DebuggerSpec {
    Default,
    Module {
        mod_name: String,
        negated: bool,
        import_args: Option<String>,
    },
}

#[derive(Clone)]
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
    pub ors_override: Option<Option<String>>, // $\ set by -l or -l<octal>
    pub inplace_ext: Option<String>,
    pub extract_script: Option<String>,
    pub inc_dirs: Vec<String>,
    pub env_inc_dirs: Vec<String>,
    pub preload_mods: Vec<PreloadMod>,
    pub debugger: Option<DebuggerSpec>,
    pub debugger_from_shebang: bool,
    pub debugger_threaded: bool,
    pub warnings: bool,
    pub warnings_all: bool,
    pub warnings_none: bool,
    pub taint_mode: i8,
    pub unicode_flags: Option<u32>,
    pub unicode_raw: Option<String>,
    pub check_only: bool,
    pub switch_vars: bool,
    pub search_path: bool,
    pub enable_features: bool,
    pub show_help: bool,
    pub show_version: bool,
    pub show_version_long: bool,
    pub version_query: Option<String>,
    pub gc_stats: bool,
    pub disasm: bool,
    pub disable_jit: bool,
    pub hardened: bool,
    pub sandboxed: bool,
    pub sysops: Arc<dyn SysOps>,
    pub budget: ResourceBudget,
    pub max_heap_bytes: usize,
    pub debug_flags: u32,
    pub debug_switch_seen: bool,
    pub perl5db_code: Option<String>,
    pub source_is_raw_latin1: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            eval_exprs: Vec::new(),
            script_path: None,
            script_args: Vec::new(),
            loop_n: false,
            loop_p: false,
            autosplit: false,
            field_sep: None,
            line_end: false,
            irs_override: None,
            ors_override: None,
            inplace_ext: None,
            extract_script: None,
            inc_dirs: Vec::new(),
            env_inc_dirs: Vec::new(),
            preload_mods: Vec::new(),
            debugger: None,
            debugger_from_shebang: false,
            debugger_threaded: false,
            warnings: false,
            warnings_all: false,
            warnings_none: false,
            taint_mode: 0,
            unicode_flags: None,
            unicode_raw: None,
            check_only: false,
            switch_vars: false,
            search_path: false,
            enable_features: false,
            show_help: false,
            show_version: false,
            show_version_long: false,
            version_query: None,
            gc_stats: false,
            disasm: false,
            disable_jit: false,
            hardened: false,
            sandboxed: false,
            sysops: Arc::new(HostSysOps),
            budget: ResourceBudget::default(),
            max_heap_bytes: 0,
            debug_flags: 0,
            debug_switch_seen: false,
            perl5db_code: None,
            source_is_raw_latin1: false,
        }
    }
}

impl fmt::Debug for RunConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunConfig")
            .field("eval_exprs", &self.eval_exprs)
            .field("script_path", &self.script_path)
            .field("script_args", &self.script_args)
            .field("loop_n", &self.loop_n)
            .field("loop_p", &self.loop_p)
            .field("autosplit", &self.autosplit)
            .field("field_sep", &self.field_sep)
            .field("line_end", &self.line_end)
            .field("irs_override", &self.irs_override)
            .field("ors_override", &self.ors_override)
            .field("inplace_ext", &self.inplace_ext)
            .field("extract_script", &self.extract_script)
            .field("inc_dirs", &self.inc_dirs)
            .field("env_inc_dirs", &self.env_inc_dirs)
            .field("preload_mods", &self.preload_mods)
            .field("debugger", &self.debugger)
            .field("debugger_from_shebang", &self.debugger_from_shebang)
            .field("debugger_threaded", &self.debugger_threaded)
            .field("warnings", &self.warnings)
            .field("warnings_all", &self.warnings_all)
            .field("warnings_none", &self.warnings_none)
            .field("taint_mode", &self.taint_mode)
            .field("unicode_flags", &self.unicode_flags)
            .field("unicode_raw", &self.unicode_raw)
            .field("check_only", &self.check_only)
            .field("switch_vars", &self.switch_vars)
            .field("search_path", &self.search_path)
            .field("enable_features", &self.enable_features)
            .field("show_help", &self.show_help)
            .field("show_version", &self.show_version)
            .field("show_version_long", &self.show_version_long)
            .field("version_query", &self.version_query)
            .field("gc_stats", &self.gc_stats)
            .field("disasm", &self.disasm)
            .field("disable_jit", &self.disable_jit)
            .field("hardened", &self.hardened)
            .field("sandboxed", &self.sandboxed)
            .field("sysops", &"<dyn SysOps>")
            .field("budget", &self.budget)
            .field("max_heap_bytes", &self.max_heap_bytes)
            .field("debug_flags", &self.debug_flags)
            .field("debug_switch_seen", &self.debug_switch_seen)
            .field("perl5db_code", &self.perl5db_code)
            .finish()
    }
}

impl RunConfig {
    /// Fail-closed hardened library configuration: `DenyAllSysOps`, conservative
    /// [`ResourceBudget`], capped heap bytes, JIT disabled, and taint mode enabled.
    pub fn hardened() -> Self {
        Self {
            sysops: Arc::new(DenyAllSysOps),
            budget: hardened_resource_budget(),
            max_heap_bytes: HARDENED_MAX_HEAP_BYTES,
            disable_jit: true,
            hardened: true,
            sandboxed: true,
            taint_mode: 1,
            ..Self::default()
        }
    }

    /// Pure-compute sandboxed configuration: `DenyAllSysOps`, strict [`ResourceBudget`],
    /// 32 MiB heap cap, JIT disabled, and taint mode enabled.
    pub fn sandboxed() -> Self {
        Self {
            sysops: Arc::new(DenyAllSysOps),
            budget: sandboxed_resource_budget(),
            max_heap_bytes: SANDBOXED_MAX_HEAP_BYTES,
            disable_jit: true,
            hardened: true,
            sandboxed: true,
            taint_mode: 1,
            ..Self::default()
        }
    }

    /// Hardened CLI-style configuration: `RestrictedSysOps` (allows normal FS/env/net
    /// while denying `fork`/`exec`/`syscall`/`ioctl`/IPC/`chroot`/`chown`), conservative
    /// [`ResourceBudget`], 64 MiB heap cap, and JIT disabled.
    pub fn restricted() -> Self {
        Self {
            sysops: Arc::new(RestrictedSysOps),
            budget: hardened_resource_budget(),
            max_heap_bytes: HARDENED_MAX_HEAP_BYTES,
            disable_jit: true,
            hardened: true,
            ..Self::default()
        }
    }

    #[inline]
    pub fn with_sysops(mut self, sysops: Arc<dyn SysOps>) -> Self {
        self.sysops = sysops;
        self
    }

    #[inline]
    pub fn with_budget(mut self, budget: ResourceBudget) -> Self {
        self.budget = budget;
        self
    }

    #[inline]
    pub fn with_max_heap_bytes(mut self, max_heap_bytes: usize) -> Self {
        self.max_heap_bytes = max_heap_bytes;
        self
    }

    #[inline]
    pub fn with_taint_mode(mut self, taint_mode: i8) -> Self {
        self.taint_mode = taint_mode;
        self
    }

    #[inline]
    pub fn with_no_jit(mut self, disable_jit: bool) -> Self {
        self.disable_jit = disable_jit;
        self
    }

    #[inline]
    pub fn with_eval(mut self, expr: impl Into<String>) -> Self {
        self.eval_exprs.push(expr.into());
        self
    }

    pub fn parse(args: &[String]) -> Result<Self, String> {
        Self::parse_inner(args, None, false, None, false)
    }

    fn parse_inner(
        args: &[String],
        initial_irs: Option<Option<String>>,
        in_shebang: bool,
        shebang_script: Option<&str>,
        in_perl5opt: bool,
    ) -> Result<Self, String> {
        let mut cfg = RunConfig::default();
        cfg.irs_override = initial_irs;
        let mut i = 0;

        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                if in_perl5opt {
                    return Err("Illegal switch in PERL5OPT: --".to_owned());
                }
                i += 1;
                break;
            }
            if !in_shebang && !in_perl5opt && arg.starts_with("--") && arg.len() > 2 {
                if parse_long_switch_cold(&mut cfg, arg, args, &mut i)? {
                    i += 1;
                    continue;
                }
            }
            if arg == "-" || !arg.starts_with('-') {
                if in_perl5opt {
                    return Err(format!("Illegal switch in PERL5OPT: {}", arg));
                }
                break;
            }

            let bytes = arg.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                let b = bytes[j];
                if !b.is_ascii() {
                    let chars: Vec<char> = arg[1..].chars().collect();
                    let mut cj = arg[1..j].chars().count();
                    let mut broke = false;
                    while cj < chars.len() {
                        let sw = chars[cj];
                        if in_perl5opt
                            && !matches!(
                                sw,
                                'C' | 'D' | 'I' | 'M' | 'm' | 'd' | 'U' | 'W' | 'X' | 't' | 'w'
                            )
                        {
                            return Err(format!("Illegal switch in PERL5OPT: -{}", sw));
                        }
                        if in_shebang {
                            let sname = shebang_script.unwrap_or("-e");
                            if matches!(sw, 'e' | 'f' | 'x' | 'E' | 'S' | 'V') {
                                return Err(format!(
                                    "Can't emulate -{} on #! line at {} line 1.",
                                    sw, sname
                                ));
                            }
                            if matches!(sw, 'm' | 'M') {
                                return Err(format!(
                                    "Too late for \"-{}\" option at {} line 1.",
                                    sw, sname
                                ));
                            }
                        }
                        if parse_rare_switch_cold(
                            &mut cfg,
                            sw,
                            &chars,
                            &mut cj,
                            args,
                            &mut i,
                            in_shebang,
                            shebang_script,
                            in_perl5opt,
                        )? {
                            broke = true;
                            break;
                        }
                    }
                    let _ = broke;
                    break;
                }
                let sw = b as char;
                if in_perl5opt
                    && !matches!(
                        sw,
                        'C' | 'D' | 'I' | 'M' | 'm' | 'd' | 'U' | 'W' | 'X' | 't' | 'w'
                    )
                {
                    return Err(format!("Illegal switch in PERL5OPT: -{}", sw));
                }
                if in_shebang {
                    let sname = shebang_script.unwrap_or("-e");
                    if matches!(sw, 'e' | 'f' | 'x' | 'E' | 'S' | 'V') {
                        return Err(format!(
                            "Can't emulate -{} on #! line at {} line 1.",
                            sw, sname
                        ));
                    }
                    if matches!(sw, 'm' | 'M') {
                        return Err(format!(
                            "Too late for \"-{}\" option at {} line 1.",
                            sw, sname
                        ));
                    }
                }
                match sw {
                    'e' | 'E' => {
                        if sw == 'E' {
                            cfg.enable_features = true;
                        }
                        let rest = &arg[j + 1..];
                        if !rest.is_empty() {
                            cfg.eval_exprs.push(rest.to_owned());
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
                    _ => {
                        let chars: Vec<char> = arg[1..].chars().collect();
                        let mut cj = j - 1;
                        while cj < chars.len() {
                            let csw = chars[cj];
                            if in_perl5opt
                                && !matches!(
                                    csw,
                                    'C' | 'D' | 'I' | 'M' | 'm' | 'd' | 'U' | 'W' | 'X' | 't' | 'w'
                                )
                            {
                                return Err(format!("Illegal switch in PERL5OPT: -{}", csw));
                            }
                            if in_shebang {
                                let sname = shebang_script.unwrap_or("-e");
                                if matches!(csw, 'e' | 'f' | 'x' | 'E' | 'S' | 'V') {
                                    return Err(format!(
                                        "Can't emulate -{} on #! line at {} line 1.",
                                        csw, sname
                                    ));
                                }
                                if matches!(csw, 'm' | 'M') {
                                    return Err(format!(
                                        "Too late for \"-{}\" option at {} line 1.",
                                        csw, sname
                                    ));
                                }
                            }
                            match csw {
                                'e' | 'E' => {
                                    if csw == 'E' {
                                        cfg.enable_features = true;
                                    }
                                    let rest: String = chars[cj + 1..].iter().collect();
                                    if !rest.is_empty() {
                                        cfg.eval_exprs.push(rest);
                                    } else {
                                        i += 1;
                                        if i >= args.len() {
                                            return Err(format!("Missing argument to -{}", csw));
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
                                _ => {
                                    if parse_rare_switch_cold(
                                        &mut cfg,
                                        csw,
                                        &chars,
                                        &mut cj,
                                        args,
                                        &mut i,
                                        in_shebang,
                                        shebang_script,
                                        in_perl5opt,
                                    )? {
                                        break;
                                    }
                                    continue;
                                }
                            }
                            cj += 1;
                        }
                        break;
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
        // Only parse shebang switches if the interpreter contains "perl" (classic Perl 5 rule,
        // including `#!/usr/bin/env perl ...`).
        let mut parts = rest.split_whitespace();
        let Some(interp) = parts.next() else {
            return Ok(());
        };
        if !interp.contains("perl") {
            let is_env = interp == "env" || interp.ends_with("/env");
            if !is_env {
                return Ok(());
            }
            let Some(next_tok) = parts.next() else {
                return Ok(());
            };
            if !next_tok.contains("perl") {
                return Ok(());
            }
        }
        let mut sw_args: Vec<String> = Vec::new();
        let mut expect_arg = false;
        for tok in parts {
            if !expect_arg {
                if tok.starts_with('#') || tok == "--" {
                    break;
                }
                if !tok.starts_with('-') {
                    continue;
                }
                if let Some(last) = tok[1..].chars().last() {
                    if matches!(last, 'I' | 'F') && !tok[1..].contains(':') {
                        let prefix = &tok[1..tok.len() - last.len_utf8()];
                        if !prefix.contains('I')
                            && !prefix.contains('F')
                            && !prefix.contains('i')
                            && !prefix.contains('x')
                            && !prefix.contains('C')
                            && !prefix.contains('D')
                            && !prefix.contains('d')
                            && !prefix.contains('M')
                            && !prefix.contains('m')
                        {
                            expect_arg = true;
                        }
                    }
                }
                sw_args.push(tok.to_owned());
            } else {
                sw_args.push(tok.to_owned());
                expect_arg = false;
            }
        }
        if sw_args.is_empty() {
            return Ok(());
        }
        let sb = RunConfig::parse_inner(
            &sw_args,
            self.irs_override.clone(),
            true,
            Some(script_name),
            false,
        )?;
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
        if sb.loop_n {
            self.loop_n = true;
        }
        if sb.loop_p {
            self.loop_p = true;
        }
        if sb.autosplit {
            self.autosplit = true;
        }
        if sb.field_sep.is_some() && self.field_sep.is_none() {
            self.field_sep = sb.field_sep;
        }
        if sb.line_end {
            self.line_end = true;
        }
        if sb.ors_override.is_some() && self.ors_override.is_none() {
            self.ors_override = sb.ors_override;
        }
        if sb.irs_override.is_some() && self.irs_override.is_none() {
            self.irs_override = sb.irs_override;
        }
        if sb.inplace_ext.is_some() && self.inplace_ext.is_none() {
            self.inplace_ext = sb.inplace_ext;
        }
        if sb.warnings_none {
            self.warnings = false;
            self.warnings_all = false;
            self.warnings_none = true;
        } else if sb.warnings_all {
            self.warnings = true;
            self.warnings_all = true;
            self.warnings_none = false;
        } else if sb.warnings && !self.warnings_none {
            self.warnings = true;
        }
        if sb.taint_mode != 0 && self.taint_mode == 0 {
            let flag = if sb.taint_mode > 0 { "-T" } else { "-t" };
            return Err(format!(
                "\"{}\" is on the #! line, it must also be used on the command line at {} line 1.",
                flag, script_name
            ));
        }
        if sb.switch_vars {
            self.switch_vars = true;
        }
        if sb.enable_features {
            self.enable_features = true;
        }
        if sb.debugger.is_some() && self.debugger.is_none() {
            self.debugger = sb.debugger;
            self.debugger_from_shebang = true;
        }
        if sb.debugger_threaded {
            self.debugger_threaded = true;
        }
        self.debug_flags |= sb.debug_flags;
        self.debug_switch_seen |= sb.debug_switch_seen;
        // Per perl.c: each -I on the #! line unshifts onto @INC ahead of CLI -I / PERL5LIB.
        for dir in sb.inc_dirs {
            self.inc_dirs.insert(0, dir);
        }
        for mut pm in sb.preload_mods {
            pm.from_shebang = true;
            self.preload_mods.push(pm);
        }
        Ok(())
    }

    pub fn build_source(&mut self) -> Result<(String, String), String> {
        self.build_source_with_stdin(None)
    }

    fn build_source_with_stdin(
        &mut self,
        stdin_override: Option<&[u8]>,
    ) -> Result<(String, String), String> {
        let (mut body, name) = if !self.eval_exprs.is_empty() {
            let s = if self.eval_exprs.len() == 1 {
                self.eval_exprs[0].clone()
            } else {
                self.eval_exprs.join("\n")
            };
            (s, "-e".to_owned())
        } else {
            read_non_eval_source_cold(self, stdin_override)?
        };

        let needs_cold_finalize = self.extract_script.is_some()
            || body.starts_with("#!")
            || self.enable_features
            || !self.preload_mods.is_empty()
            || self.debugger.is_some()
            || self.warnings_all;
        if needs_cold_finalize {
            body = finalize_source_cold(self, body, &name, stdin_override)?;
        } else if self.loop_n || self.loop_p {
            body = wrap_loop_source_io(self, body, &name);
        }

        Ok((body, name))
    }
}

#[cold]
#[inline(never)]
fn parse_long_flag_u64(
    flag: &str,
    inline_val: Option<&str>,
    args: &[String],
    i: &mut usize,
) -> Result<u64, String> {
    let raw = match inline_val {
        Some(v) => v,
        None => {
            *i += 1;
            if *i >= args.len() {
                return Err(format!("Missing argument to {}", flag));
            }
            args[*i].as_str()
        }
    };
    raw.parse::<u64>()
        .map_err(|_| format!("Invalid value '{}' for {}", raw, flag))
}

#[cold]
#[inline(never)]
fn parse_long_flag_usize(
    flag: &str,
    inline_val: Option<&str>,
    args: &[String],
    i: &mut usize,
) -> Result<usize, String> {
    let raw = match inline_val {
        Some(v) => v,
        None => {
            *i += 1;
            if *i >= args.len() {
                return Err(format!("Missing argument to {}", flag));
            }
            args[*i].as_str()
        }
    };
    raw.parse::<usize>()
        .map_err(|_| format!("Invalid value '{}' for {}", raw, flag))
}

#[cold]
#[inline(never)]
fn parse_long_switch_cold(
    cfg: &mut RunConfig,
    arg: &str,
    args: &[String],
    i: &mut usize,
) -> Result<bool, String> {
    match arg {
        "--gc-stats" => {
            cfg.gc_stats = true;
            return Ok(true);
        }
        "--disasm" => {
            cfg.disasm = true;
            return Ok(true);
        }
        "--no-jit" => {
            cfg.disable_jit = true;
            return Ok(true);
        }
        "--hardened" => {
            cfg.hardened = true;
            cfg.disable_jit = true;
            // Never downgrade DenyAllSysOps back to RestrictedSysOps if --sandboxed was already set.
            if !cfg.sandboxed {
                cfg.sysops = Arc::new(RestrictedSysOps);
            }
            let hb = hardened_resource_budget();
            cfg.budget.max_steps = cfg.budget.max_steps.min(hb.max_steps);
            cfg.budget.max_str_bytes = cfg.budget.max_str_bytes.min(hb.max_str_bytes);
            cfg.budget.max_arr_len = cfg.budget.max_arr_len.min(hb.max_arr_len);
            cfg.budget.max_depth = cfg.budget.max_depth.min(hb.max_depth);
            cfg.budget.max_threads = cfg.budget.max_threads.min(hb.max_threads);
            cfg.budget.max_output_bytes = cfg.budget.max_output_bytes.min(hb.max_output_bytes);
            cfg.max_heap_bytes = if cfg.max_heap_bytes == 0 {
                HARDENED_MAX_HEAP_BYTES
            } else {
                cfg.max_heap_bytes.min(HARDENED_MAX_HEAP_BYTES)
            };
            return Ok(true);
        }
        "--sandboxed" => {
            cfg.sandboxed = true;
            cfg.hardened = true;
            cfg.disable_jit = true;
            cfg.sysops = Arc::new(DenyAllSysOps);
            if cfg.taint_mode <= 0 {
                cfg.taint_mode = 1;
            }
            let sb = sandboxed_resource_budget();
            cfg.budget.max_steps = cfg.budget.max_steps.min(sb.max_steps);
            cfg.budget.max_str_bytes = cfg.budget.max_str_bytes.min(sb.max_str_bytes);
            cfg.budget.max_arr_len = cfg.budget.max_arr_len.min(sb.max_arr_len);
            cfg.budget.max_depth = cfg.budget.max_depth.min(sb.max_depth);
            cfg.budget.max_threads = cfg.budget.max_threads.min(sb.max_threads);
            cfg.budget.max_output_bytes = cfg.budget.max_output_bytes.min(sb.max_output_bytes);
            cfg.max_heap_bytes = if cfg.max_heap_bytes == 0 {
                SANDBOXED_MAX_HEAP_BYTES
            } else {
                cfg.max_heap_bytes.min(SANDBOXED_MAX_HEAP_BYTES)
            };
            return Ok(true);
        }
        _ => {}
    }

    let (flag, inline_val) = match arg.split_once('=') {
        Some((f, v)) => (f, Some(v)),
        None => (arg, None),
    };
    match flag {
        "--max-steps" => {
            let v = parse_long_flag_u64("--max-steps", inline_val, args, i)?;
            cfg.budget.max_steps = if cfg.hardened {
                cfg.budget.max_steps.min(v)
            } else {
                v
            };
            Ok(true)
        }
        "--max-str-bytes" => {
            let v = parse_long_flag_usize("--max-str-bytes", inline_val, args, i)?;
            cfg.budget.max_str_bytes = if cfg.hardened {
                cfg.budget.max_str_bytes.min(v)
            } else {
                v
            };
            Ok(true)
        }
        "--max-arr-len" => {
            let v = parse_long_flag_usize("--max-arr-len", inline_val, args, i)?;
            cfg.budget.max_arr_len = if cfg.hardened {
                cfg.budget.max_arr_len.min(v)
            } else {
                v
            };
            Ok(true)
        }
        "--max-depth" => {
            let v = parse_long_flag_usize("--max-depth", inline_val, args, i)?;
            cfg.budget.max_depth = if cfg.hardened {
                cfg.budget.max_depth.min(v)
            } else {
                v
            };
            Ok(true)
        }
        "--max-heap-bytes" => {
            let v = parse_long_flag_usize("--max-heap-bytes", inline_val, args, i)?;
            cfg.max_heap_bytes = if cfg.hardened {
                if v == 0 {
                    cfg.max_heap_bytes
                } else if cfg.max_heap_bytes == 0 {
                    v
                } else {
                    cfg.max_heap_bytes.min(v)
                }
            } else {
                v
            };
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn parse_rare_switch_cold(
    cfg: &mut RunConfig,
    sw: char,
    chars: &[char],
    j: &mut usize,
    args: &[String],
    i: &mut usize,
    in_shebang: bool,
    shebang_script: Option<&str>,
    in_perl5opt: bool,
) -> Result<bool, String> {
    match sw {
        'F' => {
            cfg.autosplit = true;
            cfg.loop_n = true;
            let rest: String = chars[*j + 1..].iter().collect();
            let sep = if !rest.is_empty() {
                rest
            } else {
                *i += 1;
                if *i >= args.len() {
                    return Err("Missing argument to -F".to_owned());
                }
                args[*i].clone()
            };
            let sep = if sep.len() >= 2
                && ((sep.starts_with('/') && sep.ends_with('/'))
                    || (sep.starts_with('\'') && sep.ends_with('\''))
                    || (sep.starts_with('"') && sep.ends_with('"')))
            {
                sep[1..sep.len() - 1].to_owned()
            } else {
                sep
            };
            cfg.field_sep = Some(sep);
            return Ok(true);
        }
        'l' => {
            cfg.line_end = true;
            let mut k = *j + 1;
            if k + 1 < chars.len()
                && chars[k] == '0'
                && (chars[k + 1] == 'x' || chars[k + 1] == 'X')
            {
                let mut h = k + 2;
                while h < chars.len() && chars[h].is_ascii_hexdigit() {
                    h += 1;
                }
                let hex_str: String = chars[k + 2..h].iter().collect();
                if let Ok(code) = u32::from_str_radix(&hex_str, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        cfg.ors_override = Some(Some(ch.to_string()));
                    }
                }
                *j = h;
                return Ok(false);
            }
            while k < chars.len() && ('0'..='7').contains(&chars[k]) {
                k += 1;
            }
            if k > *j + 1 {
                let oct_str: String = chars[*j + 1..k].iter().collect();
                if let Ok(code) = u32::from_str_radix(&oct_str, 8) {
                    if let Some(ch) = char::from_u32(code) {
                        cfg.ors_override = Some(Some(ch.to_string()));
                    }
                }
                *j = k;
                return Ok(false);
            }
            let current_irs = match &cfg.irs_override {
                None => Some("\n".to_owned()),
                Some(opt) => opt.clone(),
            };
            cfg.ors_override = Some(current_irs);
        }
        '0' => {
            let mut k = *j + 1;
            if k + 1 < chars.len()
                && (chars[k] == 'x' || chars[k] == 'X')
                && chars[k + 1].is_ascii_hexdigit()
            {
                let mut h = k + 1;
                while h < chars.len() && chars[h].is_ascii_hexdigit() {
                    h += 1;
                }
                let hex_str: String = chars[k + 1..h].iter().collect();
                if let Ok(code) = u32::from_str_radix(&hex_str, 16) {
                    if code == 0 {
                        cfg.irs_override = Some(Some(String::new()));
                    } else if code >= 0o400 {
                        cfg.irs_override = Some(None);
                    } else if let Some(ch) = char::from_u32(code) {
                        cfg.irs_override = Some(Some(ch.to_string()));
                    }
                }
                *j = h;
                return Ok(false);
            }
            while k < chars.len() && ('0'..='7').contains(&chars[k]) {
                k += 1;
            }
            let oct_str: String = chars[*j + 1..k].iter().collect();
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
            *j = k;
            return Ok(false);
        }
        'i' => {
            let rest: String = chars[*j + 1..].iter().collect();
            cfg.inplace_ext = Some(rest);
            return Ok(true);
        }
        'I' => {
            let rest: String = chars[*j + 1..].iter().collect();
            if !rest.is_empty() {
                cfg.inc_dirs.push(rest);
            } else if in_perl5opt {
                return Err("No directory specified for -I.".to_owned());
            } else {
                *i += 1;
                if *i >= args.len() {
                    return Err("Missing argument to -I".to_owned());
                }
                cfg.inc_dirs.push(args[*i].clone());
            }
            return Ok(true);
        }
        'M' | 'm' => {
            let rest: String = chars[*j + 1..].iter().collect();
            let spec = if !rest.is_empty() {
                rest
            } else if in_perl5opt {
                return Err(format!("Missing argument to -{}.", sw));
            } else {
                *i += 1;
                if *i >= args.len() {
                    return Err(format!("Missing argument to -{}", sw));
                }
                args[*i].clone()
            };
            let pm = parse_module_switch(sw, &spec)?;
            if in_perl5opt && pm.raw_tail.is_some() {
                return Err(format!("Illegal switch in PERL5OPT: -{}", sw));
            }
            cfg.preload_mods.push(pm);
            return Ok(true);
        }
        'w' => {
            if !cfg.warnings_none {
                cfg.warnings = true;
            }
        }
        'W' => {
            cfg.warnings = true;
            cfg.warnings_all = true;
            cfg.warnings_none = false;
        }
        'X' => {
            cfg.warnings = false;
            cfg.warnings_all = false;
            cfg.warnings_none = true;
        }
        'c' => cfg.check_only = true,
        'h' | '?' => {
            cfg.show_help = true;
            return Ok(true);
        }
        'v' => cfg.show_version = true,
        'V' => {
            cfg.show_version_long = true;
            let rest: String = chars[*j + 1..].iter().collect();
            if let Some(q) = rest.strip_prefix(':') {
                cfg.version_query = Some(q.to_owned());
            }
            return Ok(true);
        }
        's' => cfg.switch_vars = true,
        'T' => cfg.taint_mode = 1,
        'x' => {
            let rest: String = chars[*j + 1..].iter().collect();
            cfg.extract_script = Some(rest);
            return Ok(true);
        }
        't' => {
            if cfg.taint_mode == 0 {
                cfg.taint_mode = -1;
            }
        }
        'S' => cfg.search_path = true,
        'U' | 'f' => {}
        'C' => {
            let rest: String = chars[*j + 1..].iter().collect();
            let mask = parse_unicode_switch(&rest)?;
            cfg.unicode_flags = Some(mask);
            cfg.unicode_raw = Some(format!("C{}", rest));
            return Ok(true);
        }
        'd' => {
            let mut k = *j + 1;
            if k < chars.len() && chars[k] == 't' {
                cfg.debugger_threaded = true;
                k += 1;
            }
            if k < chars.len() && chars[k] == ':' {
                let spec: String = chars[k + 1..].iter().collect();
                cfg.debugger = Some(parse_debugger_module(&spec)?);
                return Ok(true);
            }
            if cfg.debugger.is_none() {
                cfg.debugger = Some(DebuggerSpec::Default);
            }
            *j = k;
            return Ok(false);
        }
        'D' => {
            let rest: String = chars[*j + 1..].iter().collect();
            cfg.debug_switch_seen = true;
            cfg.debug_flags |= parse_debug_switch(&rest);
            return Ok(true);
        }
        other => {
            if in_shebang {
                let sname = shebang_script.unwrap_or("-e");
                return Err(format!(
                    "Unrecognized switch: -{}  (-h will show valid options) at {} line 1.",
                    other, sname
                ));
            }
            return Err(format!(
                "Unrecognized switch: -{}  (-h will show valid options).",
                other
            ));
        }
    }
    *j += 1;
    Ok(false)
}

#[inline(never)]
fn read_non_eval_source_cold(
    cfg: &mut RunConfig,
    stdin_override: Option<&[u8]>,
) -> Result<(String, String), String> {
    if let Some(ref p) = cfg.script_path {
        if p == "-" {
            if let Some(bytes) = stdin_override {
                let (s, raw_l1) = crate::vm::decode_perl_source_bytes_ex(bytes);
                cfg.source_is_raw_latin1 = raw_l1;
                Ok((s, "-".to_owned()))
            } else {
                use std::io::Read;
                let mut bytes = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("Failed reading stdin: {}", e))?;
                let (s, raw_l1) = crate::vm::decode_perl_source_bytes_ex(&bytes);
                cfg.source_is_raw_latin1 = raw_l1;
                Ok((s, "-".to_owned()))
            }
        } else {
            let resolved = if cfg.search_path && !p.contains('/') && !p.contains('\\') {
                let r = resolve_script_on_path(p, cfg.sysops.as_ref())?;
                cfg.script_path = Some(r.clone());
                r
            } else {
                p.clone()
            };
            let bytes = cfg
                .sysops
                .read_file(Path::new(&resolved))
                .map_err(|e| format!("Can't open perl script \"{}\": {}", resolved, e))?;
            let (s, raw_l1) = crate::vm::decode_perl_source_bytes_ex(&bytes);
            cfg.source_is_raw_latin1 = raw_l1;
            Ok((s, resolved))
        }
    } else if let Some(in_bytes) = stdin_override {
        let (s, raw_l1) = crate::vm::decode_perl_source_bytes_ex(in_bytes);
        cfg.source_is_raw_latin1 = raw_l1;
        Ok((s, "-".to_owned()))
    } else {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Failed reading stdin: {}", e))?;
        let (s, raw_l1) = crate::vm::decode_perl_source_bytes_ex(&bytes);
        cfg.source_is_raw_latin1 = raw_l1;
        Ok((s, "-".to_owned()))
    }
}

#[inline(never)]
fn wrap_loop_source_io(cfg: &RunConfig, body: String, name: &str) -> String {
    let (code_part, data_tail) = if body.contains("__DATA__") || body.contains("__END__") {
        split_data_section(&body)
    } else {
        (body.as_str(), "")
    };
    let mut loop_prefix = String::new();
    if cfg.inplace_ext.is_some() {
        loop_prefix.push_str(
            "if (defined $^I && !@ARGV) { warn \"-i used with no filenames on the command line, reading from STDIN.\\n\"; }\n",
        );
    }
    let mut preamble = String::new();
    if cfg.line_end {
        preamble.push_str("chomp;\n");
    }
    if cfg.autosplit {
        if let Some(ref sep) = cfg.field_sep {
            let escaped = sep.replace('\\', "\\\\").replace('\'', "\\'");
            preamble.push_str(&format!("@F = split('{}', $_);\n", escaped));
        } else {
            preamble.push_str("@F = split(' ', $_);\n");
        }
    }
    let cont = if cfg.loop_p {
        " continue { die \"-p destination: $!\\n\" unless print; }"
    } else {
        ""
    };
    let data_sep = if !data_tail.is_empty() && !data_tail.starts_with('\n') {
        "\n"
    } else {
        ""
    };
    let escaped_name = escape_line_filename(name);
    format!(
        "{}LINE: while (<>) {{\n{}#line 1 \"{}\"\n{}\n}}{}{}{}",
        loop_prefix, preamble, escaped_name, code_part, cont, data_sep, data_tail
    )
}

#[cold]
#[inline(never)]
fn finalize_source_cold(
    cfg: &mut RunConfig,
    mut body: String,
    name: &str,
    stdin_override: Option<&[u8]>,
) -> Result<String, String> {
    // Handle `-x[dir]` script extraction: skip everything up to first `#!...perl` line
    if let Some(ref xdir) = cfg.extract_script.clone() {
        if !cfg.eval_exprs.is_empty() {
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
            cfg.sysops
                .set_current_dir(Path::new(xdir))
                .map_err(|e| format!("Can't chdir to {}: {}", xdir, e))?;
        }
    }

    // Parse and strip shebang line (preserving leading `\n` so line numbers stay exact)
    if body.starts_with("#!") {
        if let Some(nl) = body.find('\n') {
            let first_line = body[..nl].to_owned();
            cfg.apply_shebang_switches(&first_line, name)?;
            body = body[nl..].to_owned();
        } else {
            let first_line = body.clone();
            cfg.apply_shebang_switches(&first_line, name)?;
            body.clear();
        }
    }

    // Wrap body in `-n` / `-p` / `-a` / `-l` loop if requested (preserving __DATA__/__END__)
    if cfg.loop_n || cfg.loop_p {
        body = wrap_loop_source_io(cfg, body, name);
    }

    // Lazily read PERL5DB only when bare `-d` is active on real CLI invocations
    if stdin_override.is_none()
        && matches!(cfg.debugger, Some(DebuggerSpec::Default))
        && cfg.perl5db_code.is_none()
    {
        if let Ok(Some(code)) = cfg.sysops.env_var("PERL5DB") {
            if !code.is_empty() {
                cfg.perl5db_code = Some(code);
            }
        }
    }

    // Prepend `-E` feature bundle, `-M`/`-m`, and `-d` preamble statements (preserving line numbers via `#line`)
    if cfg.enable_features || !cfg.preload_mods.is_empty() || cfg.debugger.is_some() {
        body = prepend_cli_preamble(cfg, name, body);
    }

    // Under Perl 5 `-W`, warnings are forced unconditionally even across `no warnings`.
    if cfg.warnings_all && body.contains("warnings") {
        body = neutralize_no_warnings_for_big_w(&body);
    }

    Ok(body)
}

#[cold]
#[inline(never)]
fn split_data_section(body: &str) -> (&str, &str) {
    let mut offset = 0usize;
    for line in body.split_inclusive('\n') {
        let stripped = line.trim_end_matches(&['\r', '\n'][..]);
        if stripped == "__DATA__" || stripped == "__END__" {
            if offset > 0 && body.as_bytes()[offset - 1] == b'\n' {
                return (&body[..offset - 1], &body[offset - 1..]);
            }
            return (&body[..offset], &body[offset..]);
        }
        offset += line.len();
    }
    (body, "")
}

#[inline(never)]
fn escape_line_filename(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cold]
#[inline(never)]
fn resolve_script_on_path(script: &str, sysops: &dyn SysOps) -> Result<String, String> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let path_var = sysops.env_var("PATH").ok().flatten().unwrap_or_default();
    let mut dot_in_path = false;
    for dir in path_var.split(sep) {
        if dir.is_empty() && path_var.is_empty() {
            break;
        }
        let dir_str = if dir.is_empty() { "." } else { dir };
        if dir_str == "." {
            dot_in_path = true;
        }
        let candidate = std::path::Path::new(dir_str).join(script);
        if sysops.is_file(&candidate) {
            let cand_str = candidate.to_string_lossy().into_owned();
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = sysops.metadata(&candidate) {
                    if (meta.permissions().mode() & 0o111) == 0 {
                        return Err(format!("Can't execute {}.", cand_str));
                    }
                }
            }
            return Ok(cand_str);
        }
    }
    if !dot_in_path && sysops.is_file(std::path::Path::new(script)) {
        return Err(format!(
            "Can't find {} on PATH, '.' not in PATH.",
            script
        ));
    }
    Err(format!(
        "Can't open perl script \"{}\": No such file or directory",
        script
    ))
}

#[cold]
#[inline(never)]
fn format_perl_import_list(args: &str) -> Option<String> {
    let mut parts: Vec<&str> = args.split(',').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.is_empty() {
        return None;
    }
    let items: Vec<String> = parts
        .into_iter()
        .map(|part| {
            let esc = part.replace('\\', "\\\\").replace('\'', "\\'");
            format!("'{}'", esc)
        })
        .collect();
    Some(format!("({})", items.join(",")))
}

#[cold]
#[inline(never)]
fn format_perl5db_env(mod_name: &str, negated: bool, import_args: Option<&str>) -> String {
    let verb = if negated { "no" } else { "use" };
    if let Some(args) = import_args {
        format!("{} {} split(/,/,q{{{}}});", verb, mod_name, args)
    } else {
        format!("{} {}", verb, mod_name)
    }
}

#[cold]
#[inline(never)]
fn module_inc_key(mod_name: &str) -> Option<String> {
    let bytes = mod_name.as_bytes();
    if bytes.is_empty() || bytes[0].is_ascii_digit() {
        return None;
    }
    if bytes[0] == b'v'
        && bytes.len() > 1
        && bytes[1].is_ascii_digit()
        && bytes[1..].iter().all(|b| b.is_ascii_digit() || *b == b'.' || *b == b'_')
    {
        return None;
    }
    Some(format!(
        "{}.pm",
        mod_name.replace("::", "/").replace('\'', "/")
    ))
}

#[cold]
#[inline(never)]
fn rewrite_preload_raw_tail(tail: &str) -> String {
    if !tail.contains("INC->{") {
        return tail.to_owned();
    }
    let bytes = tail.as_bytes();
    let mut out = String::with_capacity(tail.len() + 8);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"INC->{") {
            let prev_ok = i == 0
                || !matches!(
                    bytes[i - 1],
                    b'a'..=b'z'
                        | b'A'..=b'Z'
                        | b'0'..=b'9'
                        | b'_'
                        | b'$'
                        | b'@'
                        | b'%'
                        | b'*'
                        | b'&'
                        | b':'
                        | b'>'
                );
            if prev_ok {
                out.push_str("$::INC{");
                i += 6;
                continue;
            }
        }
        let ch = tail[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cold]
#[inline(never)]
fn neutralize_no_warnings_for_big_w(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 8);
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_comment = false;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            in_comment = false;
            out.push('\n');
            i += 1;
            continue;
        }
        if in_comment {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_sq {
            if b == b'\\' && i + 1 < len {
                out.push('\\');
                let ch = source[i + 1..].chars().next().unwrap();
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'\'' {
                in_sq = false;
            }
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < len {
                out.push('\\');
                let ch = source[i + 1..].chars().next().unwrap();
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'#' && (i == 0 || bytes[i - 1] != b'$') {
            in_comment = true;
            out.push('#');
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"no") {
            let prev_ok = i == 0
                || !matches!(
                    bytes[i - 1],
                    b'a'..=b'z'
                        | b'A'..=b'Z'
                        | b'0'..=b'9'
                        | b'_'
                        | b'$'
                        | b'@'
                        | b'%'
                        | b'&'
                        | b':'
                        | b'>'
                );
            let mut k = i + 2;
            if prev_ok && k < len && bytes[k].is_ascii_whitespace() {
                while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                if bytes[k..].starts_with(b"warnings") {
                    let after = k + 8;
                    let after_ok = after >= len
                        || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
                    if after_ok {
                        out.push_str("use");
                        i += 2;
                        continue;
                    }
                }
            }
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cold]
#[inline(never)]
fn emit_preload_mod(pre: &mut String, pm: &PreloadMod) {
    let is_pragma = matches!(
        pm.mod_name.as_str(),
        "strict" | "warnings" | "utf8" | "integer" | "feature" | "mro" | "bytes" | "re"
    );
    if pm.negated {
        if is_pragma {
            if let Some(ref args) = pm.import_args {
                if let Some(list) = format_perl_import_list(args) {
                    pre.push_str(&format!("no {} {};\n", pm.mod_name, list));
                } else {
                    pre.push_str(&format!("no {};\n", pm.mod_name));
                }
            } else if let Some(ref tail) = pm.raw_tail {
                let rw = rewrite_preload_raw_tail(tail);
                pre.push_str(&format!("no {}{};\n", pm.mod_name, rw));
            } else if pm.call_import {
                pre.push_str(&format!("no {};\n", pm.mod_name));
            } else {
                pre.push_str(&format!("no {} ();\n", pm.mod_name));
            }
        } else if !pm.call_import {
            pre.push_str(&format!("BEGIN {{ require {}; }}\n", pm.mod_name));
        } else if let Some(ref args) = pm.import_args {
            if let Some(list) = format_perl_import_list(args) {
                pre.push_str(&format!(
                    "BEGIN {{ require {}; {}->unimport{}; }}\n",
                    pm.mod_name, pm.mod_name, list
                ));
            } else {
                pre.push_str(&format!(
                    "BEGIN {{ require {}; {}->unimport(); }}\n",
                    pm.mod_name, pm.mod_name
                ));
            }
        } else if let Some(ref tail) = pm.raw_tail {
            let rw = rewrite_preload_raw_tail(tail);
            pre.push_str(&format!("no {}{};\n", pm.mod_name, rw));
        } else {
            pre.push_str(&format!(
                "BEGIN {{ require {}; {}->unimport(); }}\n",
                pm.mod_name, pm.mod_name
            ));
        }
    } else if let Some(ref args) = pm.import_args {
        if let Some(list) = format_perl_import_list(args) {
            pre.push_str(&format!("use {} {};\n", pm.mod_name, list));
        } else {
            pre.push_str(&format!("use {};\n", pm.mod_name));
        }
    } else if let Some(ref tail) = pm.raw_tail {
        let rw = rewrite_preload_raw_tail(tail);
        pre.push_str(&format!("use {}{};\n", pm.mod_name, rw));
    } else if pm.call_import {
        pre.push_str(&format!("use {};\n", pm.mod_name));
    } else {
        pre.push_str(&format!("use {} ();\n", pm.mod_name));
    }
    // Per Perl 5 pp_require: modules loaded from `.` or `./` record bare `Foo.pm` in %INC,
    // not `./Foo.pm`.
    if !is_pragma {
        if let Some(inc_key) = module_inc_key(&pm.mod_name) {
            let sq_key = inc_key.replace('\\', "\\\\").replace('\'', "\\'");
            pre.push_str(&format!(
                "BEGIN {{ $::INC{{'{k}'}} = '{k}' if defined($::INC{{'{k}'}}) && $::INC{{'{k}'}} eq './{k}'; }}\n",
                k = sq_key
            ));
        }
    }
}

#[cold]
#[inline(never)]
fn emit_debugger_preamble(
    pre: &mut String,
    cfg: &RunConfig,
    dbg: &DebuggerSpec,
    file_name: &str,
    body: &str,
) {
    match dbg {
        DebuggerSpec::Default => {
            if let Some(ref code) = cfg.perl5db_code {
                // In Perl 5, PERL5DB code executes with CopLINE == 0 so warnings omit
                // `at <file> line N` and terminate with `.\n`. Preserve user `$SIG{__WARN__}`.
                if !code.contains("__WARN__") && !code.contains("SIG") {
                    pre.push_str(
                        "my $__perlrs_db_wh;\n\
                         BEGIN { $__perlrs_db_wh = sub { my $m = shift; $m =~ s/ at \\(PERL5DB\\) line \\d+\\.\\n$/.\\n/; local $\\; print STDERR $m; }; $::SIG{__WARN__} = $__perlrs_db_wh; }\n\
                         #line 1 \"(PERL5DB)\"\n",
                    );
                    pre.push_str(code);
                    pre.push_str(
                        "\n;\n\
                         { package DB; delete $::SIG{__WARN__} if defined $::SIG{__WARN__} && $::SIG{__WARN__} == $__perlrs_db_wh; }\n",
                    );
                } else {
                    pre.push_str("#line 1 \"(PERL5DB)\"\n");
                    pre.push_str(code);
                    pre.push_str("\n;\n");
                }
            } else {
                pre.push_str("BEGIN { require 'perl5db.pl'; }\n");
            }
        }
        DebuggerSpec::Module {
            mod_name,
            negated,
            import_args,
        } => {
            if *negated {
                if let Some(args) = import_args {
                    if let Some(list) = format_perl_import_list(args) {
                        pre.push_str(&format!(
                            "BEGIN {{ require {}; {}->unimport{}; }}\n",
                            mod_name, mod_name, list
                        ));
                    } else {
                        pre.push_str(&format!(
                            "BEGIN {{ require {}; {}->unimport(); }}\n",
                            mod_name, mod_name
                        ));
                    }
                } else {
                    pre.push_str(&format!(
                        "BEGIN {{ require {}; {}->unimport(); }}\n",
                        mod_name, mod_name
                    ));
                }
            } else if let Some(args) = import_args {
                if let Some(list) = format_perl_import_list(args) {
                    pre.push_str(&format!("use {} {};BEGIN {{}}\n", mod_name, list));
                } else {
                    pre.push_str(&format!("use {};BEGIN {{}}\n", mod_name));
                }
            } else {
                // Matches Perl 5 `_<-e` line layout (`use Devel::Mod;BEGIN...`)
                pre.push_str(&format!("use {};BEGIN {{}}\n", mod_name));
            }
        }
    }
    let _ = (file_name, body);
}

#[cold]
#[inline(never)]
fn prepend_cli_preamble(cfg: &RunConfig, file_name: &str, body: String) -> String {
    let mut pre = String::new();
    // Perl 5 `-E` enables the current feature bundle (`:5.34`) at parse/compile time
    // so parser-gated builtins like `fc`, `evalbytes`, `bitwise`, and `postderef_qq`
    // are active before user code (and overridable by `-M-feature=...` or `no feature`).
    if cfg.enable_features {
        pre.push_str("use feature ':5.34';\n");
    }
    // Perl 5 ordering (perl.c):
    // - CLI `-d:Mod` initializes before CLI `-M` modules.
    // - Shebang `#!perl -d:Mod` runs AFTER CLI `-M` modules (e.g. `switchd.t` tests 4 & 5:
    //   `perl "-Mless ++INC->{q-Devel/_.pm-}"` + `#!perl -d:_`) and before shebang `-M`.
    if let Some(ref dbg) = cfg.debugger {
        if !cfg.debugger_from_shebang {
            emit_debugger_preamble(&mut pre, cfg, dbg, file_name, &body);
            for pm in &cfg.preload_mods {
                emit_preload_mod(&mut pre, pm);
            }
        } else {
            for pm in cfg.preload_mods.iter().filter(|pm| !pm.from_shebang) {
                emit_preload_mod(&mut pre, pm);
            }
            emit_debugger_preamble(&mut pre, cfg, dbg, file_name, &body);
            for pm in cfg.preload_mods.iter().filter(|pm| pm.from_shebang) {
                emit_preload_mod(&mut pre, pm);
            }
        }
    } else {
        for pm in &cfg.preload_mods {
            emit_preload_mod(&mut pre, pm);
        }
    }
    let escaped_name = escape_line_filename(file_name);
    format!("{}#line 1 \"{}\"\n{}", pre, escaped_name, body)
}

#[cold]
#[inline(never)]
fn is_valid_module_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes[0].is_ascii_digit() {
        return bytes
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b'.' || *b == b'_');
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            i += 1;
        } else if bytes[i] == b':' {
            if i + 2 >= bytes.len() || bytes[i + 1] != b':' {
                return false;
            }
            i += 2;
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                return false;
            }
            i += 1;
        } else if bytes[i] == b'\'' {
            if i + 1 >= bytes.len() {
                return false;
            }
            i += 1;
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                return false;
            }
            i += 1;
        } else {
            return false;
        }
    }
    true
}

#[cold]
#[inline(never)]
fn parse_module_switch(sw: char, spec: &str) -> Result<PreloadMod, String> {
    let (negated, rest) = if let Some(r) = spec.strip_prefix('-') {
        (true, r)
    } else {
        (false, spec)
    };
    if rest.is_empty() || rest.starts_with('=') || rest.starts_with(char::is_whitespace) {
        return Err(format!("Module name required with -{} option", sw));
    }
    let eq_pos = rest.find('=');
    let ws_pos = rest.find(char::is_whitespace);
    let (mod_name, import_args, raw_tail) = match (eq_pos, ws_pos) {
        (Some(ep), Some(wp)) if ep < wp => {
            (&rest[..ep], Some(rest[ep + 1..].to_owned()), None)
        }
        (Some(ep), None) => (&rest[..ep], Some(rest[ep + 1..].to_owned()), None),
        (_, Some(wp)) => (&rest[..wp], None, Some(rest[wp..].to_owned())),
        (None, None) => (rest, None, None),
    };
    if !is_valid_module_name(mod_name) {
        return Err(format!("Invalid module name {} with -{} option", mod_name, sw));
    }
    let call_import = sw == 'M' || import_args.is_some() || raw_tail.is_some();
    Ok(PreloadMod {
        mod_name: mod_name.to_owned(),
        negated,
        call_import,
        import_args,
        raw_tail,
        from_shebang: false,
    })
}

#[cold]
#[inline(never)]
fn parse_debugger_module(spec: &str) -> Result<DebuggerSpec, String> {
    let (negated, rest) = if let Some(r) = spec.strip_prefix('-') {
        (true, r)
    } else {
        (false, spec)
    };
    if rest.is_empty() || rest.starts_with('=') || rest.starts_with(char::is_whitespace) {
        return Err("Module name required with -d option".to_owned());
    }
    let (short_name, import_args) = if let Some((m, imp)) = rest.split_once('=') {
        (m, Some(imp.to_owned()))
    } else {
        (rest, None)
    };
    if !is_valid_module_name(short_name) {
        return Err(format!("Invalid module name {} with -d option", short_name));
    }
    Ok(DebuggerSpec::Module {
        mod_name: format!("Devel::{}", short_name),
        negated,
        import_args,
    })
}

#[cold]
#[inline(never)]
fn apply_perl5opt_str(cfg: &mut RunConfig, opt_str: &str) -> Result<(), String> {
    let trimmed = opt_str.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0') {
        return Err("Illegal switch in PERL5OPT.".to_owned());
    }
    // Per perlrun: if PERL5OPT begins with -T, tainting is enabled and all subsequent options are ignored.
    if trimmed.starts_with("-T") {
        cfg.taint_mode = 1;
        return Ok(());
    }
    let tokens: Vec<String> = trimmed.split_whitespace().map(|s| s.to_owned()).collect();
    validate_perl5opt_tokens(&tokens)?;
    let opt = RunConfig::parse_inner(&tokens, None, false, None, true)?;
    if !opt.eval_exprs.is_empty()
        || opt.script_path.is_some()
        || !opt.script_args.is_empty()
        || opt.preload_mods.iter().any(|pm| pm.raw_tail.is_some())
    {
        return Err("Illegal switch in PERL5OPT.".to_owned());
    }
    if opt.warnings_none {
        cfg.warnings = false;
        cfg.warnings_all = false;
        cfg.warnings_none = true;
    } else if opt.warnings_all {
        cfg.warnings = true;
        cfg.warnings_all = true;
        cfg.warnings_none = false;
    } else if opt.warnings && !cfg.warnings_none {
        cfg.warnings = true;
    }
    if opt.taint_mode != 0 && cfg.taint_mode == 0 {
        cfg.taint_mode = opt.taint_mode;
    }
    if opt.unicode_flags.is_some() && cfg.unicode_flags.is_none() {
        cfg.unicode_flags = opt.unicode_flags;
        cfg.unicode_raw = opt.unicode_raw;
    }
    if opt.debugger.is_some() && cfg.debugger.is_none() {
        cfg.debugger = opt.debugger;
    }
    if opt.debugger_threaded {
        cfg.debugger_threaded = true;
    }
    cfg.debug_flags |= opt.debug_flags;
    cfg.debug_switch_seen |= opt.debug_switch_seen;
    // Per perl.c: each -I in PERL5OPT unshifts onto @INC ahead of CLI -I dirs.
    for dir in opt.inc_dirs {
        cfg.inc_dirs.insert(0, dir);
    }
    cfg.preload_mods.extend(opt.preload_mods);
    Ok(())
}

#[inline(never)]
fn apply_env_to_config(cfg: &mut RunConfig) -> Result<(), String> {
    // 0. Perl 5 (perlsec): auto-enable fatal taint mode when running setuid/setgid.
    if cfg.taint_mode <= 0 && detect_setuid_setgid_taint() {
        cfg.taint_mode = 1;
    }

    // 1. PERL5OPT (ignored when -T/-t taint mode is active or denied by SysOps;
    //    processed before PERL_UNICODE so PERL5OPT -C overrides PERL_UNICODE)
    if cfg.taint_mode == 0 {
        if let Ok(Some(opt_str)) = cfg.sysops.env_var("PERL5OPT") {
            apply_perl5opt_str(cfg, &opt_str)?;
        }
    }

    // 2. PERL_UNICODE (honored even under -T unless denied by SysOps or -C already set)
    if cfg.unicode_flags.is_none() {
        if let Ok(Some(val)) = cfg.sysops.env_var("PERL_UNICODE") {
            let mask = parse_unicode_switch(&val)?;
            cfg.unicode_flags = Some(mask);
            cfg.unicode_raw = Some(format!("C{}", val));
        }
    }

    // 3. PERL5LIB / PERLLIB (ignored under -T/-t or when denied by SysOps)
    if cfg.taint_mode == 0 {
        if let Some(lib_str) = cfg
            .sysops
            .env_var("PERL5LIB")
            .ok()
            .flatten()
            .or_else(|| cfg.sysops.env_var("PERLLIB").ok().flatten())
        {
            let sep = if cfg!(windows) { ';' } else { ':' };
            for dir in lib_str.split(sep) {
                if !dir.is_empty() {
                    cfg.env_inc_dirs.push(dir.to_owned());
                }
            }
        }
    }

    // 4. Sync hash seed configuration lazily only when permitted by SysOps.
    let raw_seed = cfg.sysops.env_var("PERL_HASH_SEED").ok().flatten();
    let raw_perturb = cfg.sysops.env_var("PERL_PERTURB_KEYS").ok().flatten();
    if raw_seed.is_some() || raw_perturb.is_some() {
        let hcfg = parse_hash_seed_config(raw_seed.as_deref(), raw_perturb.as_deref());
        crate::gc::set_hash_seed_config(hcfg.seed, hcfg.perturb_mode);
        let _ = ACTIVE_HASH_SEED.set(hcfg);
    }
    if let Ok(Some(dbg)) = cfg.sysops.env_var("PERL_HASH_SEED_DEBUG") {
        if !dbg.is_empty() && dbg != "0" {
            emit_hash_seed_debug_with_sysops(cfg.sysops.as_ref());
        }
    }

    Ok(())
}

#[cold]
#[inline(never)]
fn validate_perl5opt_tokens(tokens: &[String]) -> Result<(), String> {
    for tok in tokens {
        if !tok.starts_with('-') || tok == "-" {
            return Err(format!("Illegal switch in PERL5OPT: {}", tok));
        }
        let chars: Vec<char> = tok[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let ch = chars[j];
            match ch {
                'I' => {
                    if j + 1 >= chars.len() {
                        return Err("No directory specified for -I.".to_owned());
                    }
                    break;
                }
                'M' | 'm' => {
                    if j + 1 >= chars.len() {
                        return Err(format!("Missing argument to -{}.", ch));
                    }
                    let spec: String = chars[j + 1..].iter().collect();
                    let pm = parse_module_switch(ch, &spec)?;
                    if pm.raw_tail.is_some() {
                        return Err(format!("Illegal switch in PERL5OPT: -{}", ch));
                    }
                    break;
                }
                'C' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    parse_unicode_switch(&rest)?;
                    break;
                }
                'D' => {
                    break;
                }
                'd' => {
                    let mut k = j + 1;
                    if k < chars.len() && chars[k] == 't' {
                        k += 1;
                    }
                    if k < chars.len() && chars[k] == ':' {
                        let spec: String = chars[k + 1..].iter().collect();
                        parse_debugger_module(&spec)?;
                        break;
                    }
                    j = k;
                    continue;
                }
                'U' | 'W' | 'X' | 't' | 'w' => {}
                other => {
                    return Err(format!("Illegal switch in PERL5OPT: -{}", other));
                }
            }
            j += 1;
        }
    }
    Ok(())
}

static ACTIVE_HASH_SEED: OnceLock<HashSeedConfig> = OnceLock::new();

#[cold]
#[inline(never)]
pub fn parse_hash_seed_config(
    raw_seed: Option<&str>,
    raw_perturb: Option<&str>,
) -> HashSeedConfig {
    // Per perl.c: only exact literal "0" (no leading/trailing whitespace, not "0x0")
    // disables hash key traversal perturbation by default.
    let is_literal_zero = raw_seed == Some("0");
    let seed_hex = if let Some(raw) = raw_seed {
        let s = raw.trim();
        let hex_part = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        let mut digits: String = hex_part
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .take(8)
            .collect();
        while digits.len() < 8 {
            digits.push('0');
        }
        digits
    } else {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        format!("{:08x}", (h.finish() as u32))
    };
    let seed = u64::from_str_radix(&seed_hex, 16).unwrap_or(0);
    let perturb_mode: u8 = if let Some(p) = raw_perturb {
        match p.trim() {
            "0" | "NO" | "DISABLED" => 0,
            "1" | "RANDOM" => 1,
            "2" | "DETERMINISTIC" => 2,
            _ => 2,
        }
    } else if raw_seed.is_some() {
        if is_literal_zero { 0 } else { 2 }
    } else {
        1
    };
    let mode_name = match perturb_mode {
        0 => "NO",
        1 => "RANDOM",
        _ => "DETERMINISTIC",
    };
    HashSeedConfig {
        seed,
        seed_hex,
        perturb_mode,
        mode_name,
    }
}

#[cold]
#[inline(never)]
pub fn active_hash_seed_config() -> &'static HashSeedConfig {
    ACTIVE_HASH_SEED.get_or_init(|| {
        let cfg = parse_hash_seed_config(None, None);
        crate::gc::set_hash_seed_config(cfg.seed, cfg.perturb_mode);
        cfg
    })
}

/// Resolve the active hash seed configuration strictly through `sysops`.
/// When `sysops.env_var` is denied (e.g. `DenyAllSysOps` under `--sandboxed`),
/// returns a fresh CSPRNG-derived config and NEVER leaks host `PERL_HASH_SEED`.
#[cold]
#[inline(never)]
pub fn active_hash_seed_config_for_sysops(sysops: &dyn SysOps) -> HashSeedConfig {
    let raw_seed = match sysops.env_var("PERL_HASH_SEED") {
        Ok(v) => v,
        Err(_) => return parse_hash_seed_config(None, None),
    };
    let raw_perturb = match sysops.env_var("PERL_PERTURB_KEYS") {
        Ok(v) => v,
        Err(_) => return parse_hash_seed_config(None, None),
    };
    if raw_seed.is_some() || raw_perturb.is_some() {
        return parse_hash_seed_config(raw_seed.as_deref(), raw_perturb.as_deref());
    }
    let c = active_hash_seed_config();
    HashSeedConfig {
        seed: c.seed,
        seed_hex: c.seed_hex.clone(),
        perturb_mode: c.perturb_mode,
        mode_name: c.mode_name,
    }
}

#[cold]
#[inline(never)]
fn emit_hash_seed_debug_with_sysops(sysops: &dyn SysOps) {
    let cfg = active_hash_seed_config_for_sysops(sysops);
    eprintln!("HASH_FUNCTION = {}", actual_hash_name());
    eprintln!("HASH_SEED = 0x{}", cfg.seed_hex);
    eprintln!("PERTURB_KEYS = {} ({})", cfg.perturb_mode, cfg.mode_name);
}

#[cold]
#[inline(never)]
fn format_help_output() -> String {
    concat!(
        "\nUsage: ./perl [switches] [--] [programfile] [arguments]\n",
        "  -0[octal/hexadecimal] specify record separator (\\0, if no argument)\n",
        "  -a                    autosplit mode with -n or -p (splits $_ into @F)\n",
        "  -C[number/list]       enables the listed Unicode features\n",
        "  -c                    check syntax only (runs BEGIN and CHECK blocks)\n",
        "  -d[t][:MOD]           run program under debugger or module Devel::MOD\n",
        "  -D[number/letters]    set debugging flags (argument is a bit mask or alphabets)\n",
        "  -e commandline        one line of program (several -e's allowed, omit programfile)\n",
        "  -E commandline        like -e, but enables all optional features\n",
        "  -f                    don't do $sitelib/sitecustomize.pl at startup\n",
        "  -F/pattern/           split() pattern for -a switch (//'s are optional)\n",
        "  -h                    print this help message\n",
        "  -i[extension]         edit <> files in place (makes backup if extension supplied)\n",
        "  -Idirectory           specify @INC/#include directory (several -I's allowed)\n",
        "  -l[octnum]            enable line ending processing, specifies line terminator\n",
        "  -[mM][-]module        execute \"use/no module...\" before executing program\n",
        "  -n                    assume \"while (<>) { ... }\" loop around program\n",
        "  -p                    assume loop like -n but print line also, like sed\n",
        "  -s                    enable rudimentary parsing for switches after programfile\n",
        "  -S                    look for programfile using PATH environment variable\n",
        "  -t                    enable tainting warnings\n",
        "  -T                    enable tainting checks\n",
        "  -U                    allow unsafe operations\n",
        "  -v                    print version, patchlevel and license\n",
        "  -V[:variable]         print configuration summary (or a single Config.pm variable)\n",
        "  -w                    enable many useful warnings\n",
        "  -W                    enable all warnings\n",
        "  -x[directory]         ignore text before #!perl line (optionally cd to directory)\n",
        "  -X                    disable all warnings\n",
        "  --no-jit              disable JIT loop compilation\n",
        "  --hardened            run with RestrictedSysOps, conservative budgets, and no JIT\n",
        "  --sandboxed           run with DenyAllSysOps, strict budgets, taint mode, and no JIT\n",
        "  --max-steps=N         maximum VM execution steps\n",
        "  --max-str-bytes=N     maximum single string size in bytes\n",
        "  --max-arr-len=N       maximum array length in elements\n",
        "  --max-depth=N         maximum call recursion depth\n",
        "  --max-heap-bytes=N    maximum VM heap bytes (0 = unlimited)\n\n"
    )
    .to_owned()
}

#[cold]
#[inline(never)]
fn format_version_short() -> String {
    format!(
        "\nThis is perl 5, version 34, subversion 1 (v5.34.1) built for {}\n\
         (perlrs {}, a Classic Perl 5 runtime written in pure Rust)\n\n\
         Copyright 1987-2021, Larry Wall\n\n\
         Perl may be copied only under the terms of either the Artistic License or the\n\
         GNU General Public License, which may be found in the Perl 5 source kit.\n\n",
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION")
    )
}

#[cold]
#[inline(never)]
fn format_version_long(cfg: &RunConfig, max_output_bytes: Option<usize>) -> String {
    let query = cfg.version_query.as_deref();
    let inc_dirs = &cfg.inc_dirs;
    if let Some(pat) = query {
        let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
        vm.budget = cfg.budget.clone();
        vm.disable_jit = cfg.disable_jit;
        if cfg.max_heap_bytes != 0 {
            vm.heap.max_heap_bytes = cfg.max_heap_bytes;
        }
        vm.max_output_bytes = match (max_output_bytes, cfg.budget.max_output_bytes) {
            (Some(a), b) if b != usize::MAX => Some(a.min(b)),
            (Some(a), _) => Some(a),
            (None, b) if b != usize::MAX => Some(b),
            (None, _) => None,
        };
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());
        let escaped = pat.replace('\\', "\\\\").replace('\'', "\\'");
        let code = format!(
            "use Config;\n\
             my $pat = '{}';\n\
             my @keys = sort grep {{ /^$pat$/ }} keys %Config::Config;\n\
             if (@keys) {{\n\
                 for my $k (@keys) {{\n\
                     my $v = defined $Config::Config{{$k}} ? $Config::Config{{$k}} : 'undef';\n\
                     print \"$k='$v';\\n\";\n\
                 }}\n\
             }} else {{\n\
                 print \"$pat='UNKNOWN';\\n\";\n\
             }}\n",
            escaped
        );
        let _ = vm.run_source(&code, "-V");
        return String::from_utf8_lossy(&vm.capture_stdout.take().unwrap_or_default()).into_owned();
    }

    let osname = crate::platform::perl_osname();
    let arch = std::env::consts::ARCH;
    let ptrsize = crate::platform::perl_ptrsize();
    let use64all = if ptrsize == 8 { "define" } else { "undef" };
    let opt64all = if ptrsize == 8 {
        "      USE_64_BIT_ALL\n"
    } else {
        ""
    };
    let byteorder = crate::platform::perl_byteorder();
    let mut out = format!(
        "Summary of my perl5 (revision 5 version 34 subversion 1) configuration:\n\
         \n\
         \x20 Platform:\n\
         \x20   osname={osname}\n\
         \x20   osvers=20.0.0\n\
         \x20   archname={arch}\n\
         \x20   uname='{osname}'\n\
         \x20   config_args=''\n\
         \x20   hint=recommended\n\
         \x20   useposix=true\n\
         \x20   useperlio=define\n\
         \x20   use64bitint=define\n\
         \x20   use64bitall={use64all}\n\
         \x20 Compiler:\n\
         \x20   cc='rustc'\n\
         \x20   intsize=4\n\
         \x20   longsize={ptrsize}\n\
         \x20   ptrsize={ptrsize}\n\
         \x20   doublesize=8\n\
         \x20   byteorder={byteorder}\n\
         \x20   ivtype='long'\n\
         \x20   ivsize=8\n\
         \x20   nvtype='double'\n\
         \x20   nvsize=8\n\
         \x20 Characteristics of this binary (from perlrs {pkg}):\n\
         \x20   Compile-time options:\n\
         {opt64all}\
         \x20     USE_64_BIT_INT\n\
         \x20     USE_LARGE_FILES\n\
         \x20     USE_PERLIO\n\
         \x20 Built under {osname}\n\
         \x20 @INC:\n",
        osname = osname,
        arch = arch,
        ptrsize = ptrsize,
        use64all = use64all,
        opt64all = opt64all,
        byteorder = byteorder,
        pkg = env!("CARGO_PKG_VERSION"),
    );
    for d in inc_dirs {
        out.push_str(&format!("    {}\n", d));
    }
    out.push_str("    .\n");
    out
}

#[cold]
#[inline(never)]
fn is_compile_time_croak_no_footer(msg: &str) -> bool {
    msg.contains("No such class field ")
        || msg.contains("Can't localize lexical variable ")
        || msg.contains("exists argument is not a ")
        || msg.contains("delete argument is not a ")
}

#[cold]
#[inline(never)]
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
    if trimmed.contains("had compilation errors.") || is_compile_time_croak_no_footer(trimmed) {
        format!("{}\n", trimmed)
    } else {
        format!("{}\n{} had compilation errors.\n", trimmed, file_name)
    }
}

#[cold]
#[inline(never)]
fn is_already_flushed_phase_err(err: &str) -> bool {
    err.is_empty() || err == "\x00PRINTED" || err.starts_with("\x00PRINTED:")
}

#[cold]
#[inline(never)]
fn format_check_error_with_vm(vm: &mut Vm, source: &str, err: &str, file_name: &str) -> String {
    if is_already_flushed_phase_err(err) {
        return String::new();
    }
    let out = if err.ends_with('\n') {
        err.to_owned()
    } else {
        format!("{}\n", err)
    };
    let already_has_footer = out.contains("had compilation errors.")
        || out.contains("aborted due to compilation errors.")
        || out.contains("Compilation failed in require")
        || out.contains("BEGIN failed--compilation aborted")
        || out.contains("UNITCHECK failed--compilation aborted")
        || out.contains("CHECK failed--call queue aborted")
        || out.contains("Malformed UTF-8 character (fatal)");
    if already_has_footer {
        return out;
    }
    if !vm.global_phase.is_empty() {
        let phase = vm.global_phase.as_str();
        if phase == "START" {
            if vm.failed_in_begin {
                if let Some(line) = find_phase_abort_line(source, &out, file_name, b"BEGIN") {
                    return format!(
                        "{}BEGIN failed--compilation aborted at {} line {}.\n",
                        out, file_name, line
                    );
                }
                return format!("{}BEGIN failed--compilation aborted.\n", out);
            }
            if out.contains("Can't locate ") {
                if let Some(line) = find_phase_abort_line(source, &out, file_name, b"BEGIN") {
                    return format!(
                        "{}BEGIN failed--compilation aborted at {} line {}.\n",
                        out, file_name, line
                    );
                }
                return format!("{}BEGIN failed--compilation aborted.\n", out);
            }
        } else if phase == "UNITCHECK" {
            if let Some(line) = find_phase_abort_line(source, &out, file_name, b"UNITCHECK") {
                return format!(
                    "{}UNITCHECK failed--compilation aborted at {} line {}.\n",
                    out, file_name, line
                );
            }
            return format!("{}UNITCHECK failed--compilation aborted.\n", out);
        } else if phase == "CHECK" {
            return format!("{}CHECK failed--call queue aborted.\n", out);
        }
    }
    format_check_error(err, file_name)
}

fn apply_config_to_vm(vm: &mut Vm, cfg: &RunConfig) -> Result<(), String> {
    stdlib::ensure_hooks();
    vm.main_file_name = cfg.script_path.clone().unwrap_or_else(|| "-e".to_owned());
    vm.source_is_raw_latin1 = cfg.source_is_raw_latin1;
    vm.set_sysops(cfg.sysops.clone());
    vm.budget = cfg.budget.clone();
    if cfg.disable_jit {
        vm.disable_jit = true;
    }
    if cfg.max_heap_bytes != 0 {
        vm.heap.max_heap_bytes = cfg.max_heap_bytes;
    }
    if cfg.budget.max_output_bytes != usize::MAX {
        vm.max_output_bytes = Some(match vm.max_output_bytes {
            Some(existing) => existing.min(cfg.budget.max_output_bytes),
            None => cfg.budget.max_output_bytes,
        });
    }
    let has_rare = cfg.switch_vars
        || cfg.taint_mode != 0
        || !cfg.env_inc_dirs.is_empty()
        || !cfg.inc_dirs.is_empty()
        || cfg.inplace_ext.is_some()
        || cfg.debugger.is_some()
        || cfg.debugger_threaded
        || cfg.debug_switch_seen
        || cfg.debug_flags != 0
        || cfg.warnings
        || cfg.unicode_flags.unwrap_or(0) != 0
        || cfg.enable_features
        || cfg.ors_override.is_some()
        || cfg.line_end
        || cfg.irs_override.is_some()
        || !cfg.preload_mods.is_empty();
    if !has_rare {
        if !cfg.script_args.is_empty() {
            vm.set_argv(&cfg.script_args);
        }
        return Ok(());
    }
    apply_rare_config_to_vm_cold(vm, cfg)
}

#[cold]
#[inline(never)]
fn apply_rare_config_to_vm_cold(vm: &mut Vm, cfg: &RunConfig) -> Result<(), String> {
    let mut arg_idx = 0usize;
    let mut switch_syms: Vec<SymId> = Vec::new();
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
                let norm = name.replace('-', "_");
                let sym = vm.interner.intern(&norm);
                let sv = vm.heap.alloc_str(val.to_owned());
                vm.set_global_scalar(SymId::MAIN, sym, sv);
                vm.heap.release(sv);
                if cfg.taint_mode != 0 {
                    switch_syms.push(sym);
                }
            } else {
                let norm = body.replace('-', "_");
                let sym = vm.interner.intern(&norm);
                vm.set_global_scalar(SymId::MAIN, sym, crate::value::Value::from_i48_unchecked(1));
                if cfg.taint_mode != 0 {
                    switch_syms.push(sym);
                }
            }
            arg_idx += 1;
        }
    }
    if arg_idx < cfg.script_args.len() {
        vm.set_argv(&cfg.script_args[arg_idx..]);
    }

    if cfg.taint_mode != 0 {
        strip_dot_from_inc_cold(vm);
    } else {
        for dir in cfg.env_inc_dirs.iter().rev() {
            vm.prepend_inc(dir);
        }
    }
    for dir in cfg.inc_dirs.iter().rev() {
        vm.prepend_inc(dir);
    }

    // $^V (v5.34.1), $^W (0), $^TAINT (0), $^UNICODE (0) are lazily provided by Vm on access.

    // Sync `-i[ext]` into `$^I`
    if let Some(ref ext) = cfg.inplace_ext {
        vm.inplace_ext = Some(ext.clone());
        let sym = vm.interner.intern("^I");
        let v = vm.heap.alloc_str(ext.clone());
        vm.set_global_scalar(SymId::MAIN, sym, v);
        vm.heap.release(v);
    }

    // Initialize `$^P` (and `$ENV{PERL5DB}` for `-d:Mod`) when `-d` / `-d:Mod` is active;
    // `$DB::single = 1` is initialized in `Vm::init_debugger_before_run_cold` after BEGIN/use.
    if let Some(ref dbg) = cfg.debugger {
        let p_sym = vm.interner.intern("^P");
        vm.set_global_scalar(
            SymId::MAIN,
            p_sym,
            crate::value::Value::from_i48_unchecked(0x73f),
        );
        if let DebuggerSpec::Module {
            mod_name,
            negated,
            import_args,
        } = dbg
        {
            let db_str = format_perl5db_env(mod_name, *negated, import_args.as_deref());
            let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
            let val = vm.heap.alloc_str(db_str);
            let prev = if let Some(crate::gc::HeapObj::Hash(m)) = vm.heap.get_mut(env_id) {
                m.insert("PERL5DB".to_owned(), val)
            } else {
                vm.heap.release(val);
                None
            };
            if let Some(old) = prev {
                vm.heap.release(old);
            }
        }
    }
    if cfg.debugger_threaded {
        let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
        let one = vm.heap.alloc_str_slice("1");
        let prev = if let Some(crate::gc::HeapObj::Hash(m)) = vm.heap.get_mut(env_id) {
            m.insert("PERL5DB_THREADED".to_owned(), one)
        } else {
            vm.heap.release(one);
            None
        };
        if let Some(old) = prev {
            vm.heap.release(old);
        }
    }

    // Initialize `$^D` (and `$re::_DEBUG = 1` when `-Dr` / bit 512 is set),
    // warning on non-`-Dr` `-D` switches like `-Dt` / bare `-D`.
    if cfg.debug_switch_seen || cfg.debug_flags != 0 {
        apply_debug_flags(vm, cfg);
    }

    if cfg.warnings {
        let warn_val = crate::value::Value::from_i48_unchecked(1);
        vm.set_global_scalar(SymId::MAIN, SymId::WARNING_FLAG, warn_val);
        if cfg.warnings_all {
            stdlib::install_warnings_all_guard(vm);
        }
    }
    vm.taint_mode = cfg.taint_mode;
    if cfg.taint_mode != 0 {
        apply_taint_startup_cold(vm, cfg.taint_mode, &switch_syms);
    }
    let uni_mask = cfg.unicode_flags.unwrap_or(0);
    vm.unicode_flags = uni_mask;
    if uni_mask != 0 {
        let uni_sym = vm.interner.intern("^UNICODE");
        vm.set_global_scalar(
            SymId::MAIN,
            uni_sym,
            crate::value::Value::from_i48_unchecked(uni_mask as i64),
        );
    }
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

    if let Some(ref ors) = cfg.ors_override {
        match ors {
            None => vm.set_global_scalar(SymId::MAIN, SymId::ORS, crate::value::Value::UNDEF),
            Some(s) => {
                let sv = vm.heap.alloc_str(s.clone());
                vm.set_global_scalar(SymId::MAIN, SymId::ORS, sv);
                vm.heap.release(sv);
            }
        }
    } else if cfg.line_end {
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

    for pm in &cfg.preload_mods {
        if pm.negated {
            continue;
        }
        if pm.mod_name == "feature" {
            let items: Vec<&str> = pm
                .import_args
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
        } else if pm.mod_name == "mro" {
            if pm
                .import_args
                .as_deref()
                .map(|s| s.split(',').any(|c| c == "c3"))
                .unwrap_or(false)
            {
                vm.initial_mro_c3 = true;
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn format_run_error(err: &str, file_name: &str) -> String {
    let mut out = if err.ends_with('\n') {
        err.to_owned()
    } else {
        format!("{}\n", err)
    };
    let is_regex_mod_err = out.contains("Unknown regexp modifier ")
        || out.contains("Regexp modifier ")
        || out.contains("Regexp modifiers ");
    if file_name != "-" && !out.contains(" at (eval ") && is_regex_mod_err {
        let target_marker = format!(" at {} line ", file_name);
        out = out.replace(" at - line ", &target_marker);
        let target_too_many = format!("{} has too many errors.", file_name);
        out = out.replace("- has too many errors.", &target_too_many);
    }
    let already_has_footer = out.contains("aborted due to compilation errors.")
        || out.contains("has too many errors.")
        || out.contains("Compilation failed in require")
        || out.contains("BEGIN failed--compilation aborted")
        || out.contains("CHECK failed--call queue aborted")
        || out.contains("INIT failed--call queue aborted")
        || is_compile_time_croak_no_footer(&out);
    if !already_has_footer && !out.contains(" at (eval ") {
        let file_marker = format!(" at {} line ", file_name);
        let is_top_level_compile_err = out.contains(&file_marker)
            && (out.contains("requires explicit package name")
                || out.contains("not allowed while \"strict subs\" in use")
                || out.contains("syntax error at ")
                || out.contains("Can't modify ")
                || out.contains("Not enough arguments for ")
                || out.contains("Too many arguments for ")
                || out.contains("Can't use global ")
                || out.contains("Type of arg ")
                || out.contains("Version control conflict marker at ")
                || out.contains("Missing right curly or square bracket at ")
                || out.contains("Missing right brace on ")
                || out.contains("Format not terminated at ")
                || out.contains("Can't find string terminator ")
                || out.contains("No digits found for ")
                || out.contains("Unmatched [ in regex")
                || out.contains("Unmatched ( in regex")
                || is_regex_mod_err);
        if is_top_level_compile_err {
            out.push_str(&format!(
                "Execution of {} aborted due to compilation errors.\n",
                file_name
            ));
        }
    }
    out
}

#[cold]
#[inline(never)]
fn find_phase_abort_line(source: &str, err: &str, file_name: &str, phase_kw: &[u8]) -> Option<u32> {
    let escaped_name = escape_line_filename(file_name);
    let marker = format!("#line 1 \"{}\"\n", escaped_name);
    let user_src = match source.rfind(&marker) {
        Some(pos) => &source[pos + marker.len()..],
        None => source,
    };

    let file_marker = format!(" at {} line ", file_name);
    let err_line: Option<u32> = err.rfind(&file_marker).and_then(|pos| {
        let rest = &err[pos + file_marker.len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });

    // Scan user source for `<PHASE> { ... }` block (start_line, closing_brace_line) pairs.
    let bytes = user_src.as_bytes();
    let mut blocks: Vec<(u32, u32)> = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            in_comment = false;
            i += 1;
            continue;
        }
        if in_comment {
            i += 1;
            continue;
        }
        if in_sq {
            if b == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                }
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' && (i == 0 || bytes[i - 1] != b'$') {
            in_comment = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(phase_kw) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut k = i + phase_kw.len();
            let mut l = line;
            let next_ok = k < bytes.len()
                && !(bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_');
            if prev_ok && next_ok {
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    if bytes[k] == b'\n' {
                        l += 1;
                    }
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'{' {
                    let start_line = line;
                    let mut depth = 1u32;
                    k += 1;
                    let mut b_sq = false;
                    let mut b_dq = false;
                    let mut b_cmt = false;
                    while k < bytes.len() && depth > 0 {
                        let cb = bytes[k];
                        if cb == b'\n' {
                            l += 1;
                            b_cmt = false;
                            k += 1;
                            continue;
                        }
                        if b_cmt {
                            k += 1;
                            continue;
                        }
                        if b_sq {
                            if cb == b'\\' && k + 1 < bytes.len() {
                                if bytes[k + 1] == b'\n' {
                                    l += 1;
                                }
                                k += 2;
                                continue;
                            }
                            if cb == b'\'' {
                                b_sq = false;
                            }
                            k += 1;
                            continue;
                        }
                        if b_dq {
                            if cb == b'\\' && k + 1 < bytes.len() {
                                if bytes[k + 1] == b'\n' {
                                    l += 1;
                                }
                                k += 2;
                                continue;
                            }
                            if cb == b'"' {
                                b_dq = false;
                            }
                            k += 1;
                            continue;
                        }
                        if cb == b'#' && bytes[k - 1] != b'$' {
                            b_cmt = true;
                        } else if cb == b'\'' {
                            b_sq = true;
                        } else if cb == b'"' {
                            b_dq = true;
                        } else if cb == b'{' {
                            depth += 1;
                        } else if cb == b'}' {
                            depth -= 1;
                        }
                        k += 1;
                    }
                    blocks.push((start_line, l));
                    i = k;
                    line = l;
                    continue;
                }
            }
        }
        i += 1;
    }

    if let Some(el) = err_line {
        if let Some(&(_, end_l)) = blocks.iter().find(|&&(s, e)| s <= el && el <= e) {
            return Some(end_l);
        }
        if phase_kw == b"BEGIN" {
            if let Some(src_line) = source.lines().nth(el.saturating_sub(1) as usize) {
                let trimmed = src_line.trim_start();
                if trimmed.starts_with("use ")
                    || trimmed.starts_with("use\t")
                    || trimmed.starts_with("no ")
                    || trimmed.starts_with("no\t")
                {
                    return Some(el);
                }
            }
            return None;
        }
        return Some(el);
    }
    blocks.first().map(|&(_, end_l)| end_l)
}

#[cold]
#[inline(never)]
fn format_run_error_with_vm(vm: &mut Vm, source: &str, err: &str, file_name: &str) -> String {
    if is_already_flushed_phase_err(err) {
        return String::new();
    }
    let mut out = format_run_error(err, file_name);
    let already_has_footer = out.contains("aborted due to compilation errors.")
        || out.contains("has too many errors.")
        || out.contains("Compilation failed in require")
        || out.contains("BEGIN failed--compilation aborted")
        || out.contains("UNITCHECK failed--compilation aborted")
        || out.contains("CHECK failed--call queue aborted")
        || out.contains("INIT failed--call queue aborted")
        || out.contains("Malformed UTF-8 character (fatal)")
        || is_compile_time_croak_no_footer(&out);
    if already_has_footer {
        return out;
    }
    if !vm.global_phase.is_empty() {
        match vm.global_phase.as_str() {
            "START" => {
                if vm.failed_in_begin {
                    if let Some(line) = find_phase_abort_line(source, &out, file_name, b"BEGIN") {
                        out.push_str(&format!(
                            "BEGIN failed--compilation aborted at {} line {}.\n",
                            file_name, line
                        ));
                    } else {
                        out.push_str("BEGIN failed--compilation aborted.\n");
                    }
                } else if out.contains("Can't locate ") {
                    if let Some(line) = find_phase_abort_line(source, &out, file_name, b"BEGIN") {
                        out.push_str(&format!(
                            "BEGIN failed--compilation aborted at {} line {}.\n",
                            file_name, line
                        ));
                    } else {
                        out.push_str("BEGIN failed--compilation aborted.\n");
                    }
                }
            }
            "UNITCHECK" => {
                if let Some(line) = find_phase_abort_line(source, &out, file_name, b"UNITCHECK") {
                    out.push_str(&format!(
                        "UNITCHECK failed--compilation aborted at {} line {}.\n",
                        file_name, line
                    ));
                } else {
                    out.push_str("UNITCHECK failed--compilation aborted.\n");
                }
            }
            "CHECK" => {
                out.push_str("CHECK failed--call queue aborted.\n");
            }
            "INIT" => {
                out.push_str("INIT failed--call queue aborted.\n");
            }
            _ => {}
        }
    }
    out
}

#[cold]
#[inline(never)]
fn stderr_is_closed(vm: &Vm) -> bool {
    let Some(io_id) = vm.get_std_io(SymId::STDERR) else {
        return true;
    };
    matches!(
        vm.heap.get(io_id),
        Some(crate::gc::HeapObj::Io(io)) if matches!(io.inner, crate::gc::IoInner::Closed)
    )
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
    let cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.contains("is on the #! line, it must also be used on the command line") {
                255
            } else {
                2
            };
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: code,
                ..Default::default()
            };
        }
    };
    execute_captured_with_config(cfg, stdin, max_output_bytes)
}

/// Executes `perlrs` fully in-memory under mandatory pure-compute sandbox constraints
/// (`DenyAllSysOps`, [`sandboxed_resource_budget()`], [`SANDBOXED_MAX_HEAP_BYTES`],
/// JIT disabled, taint mode enabled, and zero host `PERL5OPT`/`PERL5LIB`/`PERLLIB`
/// environment parsing). Used by `wasm_run` and untrusted embedded execution.
#[cold]
#[inline(never)]
pub fn execute_captured_sandboxed(
    args: &[String],
    stdin: &[u8],
    max_output_bytes: Option<usize>,
) -> CapturedRun {
    let mut cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.contains("is on the #! line, it must also be used on the command line") {
                255
            } else {
                2
            };
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: code,
                ..Default::default()
            };
        }
    };
    let sb = sandboxed_resource_budget();
    cfg.sysops = Arc::new(DenyAllSysOps);
    cfg.budget = ResourceBudget {
        max_steps: cfg.budget.max_steps.min(sb.max_steps),
        max_str_bytes: cfg.budget.max_str_bytes.min(sb.max_str_bytes),
        max_arr_len: cfg.budget.max_arr_len.min(sb.max_arr_len),
        max_depth: cfg.budget.max_depth.min(sb.max_depth),
        max_threads: 0,
        max_output_bytes: cfg.budget.max_output_bytes.min(sb.max_output_bytes),
    };
    cfg.max_heap_bytes = if cfg.max_heap_bytes == 0 {
        SANDBOXED_MAX_HEAP_BYTES
    } else {
        cfg.max_heap_bytes.min(SANDBOXED_MAX_HEAP_BYTES)
    };
    cfg.disable_jit = true;
    cfg.hardened = true;
    cfg.sandboxed = true;
    if cfg.taint_mode <= 0 {
        cfg.taint_mode = 1;
    }
    cfg.env_inc_dirs.clear();
    execute_captured_with_config(cfg, stdin, max_output_bytes)
}

/// Executes a pre-built [`RunConfig`] (such as [`RunConfig::hardened()`],
/// [`RunConfig::sandboxed()`], or [`RunConfig::restricted()`]) fully in-memory.
#[cold]
#[inline(never)]
pub fn execute(cfg: RunConfig, stdin: &[u8]) -> CapturedRun {
    execute_captured_with_config(cfg, stdin, None)
}

/// Executes a pre-built [`RunConfig`] fully in-memory with an optional output byte cap.
#[cold]
#[inline(never)]
pub fn execute_captured_with_config(
    mut cfg: RunConfig,
    stdin: &[u8],
    max_output_bytes: Option<usize>,
) -> CapturedRun {
    stdlib::ensure_hooks();
    if cfg.taint_mode <= 0 && detect_setuid_setgid_taint() {
        cfg.taint_mode = 1;
        cfg.env_inc_dirs.clear();
    }

    if cfg.show_help {
        return CapturedRun {
            stdout: format_help_output(),
            exit_code: 0,
            ..Default::default()
        };
    }
    if cfg.show_version {
        return CapturedRun {
            stdout: format_version_short(),
            exit_code: 0,
            ..Default::default()
        };
    }
    if cfg.show_version_long {
        return CapturedRun {
            stdout: format_version_long(&cfg, max_output_bytes),
            exit_code: 0,
            ..Default::default()
        };
    }

    let (source, file_name) = match cfg.build_source_with_stdin(Some(stdin)) {
        Ok(pair) => pair,
        Err(e) => {
            let code = if e.contains("is on the #! line, it must also be used on the command line") {
                255
            } else {
                2
            };
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: code,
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
        let mut compiler = Compiler::new(&mut interner, &file_name);
        if cfg.debugger.is_some() {
            compiler.emit_debug_lines = true;
        }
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
        let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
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
                    stderr.push_str(&format_check_error_with_vm(&mut vm, &source, &e, &file_name));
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

    let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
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
                if !stderr_is_closed(&vm) && !is_already_flushed_phase_err(&e) {
                    stderr.push_str(&format_run_error_with_vm(&mut vm, &source, &e, &file_name));
                }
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

#[cold]
#[inline(never)]
fn cli_eprintln_err_cold(e: &str) -> i32 {
    eprintln!("{}", e);
    if e.contains("is on the #! line, it must also be used on the command line") {
        255
    } else {
        2
    }
}

#[cold]
#[inline(never)]
fn cli_show_info_cold(cfg: &RunConfig) -> i32 {
    if cfg.show_help {
        print!("{}", format_help_output());
    } else if cfg.show_version {
        print!("{}", format_version_short());
    } else {
        print!("{}", format_version_long(cfg, None));
    }
    0
}

#[inline(never)]
fn cli_flush_stdio_cold(vm: &mut Vm) {
    vm.heap.flush_all_io();
    crate::platform::os_flush_stdio();
}

pub fn execute_cli(args: &[String]) -> i32 {
    stdlib::ensure_hooks();
    let mut cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => return cli_eprintln_err_cold(&e),
    };

    if let Err(e) = apply_env_to_config(&mut cfg) {
        return cli_eprintln_err_cold(&e);
    }

    if cfg.show_help || cfg.show_version || cfg.show_version_long {
        return cli_show_info_cold(&cfg);
    }

    if cfg.eval_exprs.is_empty()
        && cfg.script_path.is_none()
        && !cfg.preload_mods.is_empty()
        && !cfg.disasm
    {
        return execute_cli_stdin_with_preloads_cold(&mut cfg);
    }

    let (source, file_name) = match cfg.build_source() {
        Ok(pair) => pair,
        Err(e) => return cli_eprintln_err_cold(&e),
    };

    if cfg.disasm {
        return execute_cli_disasm(&source, &file_name, cfg.debugger.is_some());
    }

    if cfg.check_only {
        return execute_cli_check_only(&cfg, &source, &file_name);
    }

    let can_precompile = cfg.preload_mods.is_empty()
        && cfg.debugger.is_none()
        && !cfg.source_is_raw_latin1
        && !crate::vm::source_needs_compile_time_host(&source);
    let (mut vm, res, is_precompile_err) = if can_precompile {
        // Parse & compile before allocating Vm/Heap so transient lexer/AST/compiler
        // buffers are freed and reused by Vm::new() instead of stacking peak RSS.
        let mut interner = Interner::new();
        let precompiled = match Parser::parse_source_partial(&source) {
            Ok(prog) => {
                let mut compiler = Compiler::new(&mut interner, &file_name);
                if cfg.debugger.is_some() {
                    compiler.emit_debug_lines = true;
                }
                if cfg.enable_features {
                    compiler.set_initial_pragmas(true, false, false);
                }
                match compiler.compile_program_with_warnings(&prog, SymId::MAIN, cfg.warnings) {
                    Ok(c) => Some(Ok(c)),
                    Err(e) => Some(Err(e)),
                }
            }
            Err(_) => None,
        };
        let mut vm = Vm::new_with_sysops(interner, cfg.sysops.clone(), cfg.taint_mode);
        vm.skip_exit_gc = !cfg.gc_stats;
        vm.set_program_name(&file_name);
        vm.inplace_ext = cfg.inplace_ext.clone();
        if let Err(e) = apply_config_to_vm(&mut vm, &cfg) {
            return cli_eprintln_err_cold(&e);
        }
        let (res, is_ce) = match precompiled {
            Some(Ok(compiled)) => (vm.run_compiled_source(compiled, &source, &file_name), false),
            Some(Err(e)) => (Err(e), true),
            None => (vm.run_source(&source, &file_name), false),
        };
        (vm, res, is_ce)
    } else {
        match execute_cli_non_precompile_cold(&cfg, &source, &file_name) {
            Ok((vm, res)) => (vm, res, false),
            Err(code) => return code,
        }
    };
    if cfg.gc_stats {
        print_cli_gc_stats_cold(&vm);
    }
    let code = match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => handle_cli_run_error_cold(&mut vm, &source, &e, &file_name, is_precompile_err),
    };
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    if vm.rust_stdio_dirty {
        cli_flush_stdio_cold(&mut vm);
    }
    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
    cli_flush_stdio_cold(&mut vm);
    // Process is about to exit immediately via `std::process::exit(code)` in `main.rs`;
    // skip tearing down heap/interner allocations after END + DESTROY + IO flush completed.
    std::mem::forget(vm);
    code
}

#[cold]
#[inline(never)]
fn execute_cli_non_precompile_cold(
    cfg: &RunConfig,
    source: &str,
    file_name: &str,
) -> Result<(Vm, crate::vm::VmResult<crate::value::Value>), i32> {
    let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
    vm.skip_exit_gc = !cfg.gc_stats;
    vm.set_program_name(file_name);
    vm.inplace_ext = cfg.inplace_ext.clone();
    if let Err(e) = apply_config_to_vm(&mut vm, cfg) {
        eprintln!("{}", e);
        return Err(2);
    }
    let res = vm.run_source(source, file_name);
    Ok((vm, res))
}

#[cold]
#[inline(never)]
fn print_cli_gc_stats_cold(vm: &Vm) {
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

#[cold]
#[inline(never)]
fn handle_cli_run_error_cold(
    vm: &mut Vm,
    source: &str,
    e: &str,
    file_name: &str,
    is_precompile_err: bool,
) -> i32 {
    if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
        code_str.parse().unwrap_or(0)
    } else {
        if !stderr_is_closed(vm) && !is_already_flushed_phase_err(e) {
            let mut formatted = format_run_error_with_vm(vm, source, e, file_name);
            if is_precompile_err
                && !formatted.is_empty()
                && !formatted.contains("aborted due to compilation errors.")
                && !is_compile_time_croak_no_footer(&formatted)
                && !formatted.contains("BEGIN failed--compilation aborted")
                && !formatted.contains("UNITCHECK failed--compilation aborted")
                && !formatted.contains("Compilation failed in require")
            {
                formatted.push_str(&format!(
                    "Execution of {} aborted due to compilation errors.\n",
                    file_name
                ));
            }
            eprint!("{}", formatted);
        }
        vm.requested_exit.unwrap_or_else(|| vm.die_exit_code())
    }
}

#[cold]
#[inline(never)]
fn strip_dot_from_inc_cold(vm: &mut Vm) {
    let inc_id = vm.get_global_array(SymId::MAIN, SymId::INC);
    let cur_items: Vec<crate::value::Value> = match vm.heap.get(inc_id) {
        Some(crate::gc::HeapObj::Array(a)) => a.clone(),
        _ => return,
    };
    let mut keep_vals: Vec<crate::value::Value> = Vec::with_capacity(cur_items.len());
    let mut drop_vals: Vec<crate::value::Value> = Vec::new();
    for v in cur_items {
        if v.to_perl_string(&vm.heap, &vm.interner) == "." {
            drop_vals.push(v);
        } else {
            keep_vals.push(v);
        }
    }
    if !drop_vals.is_empty() {
        if let Some(crate::gc::HeapObj::Array(a)) = vm.heap.get_mut(inc_id) {
            *a = keep_vals;
        }
        for v in drop_vals {
            if v.is_heap() {
                vm.heap.release(v);
            }
        }
    }
}

#[cold]
#[inline(never)]
fn apply_taint_startup_cold(vm: &mut Vm, taint_mode: i8, switch_syms: &[SymId]) {
    let taint_sym = vm.interner.intern("^TAINT");
    vm.set_global_scalar(
        SymId::MAIN,
        taint_sym,
        crate::value::Value::from_i48_unchecked(taint_mode as i64),
    );
    // Ensure `$^X` (`SymId::EXEC_NAME`) is materialized and marked loaded before
    // `seed_taint_env_if_needed()` so `ensure_global_scalar_cell()` never overwrites
    // it with an untainted string on first access.
    vm.exec_name_loaded = true;
    if !vm.get_global_scalar(SymId::MAIN, SymId::EXEC_NAME).is_defined(&vm.heap) {
        let exe = vm
            .sysops
            .current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_owned()))
            .unwrap_or_else(|| "perlrs".to_owned());
        let xv = vm.alloc_tainted_str_always(exe);
        vm.set_global_scalar(SymId::MAIN, SymId::EXEC_NAME, xv);
        vm.heap.release(xv);
    }
    vm.seed_taint_env_if_needed();
    for &sym in switch_syms {
        let cur = vm.get_global_scalar(SymId::MAIN, sym);
        if cur.is_defined(&vm.heap) {
            let tv = vm.taint_value(cur);
            vm.set_global_scalar(SymId::MAIN, sym, tv);
            if tv.is_heap() {
                vm.heap.release(tv);
            }
        }
    }
}

#[cold]
#[inline(never)]
fn execute_cli_stdin_with_preloads_cold(cfg: &mut RunConfig) -> i32 {
    let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
    vm.skip_exit_gc = !cfg.gc_stats;
    vm.set_program_name("-");
    vm.inplace_ext = cfg.inplace_ext.clone();
    if let Err(e) = apply_config_to_vm(&mut vm, cfg) {
        eprintln!("{}", e);
        return 2;
    }

    let mut pre = String::new();
    for pm in &cfg.preload_mods {
        emit_preload_mod(&mut pre, pm);
    }
    let pre_res = if cfg.check_only {
        vm.check_syntax(&pre, "-", cfg.warnings).map(|()| crate::value::Value::UNDEF)
    } else {
        vm.run_source(&pre, "-")
    };
    if let Err(e) = pre_res {
        let code = if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
            code_str.parse().unwrap_or(0)
        } else {
            if !stderr_is_closed(&vm) && !is_already_flushed_phase_err(&e) {
                let formatted = if cfg.check_only {
                    format_check_error_with_vm(&mut vm, &pre, &e, "-")
                } else {
                    format_run_error_with_vm(&mut vm, &pre, &e, "-")
                };
                eprint!("{}", formatted);
            }
            if cfg.check_only {
                255
            } else {
                vm.requested_exit.unwrap_or_else(|| vm.die_exit_code())
            }
        };
        vm.heap.flush_all_io();
        crate::platform::os_flush_stdio();
        std::mem::forget(vm);
        return code;
    }
    if let Some(code) = vm.requested_exit {
        vm.heap.flush_all_io();
        crate::platform::os_flush_stdio();
        std::mem::forget(vm);
        return code;
    }

    // Keep only lexical pragmas in `preload_mods` so non-pragma modules aren't imported twice.
    cfg.preload_mods.retain(|pm| {
        matches!(
            pm.mod_name.as_str(),
            "strict" | "warnings" | "utf8" | "integer" | "feature" | "mro" | "bytes" | "re"
        )
    });

    let (source, file_name) = match cfg.build_source() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", e);
            vm.heap.flush_all_io();
            crate::platform::os_flush_stdio();
            std::mem::forget(vm);
            return 2;
        }
    };

    if cfg.check_only {
        let code = match vm.check_syntax(&source, &file_name, cfg.warnings) {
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
                    eprint!("{}", format_check_error_with_vm(&mut vm, &source, &e, &file_name));
                    255
                }
            }
        };
        vm.heap.flush_all_io();
        crate::platform::os_flush_stdio();
        std::mem::forget(vm);
        return code;
    }

    let res = vm.run_source(&source, &file_name);
    let code = match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                code_str.parse().unwrap_or(0)
            } else {
                if !stderr_is_closed(&vm) && !is_already_flushed_phase_err(&e) {
                    eprint!("{}", format_run_error_with_vm(&mut vm, &source, &e, &file_name));
                }
                vm.requested_exit.unwrap_or_else(|| vm.die_exit_code())
            }
        }
    };
    vm.heap.flush_all_io();
    crate::platform::os_flush_stdio();
    std::mem::forget(vm);
    code
}

#[cold]
#[inline(never)]
fn execute_cli_disasm(source: &str, file_name: &str, emit_debug_lines: bool) -> i32 {
    let prog = match Parser::parse_source(source) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let mut interner = Interner::new();
    let mut compiler = Compiler::new(&mut interner, file_name);
    if emit_debug_lines {
        compiler.emit_debug_lines = true;
    }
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
    let mut vm = Vm::new_with_sysops(Interner::new(), cfg.sysops.clone(), cfg.taint_mode);
    vm.set_program_name(file_name);
    vm.inplace_ext = cfg.inplace_ext.clone();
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
                eprint!("{}", format_check_error_with_vm(&mut vm, source, &e, file_name));
                255
            }
        }
    }
}

#[cold]
#[inline(never)]
fn apply_debug_flags(vm: &mut Vm, cfg: &RunConfig) {
    if cfg.debug_switch_seen && (cfg.debug_flags == 0 || (cfg.debug_flags & !512) != 0) {
        const MSG: &[u8] = b"Recompile perl with -DDEBUGGING to use -D switch\n";
        if let Some(buf) = vm.capture_stderr.as_mut() {
            buf.extend_from_slice(MSG);
        } else {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), MSG);
        }
    }
    if cfg.debug_flags != 0 {
        let d_sym = vm.interner.intern("^D");
        vm.set_global_scalar(
            SymId::MAIN,
            d_sym,
            crate::value::Value::from_i48_unchecked(cfg.debug_flags as i64),
        );
        if (cfg.debug_flags & 512) != 0 {
            vm.re_debug = true;
            let re_pkg = vm.interner.intern("re");
            let dbg_sym = vm.interner.intern("_DEBUG");
            vm.set_global_scalar(
                re_pkg,
                dbg_sym,
                crate::value::Value::from_i48_unchecked(1),
            );
        }
    }
}

#[cold]
#[inline(never)]
fn parse_debug_switch(rest: &str) -> u32 {
    if rest.is_empty() {
        return 0;
    }
    let bytes = rest.as_bytes();
    if bytes[0].is_ascii_digit() {
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).unwrap_or(0);
        }
        if rest.len() > 1 && bytes[0] == b'0' {
            return u32::from_str_radix(&rest[1..], 8).unwrap_or(0);
        }
        return rest.parse::<u32>().unwrap_or(0);
    }
    let mut mask: u32 = 0;
    for ch in rest.chars() {
        mask |= match ch {
            'p' => 1,
            's' => 2,
            'l' => 4,
            't' => 8,
            'o' => 16,
            'c' => 32,
            'P' => 64,
            'm' => 128,
            'f' => 256,
            'r' => 512,
            'x' => 1024,
            'u' => 2048,
            'U' => 4096,
            'H' => 8192,
            'X' => 16384,
            'D' => 32768,
            'S' => 65536,
            'T' => 131072,
            'R' => 262144,
            'J' => 524288,
            'v' => 1048576,
            'C' => 2097152,
            'A' => 4194304,
            'q' => 8388608,
            'M' => 16777216,
            'B' => 33554432,
            'L' => 67108864,
            'i' => 134217728,
            'y' => 268435456,
            'h' => 536870912,
            _ => 0,
        };
    }
    mask
}

#[cold]
#[inline(never)]
fn parse_unicode_switch(rest: &str) -> Result<u32, String> {
    if rest.is_empty() {
        return Ok(95); // I|O|E|i|o|L (classic Perl 5 bare `-C` / `PERL_UNICODE=""`)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perl5opt_rejects_disallowed_switches_and_tail_injection() {
        let disallowed = [
            "-e 1",
            "-E 1",
            "-we1",
            "-Mstrict -e 1",
            "-Mstrict -E 1",
            "-I/tmp -e 1",
            "-M -e1",
            "-m -e1",
            "-I -e1",
            "-wM -e1",
            "-wI -e1",
            "-Mstrict;system(1)",
            "-mstrict;system(1)",
            "-d:Foo;system(1)",
            "-dt:Foo;system(1)",
            "-d:-Foo;system(1)",
            "-d:",
            "-d:-",
            "-de1",
            "-dte1",
            "-C -e 1",
            "-Ce1",
            "-D -e 1",
            "-- -e 1",
            "--disasm",
            "--gc-stats",
            "-w -T",
            "-n",
            "-p",
            "-i.bak",
            "-Mstrict\0-e1",
            "foo",
            "-",
        ];
        for opt in disallowed {
            let mut cfg = RunConfig::default();
            let res = apply_perl5opt_str(&mut cfg, opt);
            assert!(
                res.is_err(),
                "PERL5OPT={opt:?} MUST be rejected, got Ok({cfg:?})"
            );
        }
    }

    #[test]
    fn perl5opt_accepts_valid_switches_and_leading_taint() {
        let valid = [
            "-w",
            "-W",
            "-X",
            "-t",
            "-w -Mstrict",
            "-Mstrict -w",
            "-MExporter -MExporter",
            "-Mstrict -Mwarnings",
            "-I. -MtmpOooof",
            "-I./ -MtmpOooof",
            "-w -w",
            "-Mstrict=refs",
            "-m-strict",
            "-d:switchd_empty",
            "-dt:switchd=a,42",
            "-d:-switchd=a,42",
            "-CS",
            "-C7",
            "-D",
        ];
        for opt in valid {
            let mut cfg = RunConfig::default();
            let res = apply_perl5opt_str(&mut cfg, opt);
            assert!(res.is_ok(), "PERL5OPT={opt:?} should succeed, got {res:?}");
        }

        // Leading -T enables taint and ignores all subsequent switches (including -e)
        for opt in ["-T", "-Tw", "-T -w", "-T -e 1"] {
            let mut cfg = RunConfig::default();
            apply_perl5opt_str(&mut cfg, opt).expect("leading -T should succeed");
            assert_eq!(cfg.taint_mode, 1, "PERL5OPT={opt:?} should set taint_mode=1");
            assert!(cfg.eval_exprs.is_empty());
            assert!(!cfg.warnings);
        }
    }

    #[test]
    fn debugger_dt_sets_perl5db_threaded_and_perl5db_runs_top_level() {
        let args: Vec<String> = vec![
            "-dt:switchd_empty".to_owned(),
            "-e".to_owned(),
            "print $ENV{PERL5DB_THREADED}".to_owned(),
        ];
        let cfg = RunConfig::parse(&args).expect("parse -dt:switchd_empty");
        assert!(cfg.debugger_threaded);
        assert!(matches!(
            cfg.debugger,
            Some(DebuggerSpec::Module { ref mod_name, negated: false, .. }) if mod_name == "Devel::switchd_empty"
        ));

        let mut cfg_db = RunConfig::parse(&[
            "-ld".to_owned(),
            "-e".to_owned(),
            "warn".to_owned(),
        ])
        .expect("parse -ld");
        cfg_db.perl5db_code = Some("sub DB::DB{}\nwarn".to_owned());
        let (src, file_name) = cfg_db.build_source().expect("build_source");
        assert!(src.contains("#line 1 \"(PERL5DB)\"\nsub DB::DB{}\nwarn\n;\n"));
        assert!(src.contains("#line 1 \"-e\"\nwarn"));
        let mut vm = Vm::new();
        vm.set_program_name(&file_name);
        vm.capture_stderr = Some(Vec::new());
        apply_config_to_vm(&mut vm, &cfg_db).expect("apply_config_to_vm");
        vm.run_source(&src, &file_name).expect("run PERL5DB");
        let stderr = String::from_utf8_lossy(&vm.capture_stderr.take().unwrap_or_default())
            .into_owned();
        assert_eq!(
            stderr,
            "Warning: something's wrong.\nWarning: something's wrong at -e line 1.\n"
        );
    }

    #[test]
    fn begin_check_init_failure_footers_and_debugger_nodb_and_env_shebang() {
        // 1. Single-line BEGIN die
        let r1 = execute_captured(&["-e".to_owned(), "BEGIN { die \"phooey\\n\" }".to_owned()], b"", Some(4096));
        assert_ne!(r1.exit_code, 0);
        assert_eq!(
            r1.stderr,
            "phooey\nBEGIN failed--compilation aborted at -e line 1.\n"
        );

        // 2. Multi-line BEGIN die reports closing brace line
        let multi_begin = "BEGIN {\n  $| = 1;\n  $SIG{__WARN__} = sub {\n    eval { print $_[0] };\n    die \"bar\\n\";\n  };\n  warn \"foo\\n\";\n}\n";
        let r2 = execute_captured(&[], multi_begin.as_bytes(), Some(4096));
        assert_ne!(r2.exit_code, 0);
        assert_eq!(
            r2.stderr,
            "bar\nBEGIN failed--compilation aborted at - line 8.\n"
        );

        // 3. CHECK and INIT failure footers
        let r3 = execute_captured(&["-e".to_owned(), "CHECK { die \"c\\n\" }".to_owned()], b"", Some(4096));
        assert_eq!(r3.stderr, "c\nCHECK failed--call queue aborted.\n");
        let r4 = execute_captured(&["-e".to_owned(), "INIT { die \"i\\n\" }".to_owned()], b"", Some(4096));
        assert_eq!(r4.stderr, "i\nINIT failed--call queue aborted.\n");

        // 4. Debugger dies when DB::DB is not defined and $^P & 0x02 is set
        let mut cfg_nodb = RunConfig::parse(&["-d".to_owned(), "-e".to_owned(), "1".to_owned()]).expect("parse -d");
        cfg_nodb.perl5db_code = Some("*DB::DB = sub {} if 0;".to_owned());
        let (src, fname) = cfg_nodb.build_source().expect("build_source");
        let mut vm = Vm::new();
        vm.set_program_name(&fname);
        apply_config_to_vm(&mut vm, &cfg_nodb).expect("apply_config_to_vm");
        let err = vm.run_source(&src, &fname).expect_err("expected No DB::DB error");
        assert!(
            err.starts_with("No DB::DB routine defined at -e line 1."),
            "unexpected err: {err:?}"
        );

        // 5. #!/usr/bin/env perl -w parses shebang switches, while #!/bin/sh -e is ignored
        let r5 = execute_captured(&[], b"#!/usr/bin/env perl -w\nprint $^W\n", Some(4096));
        assert_eq!(r5.exit_code, 0, "stderr={:?}", r5.stderr);
        assert_eq!(r5.stdout, "1");
        let r6 = execute_captured(&[], b"#!/bin/sh -e\nprint $^W\n", Some(4096));
        assert_eq!(r6.exit_code, 0, "stderr={:?}", r6.stderr);
        assert_eq!(r6.stdout, "0");
    }

    #[test]
    fn format_run_error_appends_execution_aborted_for_top_level_strict() {
        let err = "Global symbol \"$x\" requires explicit package name (did you forget to declare \"my $x\"?) at -e line 1.\n";
        assert_eq!(
            format_run_error(err, "-e"),
            "Global symbol \"$x\" requires explicit package name (did you forget to declare \"my $x\"?) at -e line 1.\nExecution of -e aborted due to compilation errors.\n"
        );
        // Module compile errors must not get top-level -e footer
        let mod_err = "Global symbol \"$x\" requires explicit package name (did you forget to declare \"my $x\"?) at run/flib/broken.pm line 6.\n";
        assert_eq!(format_run_error(mod_err, "-e"), mod_err);
    }

    #[test]
    fn debug_flag_dr_sets_caret_d_and_re_debug() {
        let run = execute_captured(
            &[
                "-Dr".to_owned(),
                "-e".to_owned(),
                "print qq($re::_DEBUG:$^D)".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(run.exit_code, 0);
        assert_eq!(run.stderr, "");
        assert_eq!(run.stdout, "1:512");

        let run_num = execute_captured(
            &[
                "-D512".to_owned(),
                "-e".to_owned(),
                "print qq($re::_DEBUG:$^D)".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(run_num.exit_code, 0);
        assert_eq!(run_num.stdout, "1:512");

        let mut cfg = RunConfig::default();
        apply_perl5opt_str(&mut cfg, "-Dr").expect("PERL5OPT=-Dr should parse");
        assert_eq!(cfg.debug_flags, 512);

        let run_dt = execute_captured(
            &["-Dt".to_owned(), "-e".to_owned(), "1".to_owned()],
            b"",
            Some(4096),
        );
        assert_eq!(run_dt.exit_code, 0);
        assert_eq!(
            run_dt.stderr,
            "Recompile perl with -DDEBUGGING to use -D switch\n"
        );
    }

    #[test]
    fn stdlib_re_lazy_inc_is_regexp_and_config_exe_path() {
        let re_run = execute_captured(
            &[
                "-e".to_owned(),
                "my $d = defined &re::is_regexp ? 1 : 0; \
                 my $before = exists $INC{'re.pm'} ? 1 : 0; \
                 require re; \
                 my $after = exists $INC{'re.pm'} ? 1 : 0; \
                 my $x = qr/x/; my $y = $$x; my $z = \\$y; my $w = \\$x; \
                 print join(',', $d, $before, $after, \
                     re::is_regexp($z) ? 1 : 0, re::is_regexp($w) ? 1 : 0);"
                    .to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(re_run.exit_code, 0, "stderr={:?}", re_run.stderr);
        assert_eq!(re_run.stdout, "1,0,1,1,0");

        #[cfg(target_os = "macos")]
        {
            let v_run = execute_captured(&["-V:usensgetexecutablepath".to_owned()], b"", Some(4096));
            assert_eq!(v_run.exit_code, 0);
            assert_eq!(v_run.stdout, "usensgetexecutablepath='define';\n");
        }
        #[cfg(target_os = "linux")]
        {
            let v_run = execute_captured(&["-V:d_procselfexe".to_owned()], b"", Some(4096));
            assert_eq!(v_run.exit_code, 0);
            assert_eq!(v_run.stdout, "d_procselfexe='define';\n");
        }
    }

    #[test]
    fn eskimo_greeting_and_data_section_in_loop_switches() {
        let cases: &[(&[&str], &str, &[u8], &str)] = &[
            (&["-pe"], "}{ print \"ok\"", b"a\nb\n", "ok"),
            (&["-wlp", "-e"], "}{$_=$.", b"a\nb\nc\n", "3\n"),
            (&["-wlp", "-e"], "}$_=$.;{", b"a\nb\nc\n", "3\n"),
            (&["-wlp", "-e"], "}{$_=$.}{", b"a\nb\nc\n", "3\n"),
            (&["-wln", "-e"], "}for($.){print", b"a\nb\nc\n", "3\n"),
            (&["-wln", "-e"], "}{print$.", b"a\nb\nc\n", "3\n"),
            (&["-wln", "-e"], "}print$.;{", b"a\nb\nc\n", "3\n"),
            (&["-p", "-e"], "__END__\nignored", b"hi\n", "hi\n"),
        ];
        for (flags, code, input, expected) in cases {
            let mut args: Vec<String> = flags.iter().map(|s| (*s).to_owned()).collect();
            args.push((*code).to_owned());
            let run = execute_captured(&args, input, Some(4096));
            assert_eq!(
                run.exit_code, 0,
                "flags={flags:?} code={code:?} stderr={:?}",
                run.stderr
            );
            assert_eq!(
                run.stdout, *expected,
                "flags={flags:?} code={code:?} stderr={:?}",
                run.stderr
            );
        }
    }

    #[test]
    fn field_sep_quotes_and_switch_vars_hyphens() {
        for flag in ["-F:", "-F/:/", "-F':'", "-F\":\""] {
            let run = execute_captured(
                &[
                    flag.to_owned(),
                    "-ane".to_owned(),
                    "print join('|', @F)".to_owned(),
                ],
                b"a:b",
                Some(4096),
            );
            assert_eq!(run.exit_code, 0, "flag={flag} stderr={:?}", run.stderr);
            assert_eq!(run.stdout, "a|b", "flag={flag}");
        }

        let run = execute_captured(
            &[
                "-s".to_owned(),
                "-e".to_owned(),
                "print qq($foo_bar:$baz)".to_owned(),
                "--".to_owned(),
                "-foo-bar=42".to_owned(),
                "-baz".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(run.exit_code, 0);
        assert_eq!(run.stdout, "42:1");
    }

    #[test]
    fn cli_parity_debugger_env_empty_import_inc_order_unicode_and_search_path() {
        // 1. -d:Mod sets $ENV{PERL5DB} with exact Perl 5 format
        assert_eq!(
            format_perl5db_env("Devel::switchd", false, None),
            "use Devel::switchd"
        );
        assert_eq!(
            format_perl5db_env("Devel::switchd", true, None),
            "no Devel::switchd"
        );
        assert_eq!(
            format_perl5db_env("Devel::switchd", false, Some("a,42")),
            "use Devel::switchd split(/,/,q{a,42});"
        );
        assert_eq!(
            format_perl5db_env("Devel::switchd", true, Some("a,42")),
            "no Devel::switchd split(/,/,q{a,42});"
        );

        // 2. -Mstrict= (empty import list) calls strict->import() rather than strict->import('')
        let run = execute_captured(
            &[
                "-Mstrict=".to_owned(),
                "-e".to_owned(),
                "$x = 1; print 'ok'".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_ne!(run.exit_code, 0, "expected strict error on -Mstrict=");
        assert!(
            run.stderr.contains("requires explicit package name"),
            "stderr={:?}",
            run.stderr
        );

        // 3. PERL5OPT -I unshifts ahead of CLI -I (matching perl.c)
        let mut cfg = RunConfig::parse(&[
            "-Icli1".to_owned(),
            "-Icli2".to_owned(),
            "-e".to_owned(),
            "1".to_owned(),
        ])
        .expect("parse CLI -I");
        apply_perl5opt_str(&mut cfg, "-Iopt1 -Iopt2").expect("apply PERL5OPT -I");
        assert_eq!(cfg.inc_dirs, vec!["opt2", "opt1", "cli1", "cli2"]);

        // 4. Bare -C / PERL_UNICODE="" sets 95 (I|O|E|i|o|L)
        assert_eq!(parse_unicode_switch("").expect("bare -C"), 95);
        assert_eq!(parse_unicode_switch("0").expect("-C0"), 0);

        // 5. -S sets search_path flag
        let cfg_s = RunConfig::parse(&["-S".to_owned(), "foo.pl".to_owned()]).expect("parse -S");
        assert!(cfg_s.search_path);
        assert_eq!(cfg_s.script_path.as_deref(), Some("foo.pl"));
    }

    #[test]
    fn cli_r7_inc_dot_normalization_shebang_inc_order_and_check_begin_footer() {
        // 1. module_inc_key skips version numbers and converts :: and ' to /
        assert_eq!(module_inc_key("5.010"), None);
        assert_eq!(module_inc_key("v5.34.0"), None);
        assert_eq!(module_inc_key("tmpOooof").as_deref(), Some("tmpOooof.pm"));
        assert_eq!(module_inc_key("Foo::Bar").as_deref(), Some("Foo/Bar.pm"));
        assert_eq!(module_inc_key("Foo'Bar").as_deref(), Some("Foo/Bar.pm"));

        // 2. -M preamble normalizes ./Mod.pm -> Mod.pm in %INC
        let mut cfg_m = RunConfig::parse(&[
            "-I.".to_owned(),
            "-MtmpOooof".to_owned(),
            "-e".to_owned(),
            "1".to_owned(),
        ])
        .expect("parse -I. -MtmpOooof");
        let (src, _) = cfg_m.build_source().expect("build_source");
        assert!(
            src.contains("$::INC{'tmpOooof.pm'} = 'tmpOooof.pm' if defined($::INC{'tmpOooof.pm'}) && $::INC{'tmpOooof.pm'} eq './tmpOooof.pm';"),
            "missing %INC dot normalization in preamble: {src}"
        );

        // 3. Shebang -I unshifts ahead of CLI -I (matching perl.c S_incpush)
        let mut cfg_sb = RunConfig::parse(&["-Icli1".to_owned()]).expect("parse CLI -I");
        cfg_sb
            .apply_shebang_switches("#!perl -Isb1 -Isb2", "test.pl")
            .expect("apply shebang -I");
        assert_eq!(cfg_sb.inc_dirs, vec!["sb2", "sb1", "cli1"]);

        // 4. -c with dying BEGIN emits BEGIN failed--compilation aborted
        let r_begin = execute_captured(
            &[
                "-c".to_owned(),
                "-e".to_owned(),
                "BEGIN { die \"boom\\n\" }".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_ne!(r_begin.exit_code, 0);
        assert_eq!(
            r_begin.stderr,
            "boom\nBEGIN failed--compilation aborted at -e line 1.\n"
        );

        // 5. -c with missing module in use emits BEGIN failed--compilation aborted
        let r_use = execute_captured(
            &[
                "-c".to_owned(),
                "-e".to_owned(),
                "use NoSuchCliModR7Test;".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_ne!(r_use.exit_code, 0);
        assert!(
            r_use
                .stderr
                .ends_with("BEGIN failed--compilation aborted at -e line 1.\n"),
            "unexpected -c use stderr: {:?}",
            r_use.stderr
        );

        // 6. -c with syntax error still emits "<file> had compilation errors."
        let r_syn = execute_captured(
            &["-c".to_owned(), "-e".to_owned(), "if (".to_owned()],
            b"",
            Some(4096),
        );
        assert_ne!(r_syn.exit_code, 0);
        assert!(
            r_syn.stderr.ends_with("-e had compilation errors.\n"),
            "unexpected -c syntax stderr: {:?}",
            r_syn.stderr
        );
    }

    #[test]
    fn cli_r8_hash_seed_warnings_all_taint_and_shebang_debugger_order() {
        // 1. PERL_HASH_SEED / PERL_PERTURB_KEYS parsing rules (t/run/runenv.t:210-290)
        let c0 = parse_hash_seed_config(Some("0"), None);
        assert_eq!(c0.seed_hex, "00000000");
        assert_eq!(c0.perturb_mode, 0);
        assert_eq!(c0.mode_name, "NO");

        let c0x0 = parse_hash_seed_config(Some("0x0"), None);
        assert_eq!(c0x0.seed_hex, "00000000");
        assert_eq!(c0x0.perturb_mode, 2);
        assert_eq!(c0x0.mode_name, "DETERMINISTIC");

        let c12 = parse_hash_seed_config(Some("12"), None);
        assert_eq!(c12.seed_hex, "12000000");
        assert_eq!(c12.seed, 0x1200_0000);
        assert_eq!(c12.perturb_mode, 2);

        let c9 = parse_hash_seed_config(Some("123456789"), None);
        assert_eq!(c9.seed_hex, "12345678");
        assert_eq!(c9.seed, 0x1234_5678);

        let cr = parse_hash_seed_config(Some("0"), Some("RANDOM"));
        assert_eq!(cr.perturb_mode, 1);
        assert_eq!(cr.mode_name, "RANDOM");

        // 2. -W keeps runtime warnings enabled even under `local $^W = 0; no warnings;`
        let rw = execute_captured(
            &[
                "-W".to_owned(),
                "-e".to_owned(),
                "local $^W = 0; no warnings; print $x".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(rw.exit_code, 0);
        assert!(
            rw.stderr.contains("Use of uninitialized value"),
            "expected -W to keep runtime warnings enabled, got stderr: {:?}",
            rw.stderr
        );

        // 3. -T seeds taint on %ENV / $^X / $0 at startup
        let cfg_t = RunConfig::parse(&["-T".to_owned(), "-e".to_owned(), "1".to_owned()])
            .expect("parse -T");
        let mut vm_t = Vm::new();
        vm_t.set_program_name("-e");
        apply_config_to_vm(&mut vm_t, &cfg_t).expect("apply -T");
        assert!(vm_t.taint_env_seeded, "expected -T startup to seed taint env");
        let zero_sym = vm_t.interner.intern("0");
        let zval = vm_t.get_global_scalar(SymId::MAIN, zero_sym);
        assert!(
            vm_t.is_value_tainted(zval),
            "expected $0 to be tainted at -T startup"
        );

        // 4. Shebang `#!perl -d:_` runs AFTER CLI `-M` modules, whereas CLI `-d:Mod` runs BEFORE CLI `-M`
        let mut cfg_sb_d = RunConfig::parse(&[
            "-Mless ++$INC{'Devel/_.pm'}".to_owned(),
            "-e".to_owned(),
            "#!perl -d:_\nsub DB::DB{} print 'ok'".to_owned(),
        ])
        .expect("parse CLI -M + shebang -d:_");
        let (src_sb, _) = cfg_sb_d.build_source().expect("build_source");
        let m_pos = src_sb.find("use less").expect("use less");
        let d_pos = src_sb.find("use Devel::_").expect("use Devel::_");
        assert!(
            m_pos < d_pos,
            "CLI -M must run before shebang -d:_, got:\n{src_sb}"
        );

        let mut cfg_cli_d = RunConfig::parse(&[
            "-Mstrict".to_owned(),
            "-d:switchd".to_owned(),
            "-e".to_owned(),
            "1".to_owned(),
        ])
        .expect("parse CLI -M + CLI -d");
        let (src_cli, _) = cfg_cli_d.build_source().expect("build_source");
        let d_pos2 = src_cli.find("use Devel::switchd").expect("use Devel::switchd");
        let m_pos2 = src_cli.find("use strict").expect("use strict");
        assert!(
            d_pos2 < m_pos2,
            "CLI -d must run before CLI -M, got:\n{src_cli}"
        );
    }

    #[test]
    fn unitcheck_phase_footer_and_flushed_phase_err_suppression() {
        let mut vm = Vm::new();
        vm.set_global_phase("UNITCHECK");
        let src = "BEGIN { 1 }\nUNITCHECK {\n  die \"boom\\n\";\n}\n";
        let formatted = format_run_error_with_vm(&mut vm, src, "boom\n", "-e");
        assert_eq!(
            formatted,
            "boom\nUNITCHECK failed--compilation aborted at -e line 4.\n"
        );
        assert_eq!(format_run_error_with_vm(&mut vm, src, "", "-e"), "");
        assert_eq!(
            format_run_error_with_vm(&mut vm, src, "\x00PRINTED", "-e"),
            ""
        );
        assert_eq!(
            format_check_error_with_vm(&mut vm, src, "\x00PRINTED", "-e"),
            ""
        );
    }

    #[test]
    fn dash_e_enables_534_parser_features_and_preserves_line_file() {
        // 1. `-E` enables `fc`, preserves `__LINE__` and `__FILE__`
        let res1 = execute_captured(
            &[
                "-E".to_owned(),
                r#"say fc("STRASSE"), ":", __LINE__, ":", __FILE__"#.to_owned(),
            ],
            b"",
            Some(1_000_000),
        );
        assert_eq!(res1.exit_code, 0, "stderr: {}", res1.stderr);
        assert_eq!(res1.stdout, "strasse:1:-e\n");

        // 2. `-nE` enables `fc` inside implicit loop
        let res2 = execute_captured(
            &["-nE".to_owned(), "chomp; say fc".to_owned()],
            b"HeLLo\nSTRASSE\n",
            Some(1_000_000),
        );
        assert_eq!(res2.exit_code, 0, "stderr: {}", res2.stderr);
        assert_eq!(res2.stdout, "hello\nstrasse\n");

        // 3. `no feature "fc"` disables `fc` even under `-E`
        let res3 = execute_captured(
            &[
                "-E".to_owned(),
                r#"no feature "fc"; sub fc { 99 } say fc()"#.to_owned(),
            ],
            b"",
            Some(1_000_000),
        );
        assert_eq!(res3.exit_code, 0, "stderr: {}", res3.stderr);
        assert_eq!(res3.stdout, "99\n");

        // 4. `-c -E` syntax check passes with `fc`
        let res4 = execute_captured(
            &[
                "-c".to_owned(),
                "-E".to_owned(),
                r#"say fc("A")"#.to_owned(),
            ],
            b"",
            Some(1_000_000),
        );
        assert_eq!(res4.exit_code, 0, "stderr: {}", res4.stderr);
        assert!(res4.stderr.contains("-e syntax OK"), "stderr: {}", res4.stderr);
    }

    #[test]
    fn dash_stdin_decodes_latin1_source_bytes_and_exists_delete_croak_has_no_footer() {
        // 1. Explicit `-` stdin decodes raw Latin-1 / invalid UTF-8 bytes without U+FFFD corruption
        let raw_toke_l1 = b"BEGIN{{};$^H=-1}0\xc3\n";
        let res_dash = execute_captured(&["-".to_owned()], raw_toke_l1, Some(4096));
        assert_ne!(res_dash.exit_code, 0);
        assert_eq!(
            res_dash.stderr,
            "Malformed UTF-8 character: \\xc3\\x0a (unexpected non-continuation byte 0x0a, immediately after start byte 0xc3; need 2 bytes, got 1) at - line 1.\nMalformed UTF-8 character (fatal) at - line 1.\n"
        );

        // 2. Compile-time croaks for `exists` / `delete` omit compilation-errors footer
        assert!(is_compile_time_croak_no_footer(
            "exists argument is not a subroutine name at - line 1.\n"
        ));
        assert!(is_compile_time_croak_no_footer(
            "delete argument is not a HASH or ARRAY element or slice at - line 1.\n"
        ));
        let res_exists = execute_captured(
            &["-e".to_owned(), "exists &foo()".to_owned()],
            b"",
            Some(4096),
        );
        assert_ne!(res_exists.exit_code, 0);
        assert_eq!(
            res_exists.stderr,
            "exists argument is not a subroutine name at -e line 1.\n"
        );
        let res_exists_c = execute_captured(
            &["-c".to_owned(), "-e".to_owned(), "exists &foo()".to_owned()],
            b"",
            Some(4096),
        );
        assert_ne!(res_exists_c.exit_code, 0);
        assert_eq!(
            res_exists_c.stderr,
            "exists argument is not a subroutine name at -e line 1.\n"
        );
    }

    #[test]
    fn r13_taint_omits_dot_from_inc_and_taints_switch_vars() {
        // 1. -T omits default "." from @INC
        let r_t = execute_captured(
            &[
                "-T".to_owned(),
                "-e".to_owned(),
                r#"print join("|", grep { $_ eq "." } @INC)"#.to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(r_t.exit_code, 0, "stderr: {}", r_t.stderr);
        assert_eq!(r_t.stdout, "");

        // 2. -t also omits default "." from @INC
        let r_lt = execute_captured(
            &[
                "-t".to_owned(),
                "-e".to_owned(),
                r#"print join("|", grep { $_ eq "." } @INC)"#.to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(r_lt.exit_code, 0, "stderr: {}", r_lt.stderr);
        assert_eq!(r_lt.stdout, "");

        // 3. Explicit -I. under -T re-adds "." to @INC
        let r_ti = execute_captured(
            &[
                "-T".to_owned(),
                "-I.".to_owned(),
                "-e".to_owned(),
                r#"print join("|", grep { $_ eq "." } @INC)"#.to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(r_ti.exit_code, 0, "stderr: {}", r_ti.stderr);
        assert_eq!(r_ti.stdout, ".");

        // 4. -T -s taints -foo=bar switch variable
        let r_ts = execute_captured(
            &[
                "-T".to_owned(),
                "-s".to_owned(),
                "-e".to_owned(),
                r#"use Scalar::Util qw(tainted); print "$foo:", tainted($foo)"#.to_owned(),
                "--".to_owned(),
                "-foo=bar".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(r_ts.exit_code, 0, "stderr: {}", r_ts.stderr);
        assert_eq!(r_ts.stdout, "bar:1");
    }

    #[test]
    fn format_run_error_rewrites_regex_modifier_filename_and_footer() {
        // 1. File with < 10 unknown regexp modifiers -> rewrites filename and appends abort footer
        let err_few = "Unknown regexp modifier \"/k\" at - line 1, at end of line\n\
                       Unknown regexp modifier \"/h\" at - line 1, at end of line";
        let out_few = format_run_error(err_few, "foo.pl");
        assert_eq!(
            out_few,
            "Unknown regexp modifier \"/k\" at foo.pl line 1, at end of line\n\
             Unknown regexp modifier \"/h\" at foo.pl line 1, at end of line\n\
             Execution of foo.pl aborted due to compilation errors.\n"
        );

        // 2. File with >= 10 errors -> rewrites filename + "has too many errors." with NO abort footer
        let err_many = "Unknown regexp modifier \"/k\" at - line 1, at end of line\n\
                        - has too many errors.";
        let out_many = format_run_error(err_many, "foo.pl");
        assert_eq!(
            out_many,
            "Unknown regexp modifier \"/k\" at foo.pl line 1, at end of line\n\
             foo.pl has too many errors.\n"
        );

        // 3. -e rewrites to -e
        let out_e_few = format_run_error(err_few, "-e");
        assert!(out_e_few.contains("at -e line 1"));
        assert!(out_e_few.ends_with("Execution of -e aborted due to compilation errors.\n"));

        let out_e_many = format_run_error(err_many, "-e");
        assert!(out_e_many.contains("at -e line 1"));
        assert!(out_e_many.ends_with("-e has too many errors.\n"));
        assert!(!out_e_many.contains("aborted due to compilation errors."));

        // 4. (eval N) left untouched
        let err_eval = "Unknown regexp modifier \"/k\" at (eval 1) line 1, at end of line";
        let out_eval = format_run_error(err_eval, "foo.pl");
        assert_eq!(out_eval, format!("{err_eval}\n"));
    }

    #[test]
    fn sec12_setuid_auto_taint_and_actual_hash_name() {
        assert!(!should_auto_enable_taint(1000, 1000, 1000, 1000));
        assert!(should_auto_enable_taint(1000, 0, 1000, 1000));
        assert!(should_auto_enable_taint(1000, 1000, 1000, 0));
        assert!(should_auto_enable_taint(1000, 500, 1000, 500));

        let name = actual_hash_name();
        assert!(!name.is_empty());
        assert!(
            name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "hash name must be valid \\w+ identifier: {name}"
        );
        assert!(name.contains("SEEDED"));
    }

    #[test]
    fn sec12_cli_hardening_and_budget_flags_parse_and_wire_into_vm() {
        let args: Vec<String> = vec![
            "--no-jit",
            "--max-steps",
            "12345",
            "--max-str-bytes=2048",
            "--max-arr-len",
            "64",
            "--max-depth=32",
            "--max-heap-bytes=1048576",
            "-e",
            "1",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = RunConfig::parse(&args).expect("parse budget flags");
        assert!(cfg.disable_jit);
        assert_eq!(cfg.budget.max_steps, 12345);
        assert_eq!(cfg.budget.max_str_bytes, 2048);
        assert_eq!(cfg.budget.max_arr_len, 64);
        assert_eq!(cfg.budget.max_depth, 32);
        assert_eq!(cfg.max_heap_bytes, 1_048_576);

        let mut vm = Vm::new();
        apply_config_to_vm(&mut vm, &cfg).expect("apply_config_to_vm");
        assert!(vm.disable_jit);
        assert_eq!(vm.budget.max_steps, 12345);
        assert_eq!(vm.budget.max_str_bytes, 2048);
        assert_eq!(vm.budget.max_arr_len, 64);
        assert_eq!(vm.budget.max_depth, 32);
        assert_eq!(vm.heap.max_heap_bytes, 1_048_576);

        // Order independence: tighter --max-* before --hardened is preserved
        let tight_before: Vec<String> = vec!["--max-arr-len=32", "--hardened", "-e", "1"]
            .into_iter()
            .map(String::from)
            .collect();
        let cfg_tb = RunConfig::parse(&tight_before).expect("parse tight before hardened");
        assert!(cfg_tb.hardened);
        assert!(cfg_tb.disable_jit);
        assert_eq!(cfg_tb.budget.max_arr_len, 32);
        assert_eq!(cfg_tb.max_heap_bytes, HARDENED_MAX_HEAP_BYTES);

        // Invalid / missing values fail cleanly
        for bad in [
            vec!["--max-steps"],
            vec!["--max-steps=abc"],
            vec!["--max-str-bytes=-5"],
            vec!["--max-arr-len"],
            vec!["--max-depth=notanumber"],
            vec!["--max-heap-bytes"],
        ] {
            let v: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(RunConfig::parse(&v).is_err(), "expected error for {v:?}");
        }

        // Hardening/budget long flags must be rejected in PERL5OPT
        for opt in [
            "--no-jit",
            "--hardened",
            "--sandboxed",
            "--max-steps=10",
            "--max-heap-bytes=10",
        ] {
            let mut c = RunConfig::default();
            assert!(
                apply_perl5opt_str(&mut c, opt).is_err(),
                "PERL5OPT={opt:?} must be rejected"
            );
        }
    }

    #[test]
    fn sec12_hardened_sandboxed_restricted_and_budget_enforcement() {
        // 1. RunConfig::hardened() executes pure compute and denies host env & FS via DenyAllSysOps
        let h_ok = execute(
            RunConfig::hardened()
                .with_eval(r#"my $s = 0; $s += $_ for 1..10; print "$s:${^TAINT}""#),
            b"",
        );
        assert_eq!(h_ok.exit_code, 0, "stderr={:?}", h_ok.stderr);
        assert_eq!(h_ok.stdout, "55:1");

        let h_deny_env_and_do = execute(
            RunConfig::hardened().with_eval(
                r#"my $n = scalar(keys %ENV); my $d = defined(do "/etc/hosts") ? 1 : 0; print "$n:$d""#,
            ),
            b"",
        );
        assert_eq!(
            h_deny_env_and_do.exit_code, 0,
            "stderr={:?}",
            h_deny_env_and_do.stderr
        );
        assert_eq!(
            h_deny_env_and_do.stdout, "0:0",
            "hardened() must deny host %ENV and do() file reads via DenyAllSysOps"
        );

        // 2. RunConfig::sandboxed() denies reading host script files via cfg.sysops
        let mut sb_script = RunConfig::sandboxed();
        sb_script.script_path = Some("/etc/hosts".to_owned());
        let sb_deny = execute(sb_script, b"");
        assert_ne!(sb_deny.exit_code, 0);
        assert!(
            sb_deny.stderr.contains("Operation not permitted"),
            "sandboxed() must reject host script read: stderr={:?}",
            sb_deny.stderr
        );

        // 3. CLI --hardened and RunConfig::restricted() use RestrictedSysOps (deny command_spawn in qx)
        let cli_hardened = execute_captured(
            &[
                "--hardened".to_owned(),
                "-e".to_owned(),
                r#"my $out = `echo should_not_run`; print "DEF:", (defined($out) ? 1 : 0)"#
                    .to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(cli_hardened.exit_code, 0, "stderr={:?}", cli_hardened.stderr);
        assert_eq!(cli_hardened.stdout, "DEF:0");

        let restricted_res = execute(
            RunConfig::restricted()
                .with_eval(r#"my $out = `echo should_not_run`; print "DEF:", (defined($out) ? 1 : 0)"#),
            b"",
        );
        assert_eq!(restricted_res.exit_code, 0, "stderr={:?}", restricted_res.stderr);
        assert_eq!(restricted_res.stdout, "DEF:0");

        // 4. --max-arr-len enforces array budget in VM
        let arr_oom = execute_captured(
            &[
                "--max-arr-len=8".to_owned(),
                "-e".to_owned(),
                "my @a; $a[100] = 1; print 'nope'".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_ne!(arr_oom.exit_code, 0);
        assert!(
            arr_oom.stderr.contains("Out of memory during array extend"),
            "stderr={:?}",
            arr_oom.stderr
        );

        // 5. --max-str-bytes wires into Vm::budget and check_str_budget rejects oversize requests
        let str_cfg = RunConfig::parse(&[
            "--max-str-bytes=32".to_owned(),
            "-e".to_owned(),
            "1".to_owned(),
        ])
        .expect("parse --max-str-bytes");
        let mut str_vm = Vm::new();
        apply_config_to_vm(&mut str_vm, &str_cfg).expect("apply --max-str-bytes");
        assert!(str_vm.check_str_budget(32).is_ok());
        assert!(str_vm.check_str_budget(33).is_err());

        // 5b. Top-level lib API re-exports (Vm::hardened, Vm::restricted, eval_capture_hardened)
        let (out_h, code_h, _) =
            crate::eval_capture_hardened(r#"print 6 * 7, ":", ${^TAINT}"#).expect("hardened eval");
        assert_eq!(code_h, 0);
        assert_eq!(out_h, "42:1");
        let vm_h = crate::Vm::hardened();
        assert!(vm_h.disable_jit);
        assert_eq!(vm_h.taint_mode, 1);
        assert_eq!(vm_h.heap.max_heap_bytes, HARDENED_MAX_HEAP_BYTES);
        assert_eq!(vm_h.budget.max_depth, HARDENED_MAX_DEPTH);

        // 6. --no-jit executes hot loop cleanly with JIT disabled
        let no_jit = execute_captured(
            &[
                "--no-jit".to_owned(),
                "-e".to_owned(),
                "my $s = 0; for (my $i = 0; $i < 500; $i++) { $s += $i } print $s".to_owned(),
            ],
            b"",
            Some(4096),
        );
        assert_eq!(no_jit.exit_code, 0, "stderr={:?}", no_jit.stderr);
        assert_eq!(no_jit.stdout, "124750");

        // 7. with_sysops + with_budget builder customization works
        let custom_cfg = RunConfig::default()
            .with_sysops(Arc::new(DenyAllSysOps))
            .with_budget(ResourceBudget {
                max_arr_len: 4,
                ..ResourceBudget::default()
            })
            .with_max_heap_bytes(16 * 1024 * 1024)
            .with_no_jit(true)
            .with_eval("my @a; $a[50] = 1;");
        let custom_res = execute(custom_cfg, b"");
        assert_ne!(custom_res.exit_code, 0);
        assert!(
            custom_res.stderr.contains("Out of memory during array extend"),
            "stderr={:?}",
            custom_res.stderr
        );
    }

    #[test]
    fn interleaved_use_re_debug_parse_trace_and_disable() {
        let on = execute_captured(
            &[
                "-e".to_owned(),
                r#"use re Debug=>"ALL";qr{(?{a})(?<b>\g{c}})}"#.to_owned(),
            ],
            b"",
            None,
        );
        assert_ne!(on.exit_code, 0);
        assert!(
            on.stderr.contains("Assembling pattern from 2 elements\n")
                && on.stderr.contains("Compiling REx \"(?{a})(?<b>\\g{c}\"\n")
                && on.stderr.contains("Unmatched ( in regex;")
                && on.stderr.contains("Freeing REx: \"(?{a})(?<b>\\g{c}\""),
            "expected full re Debug parse trace under interleaved BEGIN, got:\n{}",
            on.stderr
        );

        for disabled_code in [
            r#"use re Debug=>"ALL"; no re 'debug'; qr{(?{a})(?<b>\g{c}})}"#,
            r#"use re Debug=>"ALL"; use re Debug=>"OFF"; qr{(?{a})(?<b>\g{c}})}"#,
        ] {
            let off = execute_captured(
                &["-e".to_owned(), disabled_code.to_owned()],
                b"",
                None,
            );
            assert_ne!(off.exit_code, 0);
            assert!(
                !off.stderr.contains("Assembling pattern from"),
                "disabled re Debug must not emit parse trace for {:?}, got:\n{}",
                disabled_code,
                off.stderr
            );
        }
    }
}
