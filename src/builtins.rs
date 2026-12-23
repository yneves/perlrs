use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command, Stdio};

use rustc_hash::FxHashMap;

use crate::bytecode::Context;
use crate::compiler::BuiltinId;
use crate::gc::{GcId, HeapObj, IoInner, IoObj};
use crate::intern::SymId;
use crate::value::Value;
use crate::vm::{Vm, VmResult};

pub fn call_builtin(
    vm: &mut Vm,
    id: BuiltinId,
    args: Vec<Value>,
    fh_val: Option<Value>,
    ctx: Context,
) -> VmResult<Value> {
    match id {
        BuiltinId::Print | BuiltinId::Say => {
            let add_nl = id == BuiltinId::Say;
            let ofs = vm.get_global_scalar_str(SymId::MAIN, SymId::OFS);
            let ors = vm.get_global_scalar_str(SymId::MAIN, SymId::ORS);
            let mut out = String::new();
            if args.is_empty() {
                let u = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                out.push_str(&u.to_perl_string(&vm.heap, &vm.interner));
            } else {
                for (i, a) in args.iter().enumerate() {
                    if i > 0 && !ofs.is_empty() {
                        out.push_str(&ofs);
                    }
                    out.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
                }
            }
            if add_nl {
                out.push('\n');
            } else if !ors.is_empty() {
                out.push_str(&ors);
            }
            vm.write_to_handle(fh_val, out.as_bytes())?;
            Ok(Value::ONE)
        }
        BuiltinId::Printf => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let fmt = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let formatted = perl_sprintf(vm, &fmt, &args[1..]);
            vm.write_to_handle(fh_val, formatted.as_bytes())?;
            Ok(Value::ONE)
        }
        BuiltinId::Sprintf => {
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            let fmt = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let formatted = perl_sprintf(vm, &fmt, &args[1..]);
            Ok(vm.heap.alloc_str(formatted))
        }
        BuiltinId::Open => builtin_open(vm, &args),
        BuiltinId::Close => {
            let Some(&fh) = args.first() else {
                return Ok(Value::ZERO);
            };
            if let Some(io_id) = vm.resolve_io_id(fh) {
                // Sync in-memory write buffer to target scalar cell if any
                let sync = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    let old = std::mem::replace(&mut io.inner, IoInner::Closed);
                    if let IoInner::InMemoryWrite(buf, Some(cell_id)) = old {
                        Some((cell_id, String::from_utf8_lossy(&buf).into_owned()))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((cell_id, data)) = sync {
                    let sv = vm.heap.alloc_str(data);
                    vm.heap.cell_set(cell_id, sv);
                    vm.heap.release(sv);
                    vm.heap.release_id(cell_id);
                }
                Ok(Value::ONE)
            } else {
                Ok(Value::ZERO)
            }
        }
        BuiltinId::Read => {
            if args.len() < 3 {
                return Ok(Value::UNDEF);
            }
            let len = args[2].to_i64(&vm.heap).max(0) as usize;
            let Some(io_id) = vm.resolve_io_id(args[0]) else {
                return Ok(Value::UNDEF);
            };
            let bytes = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.read_some(len).unwrap_or_default()
            } else {
                Vec::new()
            };
            let n = bytes.len();
            let s = vm.heap.alloc_str(String::from_utf8_lossy(&bytes).into_owned());
            if let Some(target) = args[1].as_ref_target(&vm.heap) {
                vm.heap.cell_set(target, s);
            } else if let Some(id) = args[1].as_heap() {
                if matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                    vm.heap.cell_set(id, s);
                }
            }
            vm.heap.release(s);
            Ok(Value::from_i64(n as i64, &mut vm.heap))
        }
        BuiltinId::Seek => {
            if args.len() < 3 {
                return Ok(Value::ZERO);
            }
            let pos = args[1].to_i64(&vm.heap);
            let whence = args[2].to_i64(&vm.heap);
            let sf = match whence {
                0 => SeekFrom::Start(pos.max(0) as u64),
                1 => SeekFrom::Current(pos),
                2 => SeekFrom::End(pos),
                _ => return Ok(Value::ZERO),
            };
            let Some(io_id) = vm.resolve_io_id(args[0]) else {
                return Ok(Value::ZERO);
            };
            let ok = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.raw_buf.clear();
                io.raw_pos = 0;
                io.eof = false;
                io.is_eof_reached = false;
                match &mut io.inner {
                    IoInner::File(f) => f.seek(sf).is_ok(),
                    IoInner::InMemoryRead(c) => c.seek(sf).is_ok(),
                    _ => false,
                }
            } else {
                false
            };
            Ok(Value::from_bool(ok))
        }
        BuiltinId::Tell => {
            let Some(fh) = args.first().copied() else {
                return Ok(Value::from_i48_unchecked(-1));
            };
            let Some(io_id) = vm.resolve_io_id(fh) else {
                return Ok(Value::from_i48_unchecked(-1));
            };
            let pos = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                match &mut io.inner {
                    IoInner::File(f) => f.stream_position().map(|p| p as i64).unwrap_or(-1),
                    IoInner::InMemoryRead(c) => c.position() as i64,
                    _ => -1,
                }
            } else {
                -1
            };
            Ok(Value::from_i64(pos, &mut vm.heap))
        }
        BuiltinId::Eof => {
            let Some(fh) = args.first().copied() else {
                return Ok(Value::ONE);
            };
            let Some(io_id) = vm.resolve_io_id(fh) else {
                return Ok(Value::ONE);
            };
            let eof = match vm.heap.get(io_id) {
                Some(HeapObj::Io(io)) => io.eof || matches!(io.inner, IoInner::Closed),
                _ => true,
            };
            Ok(Value::from_bool(eof))
        }
        BuiltinId::Binmode => Ok(Value::ONE),
        BuiltinId::Select => {
            let prev = vm.selected_fh;
            if let Some(&fh) = args.first() {
                if let Some(id) = vm.resolve_io_id(fh) {
                    vm.selected_fh = Some(id);
                }
            }
            if let Some(prev_id) = prev {
                Ok(Value::from_heap(prev_id))
            } else {
                Ok(vm.heap.alloc_str_slice("STDOUT"))
            }
        }
        BuiltinId::Getc => {
            let fh = args.first().copied();
            let io_id = if let Some(f) = fh {
                vm.resolve_io_id(f)
            } else {
                vm.get_std_io(SymId::STDIN)
            };
            let Some(id) = io_id else {
                return Ok(Value::UNDEF);
            };
            let b = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                io.read_some(1).unwrap_or_default()
            } else {
                Vec::new()
            };
            if b.is_empty() {
                Ok(Value::UNDEF)
            } else {
                Ok(vm.heap.alloc_str((b[0] as char).to_string()))
            }
        }
        BuiltinId::Chomp => {
            let irs = vm.get_global_scalar_str(SymId::MAIN, SymId::IRS);
            let mut total = 0i64;
            if args.is_empty() {
                let u = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                let mut s = u.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if !irs.is_empty() && s.ends_with(&irs) {
                    s.truncate(s.len() - irs.len());
                    total += irs.len() as i64;
                    let nv = vm.heap.alloc_str(s);
                    vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, nv);
                    vm.heap.release(nv);
                }
            } else {
                for a in args {
                    if let Some(cell_id) = a.as_heap().filter(|id| {
                        matches!(vm.heap.get(*id), Some(HeapObj::ScalarCell(_)))
                    }) {
                        let inner = vm.heap.cell_get(cell_id);
                        let mut s = inner.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        if !irs.is_empty() && s.ends_with(&irs) {
                            s.truncate(s.len() - irs.len());
                            total += irs.len() as i64;
                            let nv = vm.heap.alloc_str(s);
                            vm.heap.cell_set(cell_id, nv);
                            vm.heap.release(nv);
                        }
                    } else if let Some(s_id) = a.as_heap() {
                        if vm.heap.rc_of(s_id) == 1 {
                            if let Some(HeapObj::Str(ref mut s)) = vm.heap.get_mut(s_id) {
                                if !irs.is_empty() && s.ends_with(&irs) {
                                    s.truncate(s.len() - irs.len());
                                    total += irs.len() as i64;
                                }
                            }
                        }
                    }
                }
            }
            Ok(Value::from_i48_unchecked(total))
        }
        BuiltinId::Chop => {
            let mut last_ch = String::new();
            if args.is_empty() {
                let u = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                let mut s = u.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if let Some(c) = s.pop() {
                    last_ch.push(c);
                    let nv = vm.heap.alloc_str(s);
                    vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, nv);
                    vm.heap.release(nv);
                }
            } else {
                for a in args {
                    let mut s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if let Some(c) = s.pop() {
                        last_ch = c.to_string();
                        if let Some(id) = a.as_heap() {
                            if let Some(HeapObj::Str(ref mut existing)) = vm.heap.get_mut(id) {
                                existing.pop();
                            }
                        }
                    }
                }
            }
            Ok(vm.heap.alloc_str(last_ch))
        }
        BuiltinId::Length => {
            let v = args
                .first()
                .copied()
                .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            if !v.is_defined(&vm.heap) {
                return Ok(Value::UNDEF);
            }
            let len = v.to_perl_string(&vm.heap, &vm.interner).chars().count() as i64;
            Ok(Value::from_i48_unchecked(len))
        }
        BuiltinId::Substr => {
            if args.len() < 2 {
                return Ok(Value::UNDEF);
            }
            let s = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let chars: Vec<char> = s.chars().collect();
            let total = chars.len() as i64;
            let mut offset = args[1].to_i64(&vm.heap);
            if offset < 0 {
                offset = (total + offset).max(0);
            }
            let start = (offset as usize).min(chars.len());
            let end = if args.len() >= 3 && args[2].is_defined(&vm.heap) {
                let len = args[2].to_i64(&vm.heap);
                if len < 0 {
                    (total + len).max(start as i64) as usize
                } else {
                    (start as i64 + len).min(total) as usize
                }
            } else {
                chars.len()
            };
            let slice: String = chars[start..end.max(start)].iter().collect();
            if args.len() >= 4 {
                let repl = args[3].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let mut new_s = String::new();
                for &c in &chars[..start] {
                    new_s.push(c);
                }
                new_s.push_str(&repl);
                for &c in &chars[end.max(start)..] {
                    new_s.push(c);
                }
                if let Some(id) = args[0].as_heap() {
                    if let Some(HeapObj::Str(ref mut existing)) = vm.heap.get_mut(id) {
                        *existing = new_s;
                    }
                }
            }
            Ok(vm.heap.alloc_str(slice))
        }
        BuiltinId::Index => {
            if args.len() < 2 {
                return Ok(Value::from_i48_unchecked(-1));
            }
            let hay = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let needle = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let pos = args.get(2).map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
            let byte_pos = hay.char_indices().nth(pos).map(|(b, _)| b).unwrap_or(hay.len());
            if byte_pos > hay.len() {
                return Ok(Value::from_i48_unchecked(-1));
            }
            match hay[byte_pos..].find(&needle) {
                Some(rel) => {
                    let abs = byte_pos + rel;
                    let char_idx = hay[..abs].chars().count() as i64;
                    Ok(Value::from_i48_unchecked(char_idx))
                }
                None => Ok(Value::from_i48_unchecked(-1)),
            }
        }
        BuiltinId::Rindex => {
            if args.len() < 2 {
                return Ok(Value::from_i48_unchecked(-1));
            }
            let hay = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let needle = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let limit_chars = args
                .get(2)
                .map(|v| v.to_i64(&vm.heap).max(0) as usize);
            let search_end = if let Some(lc) = limit_chars {
                let n_chars = needle.chars().count();
                hay.char_indices()
                    .nth(lc + n_chars)
                    .map(|(b, _)| b)
                    .unwrap_or(hay.len())
            } else {
                hay.len()
            };
            match hay[..search_end].rfind(&needle) {
                Some(abs) => {
                    let char_idx = hay[..abs].chars().count() as i64;
                    Ok(Value::from_i48_unchecked(char_idx))
                }
                None => Ok(Value::from_i48_unchecked(-1)),
            }
        }
        BuiltinId::Lc | BuiltinId::Fc => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner).to_lowercase();
            Ok(vm.heap.alloc_str(s))
        }
        BuiltinId::Uc => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner).to_uppercase();
            Ok(vm.heap.alloc_str(s))
        }
        BuiltinId::Lcfirst => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            let mut chars = s.chars();
            let out = match chars.next() {
                None => String::new(),
                Some(c) => c.to_lowercase().to_string() + chars.as_str(),
            };
            Ok(vm.heap.alloc_str(out))
        }
        BuiltinId::Ucfirst => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            let mut chars = s.chars();
            let out = match chars.next() {
                None => String::new(),
                Some(c) => c.to_uppercase().to_string() + chars.as_str(),
            };
            Ok(vm.heap.alloc_str(out))
        }
        BuiltinId::Chr => {
            let code = args
                .first()
                .copied()
                .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE))
                .to_i64(&vm.heap);
            let ch = char::from_u32(code.max(0) as u32).unwrap_or('\0');
            Ok(vm.heap.alloc_str(ch.to_string()))
        }
        BuiltinId::Ord => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let code = v
                .to_perl_string(&vm.heap, &vm.interner)
                .chars()
                .next()
                .map(|c| c as i64)
                .unwrap_or(0);
            Ok(Value::from_i48_unchecked(code))
        }
        BuiltinId::Hex => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            let s = s.trim();
            let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
            let val = u64::from_str_radix(s, 16).unwrap_or(0) as i64;
            Ok(Value::from_i64(val, &mut vm.heap))
        }
        BuiltinId::Oct => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            let s = s.trim();
            let val = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).unwrap_or(0) as i64
            } else if let Some(b) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
                u64::from_str_radix(b, 2).unwrap_or(0) as i64
            } else {
                let s = s.strip_prefix('0').unwrap_or(s);
                u64::from_str_radix(s, 8).unwrap_or(0) as i64
            };
            Ok(Value::from_i64(val, &mut vm.heap))
        }
        BuiltinId::Reverse => {
            if ctx == Context::List {
                vm.list_buf.clear();
                for v in args.into_iter().rev() {
                    vm.heap.retain(v);
                    vm.list_buf.push(v);
                }
                Ok(Value::from_i48_unchecked(vm.list_buf.len() as i64))
            } else {
                let mut joined = String::new();
                for a in args {
                    joined.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
                }
                let rev: String = joined.chars().rev().collect();
                Ok(vm.heap.alloc_str(rev))
            }
        }
        BuiltinId::Join => {
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            let sep = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let mut out = String::new();
            for (i, v) in args[1..].iter().enumerate() {
                if i > 0 {
                    out.push_str(&sep);
                }
                out.push_str(&v.to_perl_string(&vm.heap, &vm.interner));
            }
            Ok(vm.heap.alloc_str(out))
        }
        BuiltinId::Split => {
            let pat_val = args.first().copied();
            let str_val = args
                .get(1)
                .copied()
                .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let limit = args.get(2).map(|v| v.to_i64(&vm.heap)).unwrap_or(0);

            // Zero-intermediate-Vec fast path for `split(' ', $_)` (used by `-n -a`)!
            if let Some(pv) = pat_val {
                let is_space = pv
                    .as_small_str()
                    .map(|(b, l)| l == 1 && b[0] == b' ')
                    .unwrap_or_else(|| pv.to_perl_string(&vm.heap, &vm.interner) == " ");
                if is_space && limit == 0 {
                    vm.list_buf.clear();
                    let mut stack_buf = [0u8; 512];
                    let stack_len: Option<usize> = str_val.as_heap().and_then(|id| {
                        if let Some(HeapObj::Str(s)) = vm.heap.get(id) {
                            if s.len() <= 512 {
                                stack_buf[..s.len()].copy_from_slice(s.as_bytes());
                                return Some(s.len());
                            }
                        }
                        None
                    });
                    if let Some(sl) = stack_len {
                        let text = unsafe { std::str::from_utf8_unchecked(&stack_buf[..sl]) };
                        let mut count = 0i64;
                        for tok in text.split_whitespace() {
                            count += 1;
                            if ctx == Context::List {
                                let sv = vm.heap.alloc_str_val(tok);
                                vm.list_buf.push(sv);
                            }
                        }
                        return Ok(Value::from_i48_unchecked(count));
                    }
                    let text = str_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let mut count = 0i64;
                    for tok in text.split_whitespace() {
                        count += 1;
                        if ctx == Context::List {
                            let sv = vm.heap.alloc_str_val(tok);
                            vm.list_buf.push(sv);
                        }
                    }
                    return Ok(Value::from_i48_unchecked(count));
                }
            }

            let text = str_val.to_perl_string(&vm.heap, &vm.interner).into_owned();

            let parts: Vec<String> = match pat_val {
                None => text.split_whitespace().map(|s| s.to_owned()).collect(),
                Some(pv) => {
                    let ps = pv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if ps == " " {
                        if limit > 0 {
                            let trimmed = text.trim_start();
                            let mut res = Vec::new();
                            let mut rem = trimmed;
                            while res.len() + 1 < limit as usize {
                                if let Some(ws) = rem.find(char::is_whitespace) {
                                    res.push(rem[..ws].to_owned());
                                    rem = rem[ws..].trim_start();
                                } else {
                                    break;
                                }
                            }
                            if !rem.is_empty() {
                                res.push(rem.to_owned());
                            }
                            res
                        } else {
                            text.split_whitespace().map(|s| s.to_owned()).collect()
                        }
                    } else if let Some(id) = pv.as_heap().filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_)))) {
                        let rx = match vm.heap.get(id) {
                            Some(HeapObj::Regex(r)) => r.clone(),
                            _ => unreachable!(),
                        };
                        rx.split_perl(&text, limit)
                    } else {
                        let rx = vm
                            .regex_cache
                            .get_or_compile(&ps, crate::regex_engine::RegexFlags::default())?;
                        rx.split_perl(&text, limit)
                    }
                }
            };

            vm.list_buf.clear();
            let count = parts.len() as i64;
            if ctx == Context::List {
                for p in parts {
                    let sv = vm.heap.alloc_str_val(&p);
                    vm.list_buf.push(sv);
                }
            }
            Ok(Value::from_i48_unchecked(count))
        }
        BuiltinId::Quotemeta => {
            let v = args.first().copied().unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            let mut out = String::with_capacity(s.len());
            for c in s.chars() {
                if !c.is_ascii_alphanumeric() && c != '_' {
                    out.push('\\');
                }
                out.push(c);
            }
            Ok(vm.heap.alloc_str(out))
        }
        BuiltinId::Pack => {
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            let tmpl = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let bytes = perl_pack(vm, &tmpl, &args[1..]);
            // Store raw bytes losslessly as latin-1 string
            let s: String = bytes.into_iter().map(|b| b as char).collect();
            Ok(vm.heap.alloc_str(s))
        }
        BuiltinId::Unpack => {
            if args.len() < 2 {
                return Ok(Value::UNDEF);
            }
            let tmpl = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let data = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let bytes: Vec<u8> = data.chars().map(|c| c as u8).collect();
            let vals = perl_unpack(vm, &tmpl, &bytes);
            if ctx == Context::List {
                let n = vals.len() as i64;
                vm.list_buf.clear();
                vm.list_buf.extend(vals);
                Ok(Value::from_i48_unchecked(n))
            } else if let Some(first) = vals.into_iter().next() {
                Ok(first)
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Push => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::ZERO);
            };
            for &v in &args[1..] {
                vm.heap.retain(v);
            }
            let len = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                arr.extend_from_slice(&args[1..]);
                arr.len()
            } else {
                0
            };
            Ok(Value::from_i48_unchecked(len as i64))
        }
        BuiltinId::Pop => {
            let arr_id = if let Some(&a) = args.first() {
                vm.resolve_array_id(a)
            } else {
                Some(vm.current_args_array())
            };
            let Some(id) = arr_id else {
                return Ok(Value::UNDEF);
            };
            let popped = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(id) {
                arr.pop()
            } else {
                None
            };
            Ok(popped.unwrap_or(Value::UNDEF))
        }
        BuiltinId::Shift => {
            let arr_id = if let Some(&a) = args.first() {
                vm.resolve_array_id(a)
            } else {
                Some(vm.current_args_array())
            };
            let Some(id) = arr_id else {
                return Ok(Value::UNDEF);
            };
            let shifted = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(id) {
                if arr.is_empty() {
                    None
                } else {
                    Some(arr.remove(0))
                }
            } else {
                None
            };
            Ok(shifted.unwrap_or(Value::UNDEF))
        }
        BuiltinId::Unshift => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::ZERO);
            };
            for &v in &args[1..] {
                vm.heap.retain(v);
            }
            let len = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                let mut new_vec = Vec::with_capacity(args.len() - 1 + arr.len());
                new_vec.extend_from_slice(&args[1..]);
                new_vec.append(arr);
                *arr = new_vec;
                arr.len()
            } else {
                0
            };
            Ok(Value::from_i48_unchecked(len as i64))
        }
        BuiltinId::Splice => {
            if args.is_empty() {
                return Ok(Value::UNDEF);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::UNDEF);
            };
            let arr_len = match vm.heap.get(arr_id) {
                Some(HeapObj::Array(arr)) => arr.len(),
                _ => 0,
            };
            let len = arr_len as i64;
            let off = args
                .get(1)
                .map(|v| {
                    let o = v.to_i64(&vm.heap);
                    if o < 0 { (len + o).max(0) as usize } else { (o as usize).min(arr_len) }
                })
                .unwrap_or(0);
            let count = args
                .get(2)
                .map(|v| {
                    let c = v.to_i64(&vm.heap);
                    if c < 0 {
                        ((len + c) - off as i64).max(0) as usize
                    } else {
                        (c as usize).min(arr_len.saturating_sub(off))
                    }
                })
                .unwrap_or(arr_len.saturating_sub(off));
            let repl: Vec<Value> = if args.len() > 3 {
                args[3..].to_vec()
            } else {
                Vec::new()
            };
            for &r in &repl {
                vm.heap.retain(r);
            }
            let removed = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                arr.splice(off..off + count, repl).collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            if ctx == Context::List {
                let n = removed.len() as i64;
                vm.list_buf.clear();
                vm.list_buf.extend(removed);
                Ok(Value::from_i48_unchecked(n))
            } else {
                let last = removed.last().copied().unwrap_or(Value::UNDEF);
                for v in &removed[..removed.len().saturating_sub(1)] {
                    vm.heap.release(*v);
                }
                Ok(last)
            }
        }
        BuiltinId::Scalar => {
            if let Some(&v) = args.first() {
                if let Some(id) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) {
                    match vm.heap.get(id) {
                        Some(HeapObj::Array(a)) => Ok(Value::from_i48_unchecked(a.len() as i64)),
                        Some(HeapObj::Hash(h)) => Ok(Value::from_i48_unchecked(h.len() as i64)),
                        _ => {
                            vm.heap.retain(v);
                            Ok(v)
                        }
                    }
                } else {
                    Ok(v)
                }
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Keys => {
            let Some(&h) = args.first() else {
                return Ok(Value::ZERO);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::ZERO);
            };
            let keys: Vec<String> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.keys_vec(),
                Some(HeapObj::Array(arr)) => (0..arr.len()).map(|i| i.to_string()).collect(),
                _ => Vec::new(),
            };
            let count = keys.len() as i64;
            if ctx == Context::List {
                vm.list_buf.clear();
                for k in keys {
                    let sv = vm.heap.alloc_str(k);
                    vm.list_buf.push(sv);
                }
            }
            Ok(Value::from_i48_unchecked(count))
        }
        BuiltinId::Values => {
            let Some(&h) = args.first() else {
                return Ok(Value::ZERO);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::ZERO);
            };
            let vals: Vec<Value> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.values_vec(),
                Some(HeapObj::Array(arr)) => arr.clone(),
                _ => Vec::new(),
            };
            let count = vals.len() as i64;
            if ctx == Context::List {
                vm.list_buf.clear();
                for v in vals {
                    vm.heap.retain(v);
                    vm.list_buf.push(v);
                }
            }
            Ok(Value::from_i48_unchecked(count))
        }
        BuiltinId::Each => {
            // Simple stateful iterator backed by vm.each_iters
            let Some(&h) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::UNDEF);
            };
            let pairs: Vec<(String, Value)> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.entries_vec(),
                _ => Vec::new(),
            };
            let idx = vm.each_iters.get(&id.0).copied().unwrap_or(0);
            if idx >= pairs.len() {
                vm.each_iters.remove(&id.0);
                vm.list_buf.clear();
                return Ok(Value::UNDEF);
            }
            let (k, v) = pairs[idx].clone();
            vm.each_iters.insert(id.0, idx + 1);
            let kv = vm.heap.alloc_str(k);
            if ctx == Context::List {
                vm.list_buf.clear();
                vm.list_buf.push(kv);
                vm.heap.retain(v);
                vm.list_buf.push(v);
                Ok(Value::from_i48_unchecked(2))
            } else {
                Ok(kv)
            }
        }
        BuiltinId::Exists | BuiltinId::Delete => Ok(Value::UNDEF),
        BuiltinId::Abs => {
            let n = args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).abs();
            Ok(vm.num_to_value(n))
        }
        BuiltinId::Int => {
            let n = args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).trunc();
            Ok(Value::from_i64(n as i64, &mut vm.heap))
        }
        BuiltinId::Sqrt => {
            let n = args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap);
            Ok(Value::from_f64(n.sqrt()))
        }
        BuiltinId::Sin => Ok(Value::from_f64(args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).sin())),
        BuiltinId::Cos => Ok(Value::from_f64(args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).cos())),
        BuiltinId::Atan2 => {
            let y = args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap);
            let x = args.get(1).copied().unwrap_or(Value::ZERO).to_f64(&vm.heap);
            Ok(Value::from_f64(y.atan2(x)))
        }
        BuiltinId::Exp => Ok(Value::from_f64(args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).exp())),
        BuiltinId::Log => Ok(Value::from_f64(args.first().copied().unwrap_or(Value::ZERO).to_f64(&vm.heap).ln())),
        BuiltinId::Rand => {
            let max = args.first().copied().map(|v| v.to_f64(&vm.heap)).unwrap_or(1.0);
            let max = if max == 0.0 { 1.0 } else { max };
            Ok(Value::from_f64(vm.next_rand() * max))
        }
        BuiltinId::Srand => {
            let seed = args.first().map(|v| v.to_i64(&vm.heap) as u64).unwrap_or_else(crate::platform::unix_time_nanos);
            vm.rng_state = seed.max(1);
            Ok(Value::from_i64(seed as i64, &mut vm.heap))
        }
        BuiltinId::Defined => {
            let v = args
                .first()
                .copied()
                .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
            if v.is_defined(&vm.heap) {
                Ok(Value::ONE)
            } else {
                Ok(vm.heap.alloc_str(String::new()))
            }
        }
        BuiltinId::Ref => {
            let Some(&v) = args.first() else {
                return Ok(vm.heap.alloc_str(String::new()));
            };
            let Some(target) = v.as_ref_target(&vm.heap) else {
                return Ok(vm.heap.alloc_str(String::new()));
            };
            let name = if let Some(pkg) = vm.heap.blessed(target) {
                vm.interner.resolve(pkg).to_owned()
            } else {
                vm.heap.reftype_str(target).to_owned()
            };
            Ok(vm.heap.alloc_str(name))
        }
        BuiltinId::Bless => {
            let Some(&r) = args.first() else {
                return Err("Not enough arguments for bless".to_owned());
            };
            let Some(target) = r.as_ref_target(&vm.heap) else {
                return Err("Can't bless non-reference value".to_owned());
            };
            let pkg_sym = if let Some(&p) = args.get(1) {
                let ps = p.to_perl_string(&vm.heap, &vm.interner).into_owned();
                vm.interner.intern(&ps)
            } else {
                vm.current_package()
            };
            vm.heap.set_blessed(target, Some(pkg_sym));
            vm.heap.retain(r);
            Ok(r)
        }
        BuiltinId::Wantarray => {
            match vm.caller_context() {
                Context::List => Ok(Value::ONE),
                Context::Scalar => Ok(vm.heap.alloc_str(String::new())),
                Context::Void => Ok(Value::UNDEF),
            }
        }
        BuiltinId::Caller => {
            let depth = args.first().map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
            if let Some((pkg, file, line)) = vm.caller_info(depth) {
                let ps = vm.heap.alloc_str(pkg);
                if ctx == Context::List {
                    let fs = vm.heap.alloc_str(file);
                    vm.list_buf.clear();
                    vm.list_buf.push(ps);
                    vm.list_buf.push(fs);
                    vm.list_buf.push(Value::from_i48_unchecked(line as i64));
                    vm.list_written = true;
                    Ok(Value::from_i48_unchecked(3))
                } else {
                    Ok(ps)
                }
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Die => {
            let msg = if args.is_empty() {
                let prev = vm.get_global_scalar_str(SymId::MAIN, SymId::EVAL_ERR);
                if prev.is_empty() {
                    "Died\n".to_owned()
                } else {
                    format!("{}\t...propagated\n", prev.trim_end())
                }
            } else {
                let mut m = String::new();
                for a in args {
                    m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
                }
                if !m.ends_with('\n') {
                    let line = vm.current_line();
                    let file = vm.current_file();
                    m.push_str(&format!(" at {} line {}.\n", file, line));
                }
                m
            };
            Err(msg)
        }
        BuiltinId::Warn => {
            let mut m = String::new();
            for a in args {
                m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
            }
            if !m.ends_with('\n') {
                m.push_str(&format!(" at {} line {}.\n", vm.current_file(), vm.current_line()));
            }
            vm.write_stderr(m.as_bytes())?;
            Ok(Value::ONE)
        }
        BuiltinId::Exit => {
            let code = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            vm.requested_exit = Some(code);
            Err(format!("\x00EXIT:{}", code))
        }
        BuiltinId::Sleep => {
            let secs = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
            crate::platform::sleep_secs(secs);
            Ok(Value::from_i64(secs.max(0.0) as i64, &mut vm.heap))
        }
        BuiltinId::Time => {
            let secs = crate::platform::unix_time_secs();
            Ok(Value::from_i64(secs, &mut vm.heap))
        }
        BuiltinId::Localtime | BuiltinId::Gmtime => {
            let ts = args
                .first()
                .map(|v| v.to_i64(&vm.heap))
                .unwrap_or_else(crate::platform::unix_time_secs);
            let (sec, min, hour, mday, mon, year, wday, yday) = epoch_to_tm(ts);
            if ctx == Context::List {
                vm.list_buf.clear();
                for n in [sec, min, hour, mday, mon, year, wday, yday, 0] {
                    vm.list_buf.push(Value::from_i48_unchecked(n));
                }
                Ok(Value::from_i48_unchecked(9))
            } else {
                let dnames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                let mnames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
                let s = format!(
                    "{} {} {:2} {:02}:{:02}:{:02} {}",
                    dnames[wday.rem_euclid(7) as usize],
                    mnames[mon.rem_euclid(12) as usize],
                    mday,
                    hour,
                    min,
                    sec,
                    year + 1900
                );
                Ok(vm.heap.alloc_str(s))
            }
        }
        BuiltinId::System => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let status = if args.len() == 1 {
                let cmd = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                Command::new("sh").arg("-c").arg(&cmd).status()
            } else {
                let prog = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let rest: Vec<String> = args[1..]
                    .iter()
                    .map(|a| a.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    .collect();
                Command::new(&prog).args(&rest).status()
            };
            let code = status.map(|s| s.code().unwrap_or(1) << 8).unwrap_or(-1);
            vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(code as i64));
            Ok(Value::from_i48_unchecked(code as i64))
        }
        BuiltinId::Exec => {
            Err("exec not supported in embedded mode".to_owned())
        }
        BuiltinId::Stat | BuiltinId::Lstat => {
            let Some(p) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let path = p.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let meta = if id == BuiltinId::Lstat {
                fs::symlink_metadata(&path)
            } else {
                fs::metadata(&path)
            };
            match meta {
                Ok(m) => {
                    #[cfg(unix)]
                    let fields = [
                        m.dev() as i64,
                        m.ino() as i64,
                        m.mode() as i64,
                        m.nlink() as i64,
                        m.uid() as i64,
                        m.gid() as i64,
                        m.rdev() as i64,
                        m.size() as i64,
                        m.atime(),
                        m.mtime(),
                        m.ctime(),
                        m.blksize() as i64,
                        m.blocks() as i64,
                    ];
                    #[cfg(not(unix))]
                    let fields = [
                        0i64,
                        0,
                        if m.is_dir() { 0o040755 } else { 0o100644 },
                        1,
                        0,
                        0,
                        0,
                        m.len() as i64,
                        0,
                        0,
                        0,
                        4096,
                        (m.len() as i64 + 511) / 512,
                    ];
                    vm.list_buf.clear();
                    for f in fields {
                        vm.list_buf.push(Value::from_i64(f, &mut vm.heap));
                    }
                    Ok(Value::from_i48_unchecked(13))
                }
                Err(_) => {
                    vm.list_buf.clear();
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Unlink => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut n = 0i64;
            for a in args {
                let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if fs::remove_file(&p).is_ok() {
                    n += 1;
                }
            }
            Ok(Value::from_i48_unchecked(n))
        }
        BuiltinId::Rename => {
            if args.len() < 2 {
                return Ok(Value::ZERO);
            }
            let a = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let b = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            Ok(Value::from_bool(fs::rename(&a, &b).is_ok()))
        }
        BuiltinId::Mkdir => {
            let Some(p) = args.first() else {
                return Ok(Value::ZERO);
            };
            let path = p.to_perl_string(&vm.heap, &vm.interner).into_owned();
            Ok(Value::from_bool(fs::create_dir(&path).is_ok()))
        }
        BuiltinId::Rmdir => {
            let Some(p) = args.first() else {
                return Ok(Value::ZERO);
            };
            let path = p.to_perl_string(&vm.heap, &vm.interner).into_owned();
            Ok(Value::from_bool(fs::remove_dir(&path).is_ok()))
        }
        BuiltinId::Chdir => {
            let path = args
                .first()
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .or_else(|| std::env::var("HOME").ok())
                .unwrap_or_else(|| "/".to_owned());
            Ok(Value::from_bool(std::env::set_current_dir(&path).is_ok()))
        }
        BuiltinId::Chmod => {
            if args.len() < 2 {
                return Ok(Value::ZERO);
            }
            let _mode = args[0].to_i64(&vm.heap) as u32;
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut n = 0i64;
            #[cfg(unix)]
            for a in &args[1..] {
                let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if fs::set_permissions(&p, fs::Permissions::from_mode(_mode)).is_ok() {
                    n += 1;
                }
            }
            Ok(Value::from_i48_unchecked(n))
        }
        BuiltinId::Opendir => {
            if args.len() < 2 {
                return Ok(Value::ZERO);
            }
            let dir = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let mut entries = vec![".".to_owned(), "..".to_owned()];
            let Ok(rd) = fs::read_dir(&dir) else {
                return Ok(Value::ZERO);
            };
            for ent in rd.flatten() {
                entries.push(ent.file_name().to_string_lossy().into_owned());
            }
            let mut io = IoObj::from_in_memory_read(Vec::new());
            io.inner = IoInner::DirRead(entries, 0);
            let io_id = vm.heap.alloc(HeapObj::Io(Box::new(io)));
            let io_val = Value::from_heap(io_id);
            if let Some(cell_id) = args[0].as_ref_target(&vm.heap).or_else(|| args[0].as_heap()) {
                if matches!(vm.heap.get(cell_id), Some(HeapObj::ScalarCell(_))) {
                    vm.heap.cell_set(cell_id, io_val);
                }
            }
            vm.heap.release(io_val);
            Ok(Value::ONE)
        }
        BuiltinId::Readdir => {
            let Some(&dh) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(io_id) = vm.resolve_io_id(dh) else {
                return Ok(Value::UNDEF);
            };
            if ctx == Context::List {
                let rest = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    if let IoInner::DirRead(ref entries, ref mut idx) = io.inner {
                        let out = entries[*idx..].to_vec();
                        *idx = entries.len();
                        out
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                vm.list_buf.clear();
                let n = rest.len() as i64;
                for e in rest {
                    let sv = vm.heap.alloc_str(e);
                    vm.list_buf.push(sv);
                }
                Ok(Value::from_i48_unchecked(n))
            } else {
                let next = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    if let IoInner::DirRead(ref entries, ref mut idx) = io.inner {
                        if *idx < entries.len() {
                            let s = entries[*idx].clone();
                            *idx += 1;
                            Some(s)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                match next {
                    Some(s) => Ok(vm.heap.alloc_str(s)),
                    None => Ok(Value::UNDEF),
                }
            }
        }
        BuiltinId::Closedir => Ok(Value::ONE),
        BuiltinId::Glob => {
            let pat = args
                .first()
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .unwrap_or_default();
            let results = simple_glob(&pat);
            if ctx == Context::List {
                let n = results.len() as i64;
                vm.list_buf.clear();
                for r in results {
                    let sv = vm.heap.alloc_str(r);
                    vm.list_buf.push(sv);
                }
                Ok(Value::from_i48_unchecked(n))
            } else {
                match results.into_iter().next() {
                    Some(s) => Ok(vm.heap.alloc_str(s)),
                    None => Ok(Value::UNDEF),
                }
            }
        }
        BuiltinId::Pos => {
            Ok(Value::from_i48_unchecked(vm.last_match_pos as i64))
        }
        BuiltinId::Vec => Ok(Value::ZERO),
    }
}

fn builtin_open(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::ZERO);
    }
    let (mode, target_val) = if args.len() >= 3 {
        (
            args[1].to_perl_string(&vm.heap, &vm.interner).into_owned(),
            args[2],
        )
    } else {
        let s = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix(">>") {
            (">>".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()))
        } else if let Some(rest) = trimmed.strip_prefix("+<") {
            ("+<".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()))
        } else if let Some(rest) = trimmed.strip_prefix('>') {
            (">".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()))
        } else if let Some(rest) = trimmed.strip_prefix('<') {
            ("<".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()))
        } else {
            ("<".to_owned(), args[1])
        }
    };

    let io_obj = if let Some(cell_id) = target_val
        .as_ref_target(&vm.heap)
        .filter(|&id| matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))))
    {
        // In-memory scalar reference: `open my $fh, '<', \$str` or `'>', \$str`
        if mode.starts_with('>') {
            if mode == ">" {
                let empty = vm.heap.alloc_str(String::new());
                vm.heap.cell_set(cell_id, empty);
                vm.heap.release(empty);
            }
            vm.heap.retain_id(cell_id);
            let mut io = IoObj::from_in_memory_write(Some(cell_id));
            if mode == ">>" {
                let existing = vm.heap.cell_get(cell_id).to_perl_string(&vm.heap, &vm.interner).into_owned();
                io.inner = IoInner::InMemoryWrite(existing.into_bytes(), Some(cell_id));
            }
            io
        } else {
            let content = vm.heap.cell_get(cell_id).to_perl_string(&vm.heap, &vm.interner).into_owned();
            IoObj::from_in_memory_read(content.into_bytes())
        }
    } else {
        let target = target_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if mode == "-|" {
            let mut child = match Command::new("sh")
                .arg("-c")
                .arg(&target)
                .stdout(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    let es = vm.heap.alloc_str(e.to_string());
                    vm.set_global_scalar(SymId::MAIN, SymId::OS_ERR, es);
                    vm.heap.release(es);
                    return Ok(Value::ZERO);
                }
            };
            let mut io = IoObj::from_in_memory_read(Vec::new());
            io.inner = IoInner::PipeRead(child.stdout.take().unwrap());
            io.name = target;
            io
        } else if mode == "|-" {
            let mut child = match Command::new("sh")
                .arg("-c")
                .arg(&target)
                .stdin(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    let es = vm.heap.alloc_str(e.to_string());
                    vm.set_global_scalar(SymId::MAIN, SymId::OS_ERR, es);
                    vm.heap.release(es);
                    return Ok(Value::ZERO);
                }
            };
            let mut io = IoObj::from_in_memory_write(None);
            io.inner = IoInner::PipeWrite(child.stdin.take().unwrap());
            io.name = target;
            io
        } else {
            let file_res = match mode.as_str() {
                "<" | "<:utf8" | "<:raw" => File::open(&target),
                ">" | ">:utf8" | ">:raw" => OpenOptions::new().write(true).create(true).truncate(true).open(&target),
                ">>" | ">>:utf8" | ">>:raw" => OpenOptions::new().write(true).create(true).append(true).open(&target),
                "+<" => OpenOptions::new().read(true).write(true).open(&target),
                "+>" => OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&target),
                _ => File::open(&target),
            };
            match file_res {
                Ok(f) => IoObj::from_file(f, target, mode),
                Err(e) => {
                    let es = vm.heap.alloc_str(e.to_string());
                    vm.set_global_scalar(SymId::MAIN, SymId::OS_ERR, es);
                    vm.heap.release(es);
                    return Ok(Value::UNDEF);
                }
            }
        }
    };

    let io_id = vm.heap.alloc(HeapObj::Io(Box::new(io_obj)));
    let io_val = Value::from_heap(io_id);
    // Assign to scalar cell or bareword glob
    let fh_arg = args[0];
    if let Some((b, l)) = fh_arg.as_small_str() {
        let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        let sym = vm.interner.intern(name);
        let pkg = vm.current_package();
        vm.set_glob_io(pkg, sym, io_id);
    } else if let Some(id) = fh_arg.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_)) => {
                vm.heap.cell_set(id, io_val);
            }
            Some(HeapObj::Str(name)) => {
                let sym = vm.interner.intern(name);
                let pkg = vm.current_package();
                vm.set_glob_io(pkg, sym, io_id);
            }
            _ => {}
        }
    }
    vm.heap.release(io_val);
    Ok(Value::ONE)
}

pub fn eval_file_test(vm: &mut Vm, flag: char, operand: Value) -> Value {
    let path = operand.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let meta = if flag == 'l' {
        fs::symlink_metadata(&path)
    } else {
        fs::metadata(&path)
    };
    let Ok(m) = meta else {
        return match flag {
            'e' | 'f' | 'd' | 'r' | 'w' | 'x' | 'l' | 'z' | 's' => vm.heap.alloc_str(String::new()),
            _ => Value::UNDEF,
        };
    };
    match flag {
        'e' => Value::ONE,
        'f' => if m.is_file() { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'd' => if m.is_dir() { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'l' => if m.file_type().is_symlink() { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'z' => if m.len() == 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        's' => Value::from_i64(m.len() as i64, &mut vm.heap),
        'r' => {
            #[cfg(unix)]
            {
                if m.permissions().mode() & 0o444 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                Value::ONE
            }
        }
        'w' => {
            #[cfg(unix)]
            {
                if m.permissions().mode() & 0o222 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                if !m.permissions().readonly() { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
        }
        'x' => {
            #[cfg(unix)]
            {
                if m.permissions().mode() & 0o111 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                vm.heap.alloc_str(String::new())
            }
        }
        'M' => {
            #[cfg(unix)]
            {
                let now = crate::platform::unix_time_secs_f64();
                Value::from_f64((now - m.mtime() as f64) / 86400.0)
            }
            #[cfg(not(unix))]
            {
                Value::ZERO
            }
        }
        'A' => {
            #[cfg(unix)]
            {
                let now = crate::platform::unix_time_secs_f64();
                Value::from_f64((now - m.atime() as f64) / 86400.0)
            }
            #[cfg(not(unix))]
            {
                Value::ZERO
            }
        }
        'C' => {
            #[cfg(unix)]
            {
                let now = crate::platform::unix_time_secs_f64();
                Value::from_f64((now - m.ctime() as f64) / 86400.0)
            }
            #[cfg(not(unix))]
            {
                Value::ZERO
            }
        }
        _ => Value::ONE,
    }
}

/// Full classic Perl `sprintf` formatting (`%s`, `%d`, `%i`, `%u`, `%x`, `%X`, `%o`, `%b`, `%f`, `%e`, `%E`, `%g`, `%G`, `%c`, `%%`).
pub fn perl_sprintf(vm: &Vm, fmt: &str, args: &[Value]) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut i = 0;
    let mut arg_idx = 0;

    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }

        let mut left_align = false;
        let mut zero_pad = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        while i < chars.len() {
            match chars[i] {
                '-' => left_align = true,
                '0' => zero_pad = true,
                '+' => plus_sign = true,
                ' ' => space_sign = true,
                '#' => alt_form = true,
                _ => break,
            }
            i += 1;
        }

        let mut width: Option<usize> = None;
        if i < chars.len() && chars[i] == '*' {
            i += 1;
            if let Some(&v) = args.get(arg_idx) {
                arg_idx += 1;
                let w = v.to_i64(&vm.heap);
                if w < 0 {
                    left_align = true;
                    width = Some((-w) as usize);
                } else {
                    width = Some(w as usize);
                }
            }
        } else {
            let mut ws = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                ws.push(chars[i]);
                i += 1;
            }
            if !ws.is_empty() {
                width = ws.parse().ok();
            }
        }

        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            if i < chars.len() && chars[i] == '*' {
                i += 1;
                if let Some(&v) = args.get(arg_idx) {
                    arg_idx += 1;
                    prec = Some(v.to_i64(&vm.heap).max(0) as usize);
                }
            } else {
                let mut ps = String::new();
                while i < chars.len() && chars[i].is_ascii_digit() {
                    ps.push(chars[i]);
                    i += 1;
                }
                prec = Some(ps.parse().unwrap_or(0));
            }
        }

        // Skip optional length modifiers (`l`, `h`, `q`)
        while i < chars.len() && matches!(chars[i], 'l' | 'h' | 'q') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;

        let val = args.get(arg_idx).copied().unwrap_or(Value::UNDEF);
        arg_idx += 1;

        let raw = match spec {
            's' => {
                let mut s = val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if let Some(p) = prec {
                    s = s.chars().take(p).collect();
                }
                s
            }
            'd' | 'i' => {
                let n = val.to_i64(&vm.heap);
                if n >= 0 {
                    let sign = if plus_sign { "+" } else if space_sign { " " } else { "" };
                    format!("{}{}", sign, n)
                } else {
                    n.to_string()
                }
            }
            'u' => (val.to_i64(&vm.heap) as u64).to_string(),
            'x' => {
                let n = val.to_i64(&vm.heap) as u64;
                if alt_form && n != 0 { format!("0x{:x}", n) } else { format!("{:x}", n) }
            }
            'X' => {
                let n = val.to_i64(&vm.heap) as u64;
                if alt_form && n != 0 { format!("0X{:X}", n) } else { format!("{:X}", n) }
            }
            'o' => {
                let n = val.to_i64(&vm.heap) as u64;
                if alt_form && n != 0 { format!("0{:o}", n) } else { format!("{:o}", n) }
            }
            'b' => {
                let n = val.to_i64(&vm.heap) as u64;
                if alt_form && n != 0 { format!("0b{:b}", n) } else { format!("{:b}", n) }
            }
            'c' => {
                let code = val.to_i64(&vm.heap) as u32;
                char::from_u32(code).map(|c| c.to_string()).unwrap_or_default()
            }
            'f' => {
                let f = val.to_f64(&vm.heap);
                let p = prec.unwrap_or(6);
                let sign = if f >= 0.0 {
                    if plus_sign { "+" } else if space_sign { " " } else { "" }
                } else {
                    ""
                };
                format!("{}{:.prec$}", sign, f, prec = p)
            }
            'e' | 'E' => {
                let f = val.to_f64(&vm.heap);
                let p = prec.unwrap_or(6);
                let s = format!("{:.prec$e}", f, prec = p);
                let s = if spec == 'E' { s.to_uppercase() } else { s };
                // Normalize exponent to at least 2 digits like Perl (`1.00e+05`)
                if let Some(ep) = s.find(|c| c == 'e' || c == 'E') {
                    let e_ch = &s[ep..ep + 1];
                    let exp_i: i32 = s[ep + 1..].parse().unwrap_or(0);
                    if exp_i >= 0 {
                        format!("{}{}{:+03}", &s[..ep], e_ch, exp_i)
                    } else {
                        format!("{}{}{:+03}", &s[..ep], e_ch, exp_i)
                    }
                } else {
                    s
                }
            }
            'g' | 'G' => {
                let f = val.to_f64(&vm.heap);
                let p = prec.unwrap_or(6).max(1);
                let s = crate::value::format_perl_float(f);
                let _ = p;
                if spec == 'G' { s.to_uppercase() } else { s }
            }
            other => format!("%{}", other),
        };

        if let Some(w) = width {
            let len = raw.chars().count();
            if len < w {
                let pad_len = w - len;
                if left_align {
                    out.push_str(&raw);
                    for _ in 0..pad_len {
                        out.push(' ');
                    }
                } else if zero_pad && !matches!(spec, 's' | 'c') {
                    if let Some(stripped) = raw.strip_prefix('-').or_else(|| raw.strip_prefix('+')) {
                        out.push(raw.chars().next().unwrap());
                        for _ in 0..pad_len {
                            out.push('0');
                        }
                        out.push_str(stripped);
                    } else {
                        for _ in 0..pad_len {
                            out.push('0');
                        }
                        out.push_str(&raw);
                    }
                } else {
                    for _ in 0..pad_len {
                        out.push(' ');
                    }
                    out.push_str(&raw);
                }
                continue;
            }
        }
        out.push_str(&raw);
    }

    out
}

fn perl_pack(vm: &Vm, tmpl: &str, args: &[Value]) -> Vec<u8> {
    let chars: Vec<char> = tmpl.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut ai = 0;

    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        if ch.is_ascii_whitespace() {
            continue;
        }
        let mut star = false;
        let mut count: usize = 1;
        if i < chars.len() && chars[i] == '*' {
            star = true;
            i += 1;
        } else {
            let mut ds = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                ds.push(chars[i]);
                i += 1;
            }
            if !ds.is_empty() {
                count = ds.parse().unwrap_or(1);
            }
        }

        match ch {
            'a' | 'A' | 'Z' => {
                let s = args.get(ai).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
                ai += 1;
                let bs = s.as_bytes();
                let n = if star { bs.len() + if ch == 'Z' { 1 } else { 0 } } else { count };
                let take = bs.len().min(n);
                out.extend_from_slice(&bs[..take]);
                let pad = if ch == 'A' { b' ' } else { 0u8 };
                for _ in take..n {
                    out.push(pad);
                }
            }
            'C' | 'c' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap)).unwrap_or(0);
                    ai += 1;
                    out.push(v as u8);
                }
            }
            'n' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u16).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            'N' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u32).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            'v' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u16).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            'V' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u32).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            's' | 'S' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u16).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_ne_bytes());
                }
            }
            'l' | 'L' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap) as u32).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_ne_bytes());
                }
            }
            'q' | 'Q' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_i64(&vm.heap)).unwrap_or(0);
                    ai += 1;
                    out.extend_from_slice(&v.to_ne_bytes());
                }
            }
            'f' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_f64(&vm.heap) as f32).unwrap_or(0.0);
                    ai += 1;
                    out.extend_from_slice(&v.to_ne_bytes());
                }
            }
            'd' => {
                let limit = if star { args.len().saturating_sub(ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(ai).map(|x| x.to_f64(&vm.heap)).unwrap_or(0.0);
                    ai += 1;
                    out.extend_from_slice(&v.to_ne_bytes());
                }
            }
            'H' => {
                let s = args.get(ai).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
                ai += 1;
                let nibs: Vec<u8> = s.bytes().filter_map(|b| (b as char).to_digit(16).map(|d| d as u8)).collect();
                let mut k = 0;
                while k < nibs.len() {
                    let hi = nibs[k];
                    let lo = nibs.get(k + 1).copied().unwrap_or(0);
                    out.push((hi << 4) | lo);
                    k += 2;
                }
            }
            'x' => {
                for _ in 0..count {
                    out.push(0);
                }
            }
            'X' => {
                let new_len = out.len().saturating_sub(count);
                out.truncate(new_len);
            }
            _ => {}
        }
    }
    out
}

fn perl_unpack(vm: &mut Vm, tmpl: &str, bytes: &[u8]) -> Vec<Value> {
    let chars: Vec<char> = tmpl.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut pos = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        if ch.is_ascii_whitespace() {
            continue;
        }
        let mut star = false;
        let mut count: usize = 1;
        if i < chars.len() && chars[i] == '*' {
            star = true;
            i += 1;
        } else {
            let mut ds = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                ds.push(chars[i]);
                i += 1;
            }
            if !ds.is_empty() {
                count = ds.parse().unwrap_or(1);
            }
        }

        match ch {
            'a' | 'A' | 'Z' => {
                let n = if star { bytes.len().saturating_sub(pos) } else { count.min(bytes.len().saturating_sub(pos)) };
                let slice = &bytes[pos..pos + n];
                pos += n;
                let mut s = String::from_utf8_lossy(slice).into_owned();
                if ch == 'A' {
                    s = s.trim_end_matches(|c| c == ' ' || c == '\0').to_owned();
                } else if ch == 'Z' {
                    if let Some(z) = s.find('\0') {
                        s.truncate(z);
                    }
                }
                out.push(vm.heap.alloc_str(s));
            }
            'C' => {
                let limit = if star { bytes.len().saturating_sub(pos) } else { count };
                for _ in 0..limit {
                    if pos >= bytes.len() { break; }
                    out.push(Value::from_i48_unchecked(bytes[pos] as i64));
                    pos += 1;
                }
            }
            'c' => {
                let limit = if star { bytes.len().saturating_sub(pos) } else { count };
                for _ in 0..limit {
                    if pos >= bytes.len() { break; }
                    out.push(Value::from_i48_unchecked((bytes[pos] as i8) as i64));
                    pos += 1;
                }
            }
            'n' => {
                let limit = if star { bytes.len().saturating_sub(pos) / 2 } else { count };
                for _ in 0..limit {
                    if pos + 2 > bytes.len() { break; }
                    let v = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                    pos += 2;
                    out.push(Value::from_i48_unchecked(v as i64));
                }
            }
            'N' => {
                let limit = if star { bytes.len().saturating_sub(pos) / 4 } else { count };
                for _ in 0..limit {
                    if pos + 4 > bytes.len() { break; }
                    let v = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
                    pos += 4;
                    out.push(Value::from_i48_unchecked(v as i64));
                }
            }
            'v' => {
                let limit = if star { bytes.len().saturating_sub(pos) / 2 } else { count };
                for _ in 0..limit {
                    if pos + 2 > bytes.len() { break; }
                    let v = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                    pos += 2;
                    out.push(Value::from_i48_unchecked(v as i64));
                }
            }
            'V' => {
                let limit = if star { bytes.len().saturating_sub(pos) / 4 } else { count };
                for _ in 0..limit {
                    if pos + 4 > bytes.len() { break; }
                    let v = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
                    pos += 4;
                    out.push(Value::from_i48_unchecked(v as i64));
                }
            }
            'H' => {
                let mut hex = String::new();
                let n = if star { bytes.len().saturating_sub(pos) * 2 } else { count };
                while hex.len() < n && pos < bytes.len() {
                    hex.push_str(&format!("{:02x}", bytes[pos]));
                    pos += 1;
                }
                hex.truncate(n);
                out.push(vm.heap.alloc_str(hex));
            }
            'x' => pos = (pos + count).min(bytes.len()),
            'X' => pos = pos.saturating_sub(count),
            _ => {}
        }
    }
    out
}

fn simple_glob(pat: &str) -> Vec<String> {
    let dir = std::path::Path::new(pat)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_pat = std::path::Path::new(pat)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| pat.to_owned());

    // Convert simple glob `*` and `?` to regex
    let mut rx_s = String::from("^");
    for c in file_pat.chars() {
        match c {
            '*' => rx_s.push_str(".*"),
            '?' => rx_s.push('.'),
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                rx_s.push('\\');
                rx_s.push(c);
            }
            other => rx_s.push(other),
        }
    }
    rx_s.push('$');
    let Ok(rx) = regex::Regex::new(&rx_s) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if rx.is_match(&name) {
            if dir == std::path::Path::new(".") && !pat.starts_with("./") {
                out.push(name);
            } else {
                out.push(dir.join(name).to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

/// Convert Unix epoch seconds to UTC broken-down time (Howard Hinnant civil-from-days).
fn epoch_to_tm(secs: i64) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let wday = (days + 4).rem_euclid(7);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let mday = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mon <= 2 { y + 1 } else { y };
    let yday = doy;
    (sec, min, hour, mday, mon - 1, year - 1900, wday, yday)
}

#[allow(dead_code)]
fn _unused(_: FxHashMap<String, Value>, _: GcId) {}
