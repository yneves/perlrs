use std::fs::File;
use std::io::{BufReader, Cursor, Read, Write};
use std::process::{ChildStdin, ChildStdout};
use std::rc::Rc;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::intern::SymId;
use crate::regex_engine::CompiledRegex;
use crate::value::Value;

/// Stable index into `Heap::slots`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GcId(pub u32);

/// Bacon-Rajan cycle collector colors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GcColor {
    Black,
    Gray,
    White,
    Purple,
}

#[derive(Copy, Clone, Debug)]
pub struct ObjHeader {
    pub rc: u32,
    pub gen: u32,
    pub color: GcColor,
    pub buffered: bool,
    pub destroying: bool,
    pub blessed: Option<SymId>,
}

#[derive(Debug, Default)]
pub struct GlobObj {
    pub package: SymId,
    pub name: SymId,
    pub scalar: Option<GcId>,
    pub array: Option<GcId>,
    pub hash: Option<GcId>,
    pub code: Option<Value>,
    pub io: Option<GcId>,
}

pub enum IoInner {
    Stdin,
    Stdout,
    Stderr,
    File(File),
    ReadBuf(BufReader<File>),
    PipeWrite(ChildStdin),
    PipeRead(ChildStdout),
    InMemoryRead(Cursor<Vec<u8>>),
    InMemoryWrite(Vec<u8>, Option<GcId>), // optional target scalar cell to sync on write/close
    DirRead(Vec<String>, usize),
    Closed,
}

pub struct IoObj {
    pub inner: IoInner,
    pub lineno: u64,
    pub eof: bool,
    pub autoflush: bool,
    pub binmode: bool,
    pub name: String,
    pub mode: String,
    pub pushback: String,
    pub raw_buf: Vec<u8>,
    pub raw_pos: usize,
    pub is_eof_reached: bool,
}

impl IoObj {
    pub fn stdin() -> Self {
        Self {
            inner: IoInner::Stdin,
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            name: "STDIN".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn stdout() -> Self {
        Self {
            inner: IoInner::Stdout,
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            name: "STDOUT".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn stderr() -> Self {
        Self {
            inner: IoInner::Stderr,
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: false,
            name: "STDERR".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn from_file(file: File, name: String, mode: String) -> Self {
        Self {
            inner: IoInner::File(file),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            name,
            mode,
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn from_in_memory_read(data: Vec<u8>) -> Self {
        Self {
            inner: IoInner::InMemoryRead(Cursor::new(data)),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            name: "<scalar>".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn from_in_memory_write(target_cell: Option<GcId>) -> Self {
        Self {
            inner: IoInner::InMemoryWrite(Vec::new(), target_cell),
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: false,
            name: "<scalar>".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            is_eof_reached: false,
        }
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            IoInner::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(data)?;
                if self.autoflush {
                    out.flush()?;
                }
                Ok(data.len())
            }
            IoInner::Stderr => {
                let mut err = std::io::stderr().lock();
                err.write_all(data)?;
                err.flush()?;
                Ok(data.len())
            }
            IoInner::File(f) => {
                f.write_all(data)?;
                if self.autoflush {
                    f.flush()?;
                }
                Ok(data.len())
            }
            IoInner::PipeWrite(p) => {
                p.write_all(data)?;
                if self.autoflush {
                    p.flush()?;
                }
                Ok(data.len())
            }
            IoInner::InMemoryWrite(buf, _) => {
                buf.extend_from_slice(data);
                Ok(data.len())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "filehandle not open for writing",
            )),
        }
    }

    pub fn read_some(&mut self, max: usize) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; max];
        let n = match &mut self.inner {
            IoInner::Stdin => std::io::stdin().lock().read(&mut buf)?,
            IoInner::File(f) => f.read(&mut buf)?,
            IoInner::ReadBuf(r) => r.read(&mut buf)?,
            IoInner::PipeRead(p) => p.read(&mut buf)?,
            IoInner::InMemoryRead(c) => c.read(&mut buf)?,
            _ => 0,
        };
        buf.truncate(n);
        if n == 0 {
            self.eof = true;
        }
        Ok(buf)
    }

    /// Read one record delimited by `irs` (`None` = slurp mode, `Some("")` = paragraph mode).
    pub fn read_record(&mut self, irs: Option<&str>) -> std::io::Result<Option<String>> {
        // Slurp mode ($/ = undef)
        if irs.is_none() {
            let mut all = Vec::new();
            if self.raw_pos < self.raw_buf.len() {
                all.extend_from_slice(&self.raw_buf[self.raw_pos..]);
                self.raw_pos = self.raw_buf.len();
            }
            loop {
                let chunk = self.read_some(65536)?;
                if chunk.is_empty() {
                    break;
                }
                all.extend_from_slice(&chunk);
            }
            if all.is_empty() {
                self.eof = true;
                return Ok(None);
            }
            self.lineno += 1;
            self.eof = true;
            return Ok(Some(String::from_utf8_lossy(&all).into_owned()));
        }

        let sep = irs.unwrap();
        let sep_bytes = sep.as_bytes();
        let mut out = Vec::new();

        // Paragraph mode ($/ = "")
        if sep_bytes.is_empty() {
            // Skip leading blank lines
            loop {
                let line = self.read_delimited(b"\n")?;
                match line {
                    None => {
                        return if out.is_empty() {
                            Ok(None)
                        } else {
                            Ok(Some(String::from_utf8_lossy(&out).into_owned()))
                        };
                    }
                    Some(l) if l == b"\n" && out.is_empty() => continue,
                    Some(l) if l == b"\n" => {
                        out.extend_from_slice(&l);
                        // consume trailing blank lines
                        break;
                    }
                    Some(l) => out.extend_from_slice(&l),
                }
            }
            return Ok(Some(String::from_utf8_lossy(&out).into_owned()));
        }

        match self.read_delimited(sep_bytes)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        }
    }

    fn read_delimited(&mut self, sep: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        let mut result = Vec::new();
        loop {
            if self.raw_pos < self.raw_buf.len() {
                let avail = &self.raw_buf[self.raw_pos..];
                if let Some(pos) = find_subslice(avail, sep) {
                    let take = pos + sep.len();
                    result.extend_from_slice(&avail[..take]);
                    self.raw_pos += take;
                    if self.raw_pos == self.raw_buf.len() {
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                    }
                    self.lineno += 1;
                    return Ok(Some(result));
                }
                result.extend_from_slice(avail);
                self.raw_buf.clear();
                self.raw_pos = 0;
            }

            if self.is_eof_reached {
                self.eof = true;
                return if result.is_empty() {
                    Ok(None)
                } else {
                    self.lineno += 1;
                    Ok(Some(result))
                };
            }

            // Read next chunk directly without extra buffering on interactive stdin
            let chunk_size = if matches!(self.inner, IoInner::Stdin) {
                // Read line-by-line on stdin so interactive/piped IO works smoothly
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    let n = std::io::stdin().lock().read(&mut byte)?;
                    if n == 0 {
                        self.is_eof_reached = true;
                        break;
                    }
                    line.push(byte[0]);
                    if line.ends_with(sep) {
                        break;
                    }
                }
                if line.is_empty() {
                    self.eof = true;
                    return if result.is_empty() {
                        Ok(None)
                    } else {
                        self.lineno += 1;
                        Ok(Some(result))
                    };
                }
                result.extend_from_slice(&line);
                self.lineno += 1;
                return Ok(Some(result));
            } else {
                16384
            };

            let chunk = self.read_some(chunk_size)?;
            if chunk.is_empty() {
                self.is_eof_reached = true;
                if result.is_empty() {
                    return Ok(None);
                } else {
                    self.lineno += 1;
                    return Ok(Some(result));
                }
            }
            self.raw_buf = chunk;
            self.raw_pos = 0;
        }
    }
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() == 1 {
        return haystack.iter().position(|&b| b == needle[0]);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub enum HeapObj {
    Str(String),
    DualVar {
        num: f64,
        iv: Option<i64>,
        str_val: String,
    },
    BigInt(i64),
    /// Mutable cell for `\$x`, captured closure upvalues, and aliased loop vars.
    ScalarCell(Value),
    /// Strong reference to another heap object (blessing lives on the target's ObjHeader).
    Ref(GcId),
    /// Weak reference with slot generation guard to prevent ABA bugs.
    WeakRef(GcId, u32),
    Array(Vec<Value>),
    Hash(FxHashMap<String, Value>),
    Closure {
        func_id: u32,
        upvalues: Vec<GcId>,
        package: SymId,
    },
    Glob(GlobObj),
    Io(IoObj),
    Regex(Rc<CompiledRegex>),
}

impl HeapObj {
    #[inline]
    pub fn is_cycle_candidate(&self) -> bool {
        matches!(
            self,
            HeapObj::Array(_)
                | HeapObj::Hash(_)
                | HeapObj::Ref(_)
                | HeapObj::ScalarCell(_)
                | HeapObj::Closure { .. }
                | HeapObj::Glob(_)
        )
    }

    pub fn for_each_child(&self, mut f: impl FnMut(GcId)) {
        match self {
            HeapObj::ScalarCell(v) => {
                if let Some(id) = v.as_heap() {
                    f(id);
                }
            }
            HeapObj::Ref(t) => f(*t),
            HeapObj::Array(arr) => {
                for v in arr {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
            HeapObj::Hash(map) => {
                for v in map.values() {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
            HeapObj::Closure { upvalues, .. } => {
                for &id in upvalues {
                    f(id);
                }
            }
            HeapObj::Glob(g) => {
                if let Some(id) = g.scalar {
                    f(id);
                }
                if let Some(id) = g.array {
                    f(id);
                }
                if let Some(id) = g.hash {
                    f(id);
                }
                if let Some(v) = g.code {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
                if let Some(id) = g.io {
                    f(id);
                }
            }
            HeapObj::Io(io) => {
                if let IoInner::InMemoryWrite(_, Some(id)) = io.inner {
                    f(id);
                }
            }
            HeapObj::Str(_)
            | HeapObj::DualVar { .. }
            | HeapObj::BigInt(_)
            | HeapObj::WeakRef(_, _)
            | HeapObj::Regex(_) => {}
        }
    }

    pub fn reftype_str(&self) -> &'static str {
        match self {
            HeapObj::Str(_) | HeapObj::DualVar { .. } | HeapObj::BigInt(_) | HeapObj::ScalarCell(_) => "SCALAR",
            HeapObj::Ref(_) | HeapObj::WeakRef(_, _) => "REF",
            HeapObj::Array(_) => "ARRAY",
            HeapObj::Hash(_) => "HASH",
            HeapObj::Closure { .. } => "CODE",
            HeapObj::Glob(_) => "GLOB",
            HeapObj::Io(_) => "IO",
            HeapObj::Regex(_) => "Regexp",
        }
    }
}

pub struct Slot {
    pub header: ObjHeader,
    pub obj: HeapObj,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct GcStats {
    pub total_allocs: u64,
    pub total_frees: u64,
    pub live_objects: u64,
    pub peak_live_objects: u64,
    pub cycles_collected: u64,
    pub cycle_runs: u64,
    pub destroys_run: u64,
    pub live_string_bytes: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct PendingDestroy {
    pub id: GcId,
    pub cyclic: bool,
}

/// Slab-backed heap with immediate reference counting, Bacon-Rajan cycle collection,
/// generational weak references, and deterministic `DESTROY` scheduling.
pub struct Heap {
    slots: Vec<Option<Slot>>,
    free_list: Vec<u32>,
    generations: Vec<u32>,
    purple_roots: Vec<GcId>,
    cycle_threshold: usize,
    pub pending_destroys: Vec<PendingDestroy>,
    pub stats: GcStats,
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

impl Heap {
    pub fn new() -> Self {
        Self {
            slots: Vec::with_capacity(256),
            free_list: Vec::new(),
            generations: Vec::with_capacity(256),
            purple_roots: Vec::with_capacity(256),
            cycle_threshold: 1024,
            pending_destroys: Vec::new(),
            stats: GcStats::default(),
        }
    }

    #[inline]
    pub fn alloc(&mut self, obj: HeapObj) -> GcId {
        if let HeapObj::Str(ref s) = obj {
            self.stats.live_string_bytes += s.capacity() as u64;
        }
        let id = if let Some(idx) = self.free_list.pop() {
            let gen = self.generations[idx as usize].wrapping_add(1);
            self.generations[idx as usize] = gen;
            self.slots[idx as usize] = Some(Slot {
                header: ObjHeader {
                    rc: 1,
                    gen,
                    color: GcColor::Black,
                    buffered: false,
                    destroying: false,
                    blessed: None,
                },
                obj,
            });
            GcId(idx)
        } else {
            let idx = self.slots.len() as u32;
            self.generations.push(1);
            self.slots.push(Some(Slot {
                header: ObjHeader {
                    rc: 1,
                    gen: 1,
                    color: GcColor::Black,
                    buffered: false,
                    destroying: false,
                    blessed: None,
                },
                obj,
            }));
            GcId(idx)
        };
        self.stats.total_allocs += 1;
        self.stats.live_objects += 1;
        if self.stats.live_objects > self.stats.peak_live_objects {
            self.stats.peak_live_objects = self.stats.live_objects;
        }
        id
    }

    #[inline]
    pub fn alloc_str(&mut self, s: String) -> Value {
        Value::from_heap(self.alloc(HeapObj::Str(s)))
    }

    #[inline]
    pub fn alloc_str_slice(&mut self, s: &str) -> Value {
        self.alloc_str(s.to_owned())
    }

    #[inline]
    pub fn alloc_ref(&mut self, target: GcId) -> Value {
        self.retain_id(target);
        Value::from_heap(self.alloc(HeapObj::Ref(target)))
    }

    #[inline]
    pub fn alloc_weak_ref(&mut self, target: GcId) -> Value {
        let gen = self.slot_gen(target);
        Value::from_heap(self.alloc(HeapObj::WeakRef(target, gen)))
    }

    #[inline]
    pub fn alloc_cell(&mut self, v: Value) -> GcId {
        self.retain(v);
        self.alloc(HeapObj::ScalarCell(v))
    }

    #[inline]
    pub fn slot_gen(&self, id: GcId) -> u32 {
        self.generations.get(id.0 as usize).copied().unwrap_or(0)
    }

    #[inline]
    pub fn is_alive_gen(&self, id: GcId, gen: u32) -> bool {
        if let Some(Some(slot)) = self.slots.get(id.0 as usize) {
            slot.header.gen == gen
        } else {
            false
        }
    }

    #[inline]
    pub fn get(&self, id: GcId) -> Option<&HeapObj> {
        self.slots
            .get(id.0 as usize)
            .and_then(|s| s.as_ref().map(|slot| &slot.obj))
    }

    #[inline]
    pub fn get_mut(&mut self, id: GcId) -> Option<&mut HeapObj> {
        self.slots
            .get_mut(id.0 as usize)
            .and_then(|s| s.as_mut().map(|slot| &mut slot.obj))
    }

    #[inline]
    pub fn slot(&self, id: GcId) -> Option<&Slot> {
        self.slots.get(id.0 as usize).and_then(|s| s.as_ref())
    }

    #[inline]
    pub fn slot_mut(&mut self, id: GcId) -> Option<&mut Slot> {
        self.slots.get_mut(id.0 as usize).and_then(|s| s.as_mut())
    }

    #[inline]
    pub fn blessed(&self, id: GcId) -> Option<SymId> {
        self.slot(id).and_then(|s| s.header.blessed)
    }

    #[inline]
    pub fn set_blessed(&mut self, id: GcId, pkg: Option<SymId>) {
        if let Some(slot) = self.slot_mut(id) {
            slot.header.blessed = pkg;
        }
    }

    #[inline]
    pub fn reftype_str(&self, id: GcId) -> &'static str {
        self.get(id).map(|o| o.reftype_str()).unwrap_or("SCALAR")
    }

    #[inline]
    pub fn rc_of(&self, id: GcId) -> u32 {
        self.slot(id).map(|s| s.header.rc).unwrap_or(0)
    }

    /// Account for string capacity growth when mutating a `HeapObj::Str` in place.
    pub fn update_str_bytes(&mut self, old_cap: usize, new_cap: usize) {
        if new_cap >= old_cap {
            self.stats.live_string_bytes += (new_cap - old_cap) as u64;
        } else {
            self.stats.live_string_bytes = self
                .stats
                .live_string_bytes
                .saturating_sub((old_cap - new_cap) as u64);
        }
    }

    /// Update a `ScalarCell`'s contained value, retaining the new and releasing the old.
    #[inline]
    pub fn cell_set(&mut self, cell_id: GcId, new_val: Value) {
        self.retain(new_val);
        let old = if let Some(HeapObj::ScalarCell(inner)) = self.get_mut(cell_id) {
            let old = *inner;
            *inner = new_val;
            Some(old)
        } else {
            None
        };
        if let Some(old_v) = old {
            self.release(old_v);
        } else {
            self.release(new_val);
        }
    }

    #[inline]
    pub fn cell_get(&self, cell_id: GcId) -> Value {
        if let Some(HeapObj::ScalarCell(v)) = self.get(cell_id) {
            *v
        } else {
            Value::UNDEF
        }
    }

    #[inline]
    pub fn retain(&mut self, v: Value) {
        if let Some(id) = v.as_heap() {
            self.retain_id(id);
        }
    }

    #[inline]
    pub fn retain_id(&mut self, id: GcId) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.rc = slot.header.rc.saturating_add(1);
            slot.header.color = GcColor::Black;
        }
    }

    #[inline]
    pub fn release(&mut self, v: Value) {
        if let Some(id) = v.as_heap() {
            self.release_id(id);
        }
    }

    /// Release a strong reference to `id`.
    /// Immediately frees acyclic objects when `rc == 0` (scheduling `DESTROY` for blessed objects).
    /// Marks surviving container objects `Purple` for Bacon-Rajan cycle collection.
    pub fn release_id(&mut self, id: GcId) {
        let mut stack = vec![id];
        while let Some(cur) = stack.pop() {
            let action = match self.slots.get_mut(cur.0 as usize) {
                Some(Some(slot)) => {
                    if slot.header.rc == 0 {
                        continue;
                    }
                    slot.header.rc -= 1;
                    if slot.header.rc == 0 {
                        if slot.header.blessed.is_some() && !slot.header.destroying {
                            // Keep alive until VM runs $obj->DESTROY() deterministically.
                            slot.header.destroying = true;
                            slot.header.rc = 1;
                            slot.header.color = GcColor::Black;
                            2 // schedule destroy
                        } else {
                            1 // free now
                        }
                    } else {
                        if slot.obj.is_cycle_candidate()
                            && slot.header.color != GcColor::Purple
                            && !slot.header.buffered
                        {
                            slot.header.color = GcColor::Purple;
                            slot.header.buffered = true;
                            3 // push purple
                        } else {
                            0
                        }
                    }
                }
                _ => 0,
            };

            match action {
                1 => {
                    if let Some(slot) = self.slots[cur.0 as usize].take() {
                        if let HeapObj::Str(ref s) = slot.obj {
                            self.stats.live_string_bytes = self
                                .stats
                                .live_string_bytes
                                .saturating_sub(s.capacity() as u64);
                        }
                        slot.obj.for_each_child(|child| stack.push(child));
                        self.generations[cur.0 as usize] =
                            self.generations[cur.0 as usize].wrapping_add(1);
                        self.free_list.push(cur.0);
                        self.stats.total_frees += 1;
                        self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
                    }
                }
                2 => {
                    self.pending_destroys.push(PendingDestroy {
                        id: cur,
                        cyclic: false,
                    });
                }
                3 => {
                    self.purple_roots.push(cur);
                }
                _ => {}
            }
        }
    }

    /// Finish destroying a blessed object after its `DESTROY` method has run.
    pub fn finish_destroy(&mut self, pending: PendingDestroy) {
        self.stats.destroys_run += 1;
        if pending.cyclic {
            // Break outgoing edges of a cyclic blessed object so the cycle collapses immediately.
            let children = if let Some(Some(slot)) = self.slots.get_mut(pending.id.0 as usize) {
                let mut kids = Vec::new();
                slot.obj.for_each_child(|c| kids.push(c));
                let old = std::mem::replace(&mut slot.obj, HeapObj::BigInt(0));
                if let HeapObj::Str(ref s) = old {
                    self.stats.live_string_bytes = self
                        .stats
                        .live_string_bytes
                        .saturating_sub(s.capacity() as u64);
                }
                kids
            } else {
                Vec::new()
            };
            self.release_id(pending.id);
            for child in children {
                self.release_id(child);
            }
        } else {
            self.release_id(pending.id);
        }
    }

    /// Automatically run cycle collection when purple roots exceed threshold.
    #[inline]
    pub fn maybe_collect_cycles(&mut self) -> usize {
        if self.purple_roots.len() >= self.cycle_threshold {
            let collected = self.collect_cycles();
            // Dynamically adapt threshold to avoid thrashing on live cyclic graphs
            if self.purple_roots.is_empty() && collected == 0 {
                self.cycle_threshold = (self.cycle_threshold * 2).min(65_536);
            } else if collected > 0 {
                self.cycle_threshold = (self.cycle_threshold / 2).max(1024);
            }
            collected
        } else {
            0
        }
    }

    /// Run a full Bacon-Rajan 3-phase cycle collection pass.
    /// Returns the number of cyclic objects reclaimed (or scheduled for `DESTROY`).
    pub fn collect_cycles(&mut self) -> usize {
        if self.purple_roots.is_empty() {
            return 0;
        }
        self.stats.cycle_runs += 1;

        // Take current purple roots
        let roots = std::mem::take(&mut self.purple_roots);
        let mut live_roots = Vec::with_capacity(roots.len());

        // Phase 1: Mark Gray — tentatively subtract internal references in purple subgraphs.
        for id in roots {
            let is_purple = match self.slot(id) {
                Some(s) => s.header.color == GcColor::Purple,
                None => false,
            };
            if is_purple {
                self.mark_gray(id);
                live_roots.push(id);
            } else if let Some(s) = self.slot_mut(id) {
                s.header.buffered = false;
            }
        }

        // Phase 2: Scan — anything with rc > 0 after subtracting internal edges is externally live.
        for &id in &live_roots {
            self.scan(id);
        }

        // Phase 3: Collect White set.
        let mut white_set = Vec::new();
        let mut white_lookup = FxHashSet::default();
        for &id in &live_roots {
            if let Some(s) = self.slot_mut(id) {
                s.header.buffered = false;
            }
            self.gather_white(id, &mut white_set, &mut white_lookup);
        }

        if white_set.is_empty() {
            return 0;
        }

        let has_undestroyed_blessed = white_set.iter().any(|&id| {
            self.slot(id)
                .map(|s| s.header.blessed.is_some() && !s.header.destroying)
                .unwrap_or(false)
        });

        let collected_count = white_set.len();

        if !has_undestroyed_blessed {
            // Fast path: no blessed objects need DESTROY.
            // Release all edges from white_set to non-white objects, then free all white slots.
            let mut external_releases = Vec::new();
            for &id in &white_set {
                if let Some(slot) = self.slots[id.0 as usize].take() {
                    if let HeapObj::Str(ref s) = slot.obj {
                        self.stats.live_string_bytes = self
                            .stats
                            .live_string_bytes
                            .saturating_sub(s.capacity() as u64);
                    }
                    slot.obj.for_each_child(|child| {
                        if !white_lookup.contains(&child.0) {
                            external_releases.push(child);
                        }
                    });
                    self.generations[id.0 as usize] =
                        self.generations[id.0 as usize].wrapping_add(1);
                    self.free_list.push(id.0);
                    self.stats.total_frees += 1;
                    self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
                    self.stats.cycles_collected += 1;
                }
            }
            for ext in external_releases {
                self.release_id(ext);
            }
        } else {
            // Blessed objects exist in this unreachable cycle.
            // Restore internal refcounts so objects stay intact while DESTROY executes.
            let mut restore_edges = Vec::new();
            for &id in &white_set {
                if let Some(slot) = self.slot_mut(id) {
                    slot.header.color = GcColor::Black;
                    slot.obj.for_each_child(|child| {
                        if white_lookup.contains(&child.0) {
                            restore_edges.push(child);
                        }
                    });
                }
            }
            for child in restore_edges {
                if let Some(slot) = self.slot_mut(child) {
                    slot.header.rc = slot.header.rc.saturating_add(1);
                }
            }
            // Schedule each undestroyed blessed object in the cycle for deterministic DESTROY.
            for &id in &white_set {
                let schedule = if let Some(slot) = self.slot_mut(id) {
                    if slot.header.blessed.is_some() && !slot.header.destroying {
                        slot.header.destroying = true;
                        slot.header.rc = slot.header.rc.saturating_add(1);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if schedule {
                    self.pending_destroys.push(PendingDestroy {
                        id,
                        cyclic: true,
                    });
                }
            }
        }

        collected_count
    }

    fn mark_gray(&mut self, root: GcId) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let children = match self.slot_mut(id) {
                Some(slot) if slot.header.color != GcColor::Gray => {
                    slot.header.color = GcColor::Gray;
                    let mut kids = Vec::new();
                    slot.obj.for_each_child(|c| kids.push(c));
                    kids
                }
                _ => continue,
            };
            for child in children {
                if let Some(cslot) = self.slot_mut(child) {
                    cslot.header.rc = cslot.header.rc.saturating_sub(1);
                    if cslot.header.color != GcColor::Gray {
                        stack.push(child);
                    }
                }
            }
        }
    }

    fn scan(&mut self, root: GcId) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let (rc, is_gray, children) = match self.slot(id) {
                Some(slot) => {
                    if slot.header.color != GcColor::Gray {
                        continue;
                    }
                    let mut kids = Vec::new();
                    slot.obj.for_each_child(|c| kids.push(c));
                    (slot.header.rc, true, kids)
                }
                None => continue,
            };
            if !is_gray {
                continue;
            }
            if rc > 0 {
                self.scan_black(id);
            } else {
                if let Some(slot) = self.slot_mut(id) {
                    slot.header.color = GcColor::White;
                }
                for child in children {
                    stack.push(child);
                }
            }
        }
    }

    fn scan_black(&mut self, root: GcId) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let children = match self.slot_mut(id) {
                Some(slot) => {
                    slot.header.color = GcColor::Black;
                    let mut kids = Vec::new();
                    slot.obj.for_each_child(|c| kids.push(c));
                    kids
                }
                None => continue,
            };
            for child in children {
                if let Some(cslot) = self.slot_mut(child) {
                    cslot.header.rc = cslot.header.rc.saturating_add(1);
                    if cslot.header.color != GcColor::Black {
                        stack.push(child);
                    }
                }
            }
        }
    }

    fn gather_white(
        &mut self,
        root: GcId,
        white_set: &mut Vec<GcId>,
        white_lookup: &mut FxHashSet<u32>,
    ) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let children = match self.slot_mut(id) {
                Some(slot) if slot.header.color == GcColor::White => {
                    slot.header.color = GcColor::Black;
                    if white_lookup.insert(id.0) {
                        white_set.push(id);
                    }
                    let mut kids = Vec::new();
                    slot.obj.for_each_child(|c| kids.push(c));
                    kids
                }
                _ => continue,
            };
            for child in children {
                stack.push(child);
            }
        }
    }

    /// Force-reclaim any remaining non-blessed cyclic garbage at shutdown or test checkpoint.
    /// Also reports how many objects are still live.
    pub fn drain_all_cycles(&mut self) -> usize {
        let mut total = 0;
        for _ in 0..8 {
            if self.purple_roots.is_empty() {
                break;
            }
            let c = self.collect_cycles();
            if c == 0 {
                break;
            }
            total += c;
        }
        total
    }

    pub fn purple_len(&self) -> usize {
        self.purple_roots.len()
    }
}
