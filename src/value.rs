use std::borrow::Cow;
use std::fmt;

use crate::gc::{GcId, Heap, HeapObj};
use crate::intern::Interner;

/// Canonical quiet NaN used for actual floating-point NaN values.
/// Bit 50 is 0 so it never collides with our tagged value space (0x7FFC..0x7FFF).
pub const CANON_NAN: u64 = 0x7FF8_0000_0000_0000;

/// Mask checking the top 14 bits to distinguish tagged payloads from IEEE-754 floats.
const TAG_PREFIX_MASK: u64 = 0xFFFC_0000_0000_0000;
const TAG_PREFIX: u64 = 0x7FFC_0000_0000_0000;

const TAG_MASK: u64 = 0xFFFF_0000_0000_0000;
const TAG_UNDEF: u64 = 0x7FFC_0000_0000_0000;
const TAG_FALSE: u64 = 0x7FFC_0000_0000_0001; // classic Perl boolean false: "" / 0 / falsy (zero heap alloc!)
const TAG_INT: u64 = 0x7FFD_0000_0000_0000;
const TAG_HEAP: u64 = 0x7FFE_0000_0000_0000;
/// Inline 0..=6 byte UTF-8 small string in the negative quiet-NaN space:
/// top 16 bits = `0xFFF8 + len` (`len` in `0..=6`), low 48 bits = up to 6 UTF-8 bytes little-endian.
/// Zero collision with IEEE-754 floats (`-Inf` is `0xFFF0_...`, NaNs canonicalized to `0x7FF8_...`).
const TAG_SSTR_BASE: u64 = 0xFFF8_0000_0000_0000;
pub const TAG_SSTR_TOP_BASE: u64 = 0xFFF8;

const PAYLOAD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Minimum signed 48-bit integer representable inline.
pub const INT48_MIN: i64 = -(1i64 << 47);
/// Maximum signed 48-bit integer representable inline.
pub const INT48_MAX: i64 = (1i64 << 47) - 1;

/// 64-bit NaN-boxed Perl scalar value.
///
/// Layout:
/// - Any normal `f64` (including `+/-Inf`, `-0.0`, canonical NaN `0x7FF8_...`).
/// - `0x7FFC_0000_0000_0000`: `undef`
/// - `0x7FFD_xxxx_xxxx_xxxx`: 48-bit two's-complement signed integer
/// - `0x7FFE_0000_xxxx_xxxx`: `GcId(u32)` heap slot index
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Value(pub u64);

impl Default for Value {
    #[inline]
    fn default() -> Self {
        Self::UNDEF
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_undef() {
            write!(f, "Value::Undef")
        } else if self.is_false_singleton() {
            write!(f, "Value::False")
        } else if let Some(i) = self.as_inline_int() {
            write!(f, "Value::Int({i})")
        } else if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            write!(f, "Value::SStr({s:?})")
        } else if let Some(id) = self.as_heap() {
            write!(f, "Value::Heap({})", id.0)
        } else {
            write!(f, "Value::Float({})", f64::from_bits(self.0))
        }
    }
}

impl Value {
    pub const UNDEF: Value = Value(TAG_UNDEF);
    pub const FALSE: Value = Value(TAG_FALSE);
    pub const ZERO: Value = Value(TAG_INT);
    pub const ONE: Value = Value(TAG_INT | 1);

    #[inline]
    pub const fn from_undef() -> Self {
        Self::UNDEF
    }

    #[inline]
    pub fn from_bool(b: bool) -> Self {
        // In classic Perl, true is 1 and false is "" (or 0 in numeric context).
        // We represent boolean false as undef/0? No, for comparisons classic Perl
        // uses 1 for true and "" (or 0) for false. Callers wanting "" can allocate "".
        if b {
            Self::ONE
        } else {
            Self::ZERO
        }
    }

    #[inline]
    pub fn from_f64(n: f64) -> Self {
        if n.is_nan() {
            Value(CANON_NAN)
        } else {
            Value(n.to_bits())
        }
    }

    #[inline]
    pub fn from_i48_unchecked(i: i64) -> Self {
        Value(TAG_INT | ((i as u64) & PAYLOAD_MASK))
    }

    #[inline]
    pub fn from_i64(i: i64, heap: &mut Heap) -> Self {
        if (INT48_MIN..=INT48_MAX).contains(&i) {
            Self::from_i48_unchecked(i)
        } else {
            let id = heap.alloc(HeapObj::BigInt(i as i128));
            Self::from_heap(id)
        }
    }

    pub fn from_i128(i: i128, heap: &mut Heap) -> Self {
        if i >= INT48_MIN as i128 && i <= INT48_MAX as i128 {
            Self::from_i48_unchecked(i as i64)
        } else {
            let id = heap.alloc(HeapObj::BigInt(i));
            Self::from_heap(id)
        }
    }

    #[inline]
    pub fn from_i64_or_f64(i: i64) -> Self {
        if (INT48_MIN..=INT48_MAX).contains(&i) {
            Self::from_i48_unchecked(i)
        } else {
            Self::from_f64(i as f64)
        }
    }

    #[inline]
    pub const fn from_heap(id: GcId) -> Self {
        Value(TAG_HEAP | (id.0 as u64))
    }

    #[inline]
    pub fn from_small_str(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        let len = bytes.len();
        if len > 6 {
            return None;
        }
        Some(unsafe { Self::from_small_bytes_unchecked(bytes) })
    }

    /// Pack 0..=6 UTF-8 bytes directly into an inline `TAG_SSTR` `Value`.
    /// Caller must ensure `bytes.len() <= 6` and valid UTF-8.
    #[inline]
    pub unsafe fn from_small_bytes_unchecked(bytes: &[u8]) -> Self {
        let mut raw = [0u8; 8];
        let len = bytes.len();
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), raw.as_mut_ptr(), len);
        let tag = (TAG_SSTR_TOP_BASE as u16) + (len as u16);
        let tb = tag.to_le_bytes();
        raw[6] = tb[0];
        raw[7] = tb[1];
        Value(u64::from_le_bytes(raw))
    }

    #[inline]
    pub const fn is_small_str(self) -> bool {
        self.0 >= TAG_SSTR_BASE
    }

    #[inline]
    pub fn as_small_str(self) -> Option<([u8; 6], usize)> {
        if !self.is_small_str() {
            return None;
        }
        let len = ((self.0 >> 48).wrapping_sub(TAG_SSTR_TOP_BASE)) as usize;
        if len > 6 {
            return None;
        }
        let le = self.0.to_le_bytes();
        Some(([le[0], le[1], le[2], le[3], le[4], le[5]], len))
    }

    #[inline]
    pub const fn is_tagged(self) -> bool {
        ((self.0 & TAG_PREFIX_MASK) == TAG_PREFIX) || (self.0 >= TAG_SSTR_BASE)
    }

    #[inline]
    pub const fn is_float(self) -> bool {
        !self.is_tagged()
    }

    #[inline]
    pub const fn is_undef(self) -> bool {
        self.0 == TAG_UNDEF
    }

    #[inline]
    pub const fn is_false_singleton(self) -> bool {
        self.0 == TAG_FALSE
    }

    #[inline]
    pub const fn is_inline_int(self) -> bool {
        (self.0 & TAG_MASK) == TAG_INT
    }

    #[inline]
    pub const fn is_heap(self) -> bool {
        (self.0 & TAG_MASK) == TAG_HEAP
    }

    #[inline]
    pub const fn as_inline_int(self) -> Option<i64> {
        if self.is_inline_int() {
            let raw = (self.0 & PAYLOAD_MASK) as i64;
            // Sign-extend from 48 bits to 64 bits
            Some((raw << 16) >> 16)
        } else {
            None
        }
    }

    #[inline]
    pub const fn as_float(self) -> Option<f64> {
        if self.is_float() {
            Some(f64::from_bits(self.0))
        } else {
            None
        }
    }

    #[inline]
    pub const fn as_heap(self) -> Option<GcId> {
        if self.is_heap() {
            Some(GcId((self.0 & 0xFFFF_FFFF) as u32))
        } else {
            None
        }
    }

    /// True if value is defined (everything except `undef` and dead `WeakRef`).
    #[inline]
    pub fn is_defined(self, heap: &Heap) -> bool {
        if self.is_undef() {
            return false;
        }
        if self.is_false_singleton() || self.is_small_str() {
            return true;
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => false,
                Some(HeapObj::ScalarCell(inner)) => inner.is_defined(heap),
                Some(HeapObj::WeakRef(t, gen)) => heap.is_alive_gen(*t, *gen),
                _ => true,
            };
        }
        true
    }

    /// Exact classic Perl 5 truthiness:
    /// ONLY `undef`, `0`, `0.0`, `""`, and `"0"` are false.
    /// Everything else (`"00"`, `"0.0"`, `" "`, `"false"`, `[]`, `{}`) is true!
    #[inline]
    pub fn is_truthy(self, heap: &Heap) -> bool {
        if self.is_undef() || self.is_false_singleton() {
            return false;
        }
        if let Some((bytes, len)) = self.as_small_str() {
            return len > 0 && !(len == 1 && bytes[0] == b'0');
        }
        if let Some(i) = self.as_inline_int() {
            return i != 0;
        }
        if let Some(f) = self.as_float() {
            return f != 0.0;
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => false,
                Some(HeapObj::Str(s)) => !s.is_empty() && s != "0",
                Some(HeapObj::DualVar { str_val, .. }) => !str_val.is_empty() && str_val != "0",
                Some(HeapObj::BigInt(i)) => *i != 0,
                Some(HeapObj::ScalarCell(inner)) => inner.is_truthy(heap),
                Some(HeapObj::WeakRef(t, gen)) => heap.is_alive_gen(*t, *gen),
                Some(HeapObj::Ref(_))
                | Some(HeapObj::Array(_))
                | Some(HeapObj::Hash(_))
                | Some(HeapObj::Closure { .. })
                | Some(HeapObj::Glob(_))
                | Some(HeapObj::Io(_))
                | Some(HeapObj::Regex(_)) => true,
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => false,
            };
        }
        false
    }

    /// Convert to exact `f64` following Perl 5 string-to-number coercion rules.
    #[inline]
    pub fn to_f64(self, heap: &Heap) -> f64 {
        if let Some(i) = self.as_inline_int() {
            return i as f64;
        }
        if let Some(f) = self.as_float() {
            return f;
        }
        if self.is_undef() || self.is_false_singleton() {
            return 0.0;
        }
        if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            return perl_str_to_f64(s);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => 0.0,
                Some(HeapObj::Str(s)) => perl_str_to_f64(s),
                Some(HeapObj::DualVar { num, .. }) => *num,
                Some(HeapObj::BigInt(i)) => *i as f64,
                Some(HeapObj::ScalarCell(inner)) => inner.to_f64(heap),
                Some(HeapObj::Ref(t)) => t.0 as f64 + (0x1000_0000 as f64),
                Some(HeapObj::WeakRef(t, gen)) if heap.is_alive_gen(*t, *gen) => t.0 as f64 + (0x1000_0000 as f64),
                Some(HeapObj::Regex(_)) | Some(HeapObj::Glob(_)) => 0.0,
                // References numify to their address/id in Perl 5
                Some(_) => id.0 as f64 + (0x1000_0000 as f64),
            };
        }
        0.0
    }

    /// Convert to `i64` following Perl 5 rules.
    #[inline]
    pub fn to_i64(self, heap: &Heap) -> i64 {
        if let Some(i) = self.as_inline_int() {
            return i;
        }
        if let Some(f) = self.as_float() {
            return float_to_i64(f);
        }
        if self.is_undef() || self.is_false_singleton() {
            return 0;
        }
        if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            return perl_str_to_i64(s);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => 0,
                Some(HeapObj::Str(s)) => perl_str_to_i64(s),
                Some(HeapObj::DualVar { iv, num, .. }) => iv.unwrap_or_else(|| float_to_i64(*num)),
                Some(HeapObj::BigInt(i)) => *i as i64,
                Some(HeapObj::ScalarCell(inner)) => inner.to_i64(heap),
                Some(HeapObj::Ref(t)) => t.0 as i64 + 0x1000_0000,
                Some(HeapObj::WeakRef(t, gen)) if heap.is_alive_gen(*t, *gen) => t.0 as i64 + 0x1000_0000,
                Some(HeapObj::Regex(_)) | Some(HeapObj::Glob(_)) => 0,
                Some(_) => id.0 as i64 + 0x1000_0000,
            };
        }
        0
    }

    /// Convert to `u64` (unsigned Perl UV) following Perl 5 rules.
    #[inline]
    pub fn to_u64(self, heap: &Heap) -> u64 {
        if let Some(i) = self.as_inline_int() {
            return i as u64;
        }
        if let Some(f) = self.as_float() {
            return float_to_u64(f);
        }
        if self.is_undef() || self.is_false_singleton() {
            return 0;
        }
        if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            return perl_str_to_u64(s);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => 0,
                Some(HeapObj::Str(s)) => perl_str_to_u64(s),
                Some(HeapObj::DualVar { iv, num, .. }) => {
                    if let Some(i) = iv {
                        *i as u64
                    } else {
                        float_to_u64(*num)
                    }
                }
                Some(HeapObj::BigInt(i)) => {
                    if *i >= 0 {
                        (*i as u128).min(u64::MAX as u128) as u64
                    } else {
                        *i as i64 as u64
                    }
                }
                Some(HeapObj::ScalarCell(inner)) => inner.to_u64(heap),
                Some(HeapObj::Ref(t)) => (t.0 as u64).wrapping_add(0x1000_0000),
                Some(HeapObj::WeakRef(t, gen)) if heap.is_alive_gen(*t, *gen) => (t.0 as u64).wrapping_add(0x1000_0000),
                Some(HeapObj::Regex(_)) | Some(HeapObj::Glob(_)) => 0,
                Some(_) => (id.0 as u64).wrapping_add(0x1000_0000),
            };
        }
        0
    }

    /// Convert to a Perl string representation (zero-copy for plain `HeapObj::Str`).
    pub fn to_perl_string<'a>(self, heap: &'a Heap, interner: &Interner) -> Cow<'a, str> {
        if self.is_undef() || self.is_false_singleton() {
            return Cow::Borrowed("");
        }
        if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            return Cow::Owned(s.to_owned());
        }
        if let Some(i) = self.as_inline_int() {
            return Cow::Owned(i.to_string());
        }
        if let Some(f) = self.as_float() {
            return Cow::Owned(format_perl_float(f));
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => Cow::Borrowed(""),
                Some(HeapObj::Str(s)) => Cow::Borrowed(s.as_str()),
                Some(HeapObj::DualVar { str_val, .. }) => Cow::Borrowed(str_val.as_str()),
                Some(HeapObj::BigInt(i)) => Cow::Owned(i.to_string()),
                Some(HeapObj::ScalarCell(inner)) => inner.to_perl_string(heap, interner),
                Some(HeapObj::Ref(target)) => Cow::Owned(format_ref_or_regex(*target, heap, interner)),
                Some(HeapObj::WeakRef(target, gen)) => {
                    if heap.is_alive_gen(*target, *gen) {
                        Cow::Owned(format_ref_or_regex(*target, heap, interner))
                    } else {
                        Cow::Borrowed("")
                    }
                }
                Some(HeapObj::Regex(rx)) => Cow::Owned(rx.to_perl_string()),
                Some(HeapObj::Glob(g)) => {
                    Cow::Owned(format!("*{}::{}", interner.resolve(g.package), interner.resolve(g.name)))
                }
                Some(HeapObj::Array(_)) => Cow::Owned(format!("ARRAY(0x{:x})", id.0 as usize + 0x1000_0000)),
                Some(HeapObj::Hash(_)) => Cow::Owned(format!("HASH(0x{:x})", id.0 as usize + 0x1000_0000)),
                Some(HeapObj::Closure { .. }) => Cow::Owned(format_ref(id, heap, interner)),
                Some(HeapObj::Io(_)) => Cow::Owned(format!("GLOB(0x{:x})", id.0 as usize + 0x1000_0000)),
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => Cow::Borrowed(""),
            };
        }
        Cow::Borrowed("")
    }

    pub fn looks_like_number(self, heap: &Heap) -> bool {
        if self.is_inline_int() || self.is_float() {
            return true;
        }
        if self.is_undef() || self.is_false_singleton() {
            return false;
        }
        if let Some((bytes, len)) = self.as_small_str() {
            let s = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
            return perl_looks_like_number(s);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                Some(HeapObj::BigInt(_)) | Some(HeapObj::DualVar { .. }) => true,
                Some(HeapObj::Str(s)) => perl_looks_like_number(s),
                Some(HeapObj::ScalarCell(inner)) => inner.looks_like_number(heap),
                _ => false,
            };
        }
        false
    }

    /// True if value is a reference (strong or live weak ref).
    #[inline]
    pub fn as_ref_target(self, heap: &Heap) -> Option<GcId> {
        let id = self.as_heap()?;
        match heap.get(id)? {
            HeapObj::Ref(t) => Some(*t),
            HeapObj::WeakRef(t, gen) if heap.is_alive_gen(*t, *gen) => Some(*t),
            HeapObj::ScalarCell(inner) => inner.as_ref_target(heap),
            _ => None,
        }
    }

    /// Returns the target `GcId` for references (`Ref`/`WeakRef`) as well as directly
    /// heap-allocated blessable objects (`Closure`, `Regex`) that Perl represents as references
    /// without an intermediate `HeapObj::Ref` wrapper.
    #[inline]
    pub fn as_blessable_or_target(self, heap: &Heap) -> Option<GcId> {
        let id = self.as_heap()?;
        match heap.get(id)? {
            HeapObj::Ref(t) => Some(*t),
            HeapObj::WeakRef(t, gen) if heap.is_alive_gen(*t, *gen) => Some(*t),
            HeapObj::Closure { .. } | HeapObj::Regex(_) | HeapObj::Io(_) => Some(id),
            HeapObj::ScalarCell(inner) => inner.as_blessable_or_target(heap),
            _ => None,
        }
    }

    /// Dereference a `ScalarCell` if present, otherwise return `self`.
    #[inline]
    pub fn deref_cell(self, heap: &Heap) -> Value {
        if let Some(id) = self.as_heap() {
            if let Some(HeapObj::ScalarCell(inner)) = heap.get(id) {
                return *inner;
            }
        }
        self
    }

    /// Check if value is a plain integer (inline 48-bit or BigInt).
    #[inline]
    pub fn as_exact_int(self, heap: &Heap) -> Option<i64> {
        if let Some(i) = self.as_inline_int() {
            Some(i)
        } else if let Some(id) = self.as_heap() {
            match heap.get(id) {
                Some(HeapObj::BigInt(i)) => i64::try_from(*i).ok(),
                Some(HeapObj::ScalarCell(inner)) => inner.as_exact_int(heap),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Parse exact signed 64-bit integer from inline int, BigInt, undef/false (`0`),
    /// or pure decimal string (up to 18 digits, no decimal point/exponent).
    #[inline]
    pub fn as_exact_i64(self, heap: &Heap) -> Option<i64> {
        if let Some(i) = self.as_inline_int() {
            return Some(i);
        }
        if self.is_undef() || self.is_false_singleton() {
            return Some(0);
        }
        if let Some((bytes, len)) = self.as_small_str() {
            return parse_exact_i64_bytes(&bytes[..len]);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                Some(HeapObj::BigInt(i)) => i64::try_from(*i).ok(),
                Some(HeapObj::DualVar { iv: Some(i), .. }) => Some(*i),
                Some(HeapObj::Str(s)) => parse_exact_i64_bytes(s.as_bytes()),
                Some(HeapObj::ScalarCell(inner)) => inner.as_exact_i64(heap),
                _ => None,
            };
        }
        None
    }

    /// Parse exact signed 128-bit integer (covers full Perl IV + UV 64-bit range!).
    #[inline]
    pub fn as_exact_i128(self, heap: &Heap) -> Option<i128> {
        if let Some(i) = self.as_inline_int() {
            return Some(i as i128);
        }
        if self.is_undef() || self.is_false_singleton() {
            return Some(0);
        }
        if let Some((bytes, len)) = self.as_small_str() {
            return parse_exact_i128_bytes(&bytes[..len]);
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                Some(HeapObj::BigInt(i)) => Some(*i),
                Some(HeapObj::DualVar { iv: Some(i), .. }) => Some(*i as i128),
                Some(HeapObj::Str(s)) => parse_exact_i128_bytes(s.as_bytes()),
                Some(HeapObj::ScalarCell(inner)) => inner.as_exact_i128(heap),
                _ => None,
            };
        }
        None
    }
}

#[inline]
fn parse_exact_i128_bytes(bytes: &[u8]) -> Option<i128> {
    let b = bytes.trim_ascii();
    if b.is_empty() {
        return None;
    }
    let (neg, mut digs) = if b[0] == b'-' {
        (true, &b[1..])
    } else if b[0] == b'+' {
        (false, &b[1..])
    } else {
        (false, b)
    };
    if digs.is_empty() {
        return None;
    }
    while digs.len() > 1 && digs[0] == b'0' {
        digs = &digs[1..];
    }
    if digs.len() > 20 {
        return None;
    }
    let mut acc: i128 = 0;
    for &c in digs {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as i128)?;
    }
    let v = if neg { -acc } else { acc };
    if v >= i64::MIN as i128 && v <= u64::MAX as i128 {
        Some(v)
    } else {
        None
    }
}

#[inline]
fn parse_exact_i64_bytes(bytes: &[u8]) -> Option<i64> {
    let b = bytes.trim_ascii();
    if b.is_empty() {
        return None;
    }
    let (neg, mut digs) = if b[0] == b'-' {
        (true, &b[1..])
    } else if b[0] == b'+' {
        (false, &b[1..])
    } else {
        (false, b)
    };
    if digs.is_empty() {
        return None;
    }
    while digs.len() > 1 && digs[0] == b'0' {
        digs = &digs[1..];
    }
    if digs.len() > 19 {
        return None;
    }
    let mut acc: i128 = 0;
    for &d in digs {
        if !d.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (d - b'0') as i128;
    }
    let v = if neg { -acc } else { acc };
    i64::try_from(v).ok()
}

impl Value {

    /// True if value is numeric (not just a string that parses as a number).
    #[inline]
    pub fn is_numeric_value(self, heap: &Heap) -> bool {
        if self.is_inline_int() || self.is_float() {
            return true;
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                Some(HeapObj::BigInt(_)) => true,
                Some(HeapObj::ScalarCell(inner)) => inner.is_numeric_value(heap),
                _ => false,
            };
        }
        false
    }
}

#[inline]
fn float_to_i64(f: f64) -> i64 {
    if f.is_nan() {
        0
    } else if f >= i64::MAX as f64 {
        i64::MAX
    } else if f <= i64::MIN as f64 {
        i64::MIN
    } else {
        f as i64
    }
}

#[inline]
fn float_to_u64(f: f64) -> u64 {
    if !f.is_finite() {
        return if f.is_sign_positive() && f.is_infinite() {
            u64::MAX
        } else {
            0
        };
    }
    if f >= 0.0 {
        if f >= 18446744073709551616.0 {
            u64::MAX
        } else {
            f as u64
        }
    } else {
        float_to_i64(f) as u64
    }
}

/// Extract an exact integer prefix `(neg, unsigned_value)` when the string starts with
/// optional ASCII whitespace, optional `+`/`-`, and ASCII digits NOT followed by `.`, `e`, `E`,
/// or `#` (which may denote floats, exponents, or `1#INF`/`1#IND`).
#[inline]
fn parse_perl_int_prefix(s: &str) -> Option<(bool, u64)> {
    let bytes = s.trim_start().as_bytes();
    if bytes.is_empty() {
        return Some((false, 0));
    }
    let mut i = 0;
    let neg = if bytes[i] == b'-' {
        i += 1;
        true
    } else if bytes[i] == b'+' {
        i += 1;
        false
    } else {
        false
    };
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    if i < bytes.len() {
        match bytes[i] {
            b'.' | b'#' => return None,
            b'e' | b'E' => {
                let mut j = i + 1;
                if j < bytes.len() && (bytes[j] == b'+' || bytes[j] == b'-') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j].is_ascii_digit() {
                    return None;
                }
            }
            _ => {}
        }
    }
    let mut acc: u64 = 0;
    for &b in &bytes[start..i] {
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some((neg, acc))
}

#[inline]
fn perl_str_to_i64(s: &str) -> i64 {
    if let Some((neg, u)) = parse_perl_int_prefix(s) {
        if neg {
            if u >= (i64::MIN as u64) {
                return i64::MIN;
            }
            return (u as i64).wrapping_neg();
        }
        return u as i64;
    }
    let f = perl_str_to_f64(s);
    if f.is_finite() {
        float_to_i64(f)
    } else {
        0
    }
}

#[inline]
fn perl_str_to_u64(s: &str) -> u64 {
    if let Some((neg, u)) = parse_perl_int_prefix(s) {
        if neg {
            if u >= (i64::MIN as u64) {
                return i64::MIN as u64;
            }
            return (u as i64).wrapping_neg() as u64;
        }
        return u;
    }
    float_to_u64(perl_str_to_f64(s))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn format_ref_or_regex(target: GcId, heap: &Heap, interner: &Interner) -> String {
    match heap.get(target) {
        Some(HeapObj::Regex(rx)) => rx.to_perl_string(),
        Some(HeapObj::ScalarCell(inner)) => {
            if let Some(HeapObj::Regex(rx)) = inner.as_heap().and_then(|cid| heap.get(cid)) {
                rx.to_perl_string()
            } else {
                format_ref(target, heap, interner)
            }
        }
        _ => format_ref(target, heap, interner),
    }
}

pub fn format_ref(target: GcId, heap: &Heap, interner: &Interner) -> String {
    let reftype = heap.reftype_str(target);
    let addr = target.0 as usize + 0x1000_0000;
    if let Some(pkg) = heap.blessed(target) {
        format!("{}={}(0x{:x})", interner.resolve(pkg), reftype, addr)
    } else {
        format!("{}(0x{:x})", reftype, addr)
    }
}

/// Format an f64 the way Perl 5 does (%.15g semantics without trailing zeros).
pub fn format_perl_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_owned();
    }
    if f.is_infinite() {
        return if f.is_sign_positive() {
            "Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    if f == 0.0 {
        return "0".to_owned();
    }
    // Single-pass exact %.15g formatting from Rust's rounded 15-sig-fig scientific output.
    // Rounding before choosing fixed vs scientific avoids boundary bugs at 1e-4 and 1e15
    // and preserves all 15 significant digits for values in [1e-4, 1.0).
    let neg = f.is_sign_negative();
    let s = format!("{:.14e}", f.abs());
    let Some(e_pos) = s.find('e') else {
        return if neg { format!("-{}", s) } else { s };
    };
    let exp: i32 = s[e_pos + 1..].parse().unwrap_or(0);
    let mant = &s[..e_pos];
    // Collect the 15 rounded significant digits without the decimal point.
    let mut digits = [0u8; 16];
    let mut n_dig = 0usize;
    for &b in mant.as_bytes() {
        if b != b'.' && n_dig < digits.len() {
            digits[n_dig] = b;
            n_dig += 1;
        }
    }
    while n_dig > 1 && digits[n_dig - 1] == b'0' {
        n_dig -= 1;
    }
    let sig = unsafe { std::str::from_utf8_unchecked(&digits[..n_dig]) };
    let mut out = String::with_capacity(24);
    if neg {
        out.push('-');
    }
    if (-4..15).contains(&exp) {
        if exp < 0 {
            out.push_str("0.");
            for _ in 0..(-exp - 1) {
                out.push('0');
            }
            out.push_str(sig);
        } else {
            let int_digits = (exp as usize) + 1;
            if int_digits >= n_dig {
                out.push_str(sig);
                for _ in 0..(int_digits - n_dig) {
                    out.push('0');
                }
            } else {
                out.push_str(&sig[..int_digits]);
                out.push('.');
                out.push_str(&sig[int_digits..]);
            }
        }
    } else {
        out.push(digits[0] as char);
        if n_dig > 1 {
            out.push('.');
            out.push_str(&sig[1..]);
        }
        if exp >= 0 {
            out.push_str(&format!("e+{:02}", exp));
        } else {
            out.push_str(&format!("e-{:02}", -exp));
        }
    }
    out
}

#[inline]
fn parse_perl_special_f64_prefix(rest: &[u8], neg: bool) -> Option<f64> {
    let b0 = *rest.first()?;
    if b0 != b'i' && b0 != b'I' && b0 != b'n' && b0 != b'N' && b0 != b'q' && b0 != b'Q'
        && b0 != b's' && b0 != b'S' && b0 != b'1'
    {
        return None;
    }
    if b0 == b'1' {
        let b1 = *rest.get(1)?;
        if b1 != b'#' && !(b1 == b'.' && rest.get(2) == Some(&b'#')) {
            return None;
        }
    }
    parse_perl_special_f64_prefix_cold(rest, neg)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn parse_perl_special_f64_prefix_cold(rest: &[u8], neg: bool) -> Option<f64> {
    if rest.len() >= 3 {
        if rest[..3].eq_ignore_ascii_case(b"inf") {
            return Some(if neg { f64::NEG_INFINITY } else { f64::INFINITY });
        }
        if rest[..3].eq_ignore_ascii_case(b"nan") {
            return Some(f64::NAN);
        }
    }
    if rest.len() >= 4
        && (rest[..4].eq_ignore_ascii_case(b"qnan") || rest[..4].eq_ignore_ascii_case(b"snan"))
    {
        return Some(f64::NAN);
    }
    if let Some(tail) = rest.strip_prefix(b"1.#").or_else(|| rest.strip_prefix(b"1#")) {
        if tail.len() >= 3 {
            if tail[..3].eq_ignore_ascii_case(b"inf") {
                return Some(if neg { f64::NEG_INFINITY } else { f64::INFINITY });
            }
            if tail[..3].eq_ignore_ascii_case(b"ind") || tail[..3].eq_ignore_ascii_case(b"nan") {
                return Some(f64::NAN);
            }
        }
        if tail.len() >= 4
            && (tail[..4].eq_ignore_ascii_case(b"qnan")
                || tail[..4].eq_ignore_ascii_case(b"snan"))
        {
            return Some(f64::NAN);
        }
    }
    None
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_perl_special_f64_exact(rest: &[u8]) -> bool {
    if rest.eq_ignore_ascii_case(b"inf")
        || rest.eq_ignore_ascii_case(b"infinity")
        || rest.eq_ignore_ascii_case(b"nan")
        || rest.eq_ignore_ascii_case(b"nanq")
        || rest.eq_ignore_ascii_case(b"nans")
        || rest.eq_ignore_ascii_case(b"qnan")
        || rest.eq_ignore_ascii_case(b"snan")
    {
        return true;
    }
    if rest.last() == Some(&b')') {
        let inner_opt = if rest.len() >= 6 && rest[..4].eq_ignore_ascii_case(b"nan(") {
            Some(&rest[4..rest.len() - 1])
        } else if rest.len() >= 7
            && (rest[..5].eq_ignore_ascii_case(b"nanq(")
                || rest[..5].eq_ignore_ascii_case(b"nans(")
                || rest[..5].eq_ignore_ascii_case(b"qnan(")
                || rest[..5].eq_ignore_ascii_case(b"snan("))
        {
            Some(&rest[5..rest.len() - 1])
        } else {
            None
        };
        if let Some(inner) = inner_opt {
            if !inner.is_empty()
                && (inner.iter().all(|b| b.is_ascii_digit())
                    || (inner.len() >= 3
                        && inner[0] == b'0'
                        && (inner[1] == b'x' || inner[1] == b'X')
                        && inner[2..].iter().all(|b| b.is_ascii_hexdigit())))
            {
                return true;
            }
        }
    }
    if let Some(tail) = rest.strip_prefix(b"1.#").or_else(|| rest.strip_prefix(b"1#")) {
        if tail.len() >= 4
            && (tail[..4].eq_ignore_ascii_case(b"qnan")
                || tail[..4].eq_ignore_ascii_case(b"snan")
                || tail[..4].eq_ignore_ascii_case(b"nanq")
                || tail[..4].eq_ignore_ascii_case(b"nans"))
            && tail[4..].iter().all(|&b| b == b'0')
        {
            return true;
        }
        if tail.len() >= 3
            && (tail[..3].eq_ignore_ascii_case(b"inf")
                || tail[..3].eq_ignore_ascii_case(b"ind")
                || tail[..3].eq_ignore_ascii_case(b"nan"))
            && tail[3..].iter().all(|&b| b == b'0')
        {
            return true;
        }
    }
    false
}

/// Classic Perl 5 string-to-number prefix parsing.
/// Skips leading whitespace, parses optional sign, digits, decimal, and exponent.
/// Special strings "inf", "infinity", "nan" are recognized case-insensitively.
pub fn perl_str_to_f64(s: &str) -> f64 {
    let bytes = s.trim_start().as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut i = 0;
    let neg = if bytes[i] == b'-' {
        i += 1;
        true
    } else if bytes[i] == b'+' {
        i += 1;
        false
    } else {
        false
    };
    let rest = &bytes[i..];
    if let Some(special) = parse_perl_special_f64_prefix(rest, neg) {
        return special;
    }

    let start = i;
    let mut has_digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digits = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digits = true;
            i += 1;
        }
    }
    if !has_digits {
        return 0.0;
    }
    let mut end = i;
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let mut j = i + 1;
        if j < bytes.len() && (bytes[j] == b'+' || bytes[j] == b'-') {
            j += 1;
        }
        let exp_start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > exp_start {
            end = j;
        }
    }
    let num_str = unsafe { std::str::from_utf8_unchecked(&bytes[start..end]) };
    let val = num_str.parse::<f64>().unwrap_or(0.0);
    if neg { -val } else { val }
}

/// Classic Perl `Scalar::Util::looks_like_number` semantics for strings.
pub fn perl_looks_like_number(s: &str) -> bool {
    let bytes = s.trim().as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        i += 1;
    }
    if i >= bytes.len() {
        return false;
    }
    if is_perl_special_f64_exact(&bytes[i..]) {
        return true;
    }
    let mut has_digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digits = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digits = true;
            i += 1;
        }
    }
    if !has_digits {
        return false;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len()
}

/// Classic Perl 5 magical string auto-increment (`'a' -> 'b'`, `'z' -> 'aa'`, `'A9' -> 'B0'`).
/// Returns `Some(next)` if the string matches `/^[a-zA-Z]*[0-9]*$/` (non-empty).
pub fn perl_str_inc(s: &str) -> Option<String> {
    if s.is_empty() {
        return Some("1".to_owned());
    }
    let bytes = s.as_bytes();
    // Must be optional ASCII letters followed by optional ASCII digits
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
        idx += 1;
    }
    let letter_end = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx != bytes.len() {
        return None;
    }
    let mut out = bytes.to_vec();
    let mut carry = true;
    for i in (0..out.len()).rev() {
        if !carry {
            break;
        }
        let c = out[i];
        if i >= letter_end {
            if c == b'9' {
                out[i] = b'0';
            } else {
                out[i] = c + 1;
                carry = false;
            }
        } else if c == b'z' {
            out[i] = b'a';
        } else if c == b'Z' {
            out[i] = b'A';
        } else {
            out[i] = c + 1;
            carry = false;
        }
    }
    if carry {
        let first = out[0];
        let prefix = if first.is_ascii_lowercase() {
            b'a'
        } else if first.is_ascii_uppercase() {
            b'A'
        } else {
            b'1'
        };
        out.insert(0, prefix);
    }
    Some(unsafe { String::from_utf8_unchecked(out) })
}

#[inline]
fn str_to_perl_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        if u <= 0xFF {
            out.push(u as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// Classic Perl 5 stringwise bitwise operators:
/// `op`: `0` = `&` (truncates to min byte len), `1` = `|` (zero-extends to max len),
/// `2` = `^` (zero-extends to max len), `3` = `~` (inverts every byte of `a`).
/// Preserves raw `0x80..=0xFF` bytes losslessly as Latin-1 chars (`b as char`),
/// matching `pack`/`unpack` and lexer `\xHH` conventions.
pub fn perl_str_bitwise(op: u8, a: &str, b: &str) -> String {
    if a.is_ascii() && (op == 3 || b.is_ascii()) {
        let ab = a.as_bytes();
        let bb = b.as_bytes();
        match op {
            0 => {
                let len = ab.len().min(bb.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    out.push(ab[i] & bb[i]);
                }
                return unsafe { String::from_utf8_unchecked(out) };
            }
            1 => {
                let len = ab.len().max(bb.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    let av = ab.get(i).copied().unwrap_or(0);
                    let bv = bb.get(i).copied().unwrap_or(0);
                    out.push(av | bv);
                }
                return unsafe { String::from_utf8_unchecked(out) };
            }
            2 => {
                let len = ab.len().max(bb.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    let av = ab.get(i).copied().unwrap_or(0);
                    let bv = bb.get(i).copied().unwrap_or(0);
                    out.push(av ^ bv);
                }
                return unsafe { String::from_utf8_unchecked(out) };
            }
            3 => {
                let mut out = String::with_capacity(ab.len() * 2);
                for &x in ab {
                    out.push((!x) as char);
                }
                return out;
            }
            _ => return String::new(),
        }
    }

    let ab = str_to_perl_bytes(a);
    match op {
        0 => {
            let bb = str_to_perl_bytes(b);
            let len = ab.len().min(bb.len());
            let mut out = String::with_capacity(len);
            for i in 0..len {
                out.push((ab[i] & bb[i]) as char);
            }
            out
        }
        1 => {
            let bb = str_to_perl_bytes(b);
            let len = ab.len().max(bb.len());
            let mut out = String::with_capacity(len);
            for i in 0..len {
                let av = ab.get(i).copied().unwrap_or(0);
                let bv = bb.get(i).copied().unwrap_or(0);
                out.push((av | bv) as char);
            }
            out
        }
        2 => {
            let bb = str_to_perl_bytes(b);
            let len = ab.len().max(bb.len());
            let mut out = String::with_capacity(len);
            for i in 0..len {
                let av = ab.get(i).copied().unwrap_or(0);
                let bv = bb.get(i).copied().unwrap_or(0);
                out.push((av ^ bv) as char);
            }
            out
        }
        3 => {
            let mut out = String::with_capacity(ab.len() * 2);
            for &x in &ab {
                out.push((!x) as char);
            }
            out
        }
        _ => String::new(),
    }
}

/// Unicode full casefolding (`fc` / `\F` per Perl 5 / Unicode CaseFolding.txt C+F).
pub fn perl_fc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    perl_fc_unicode(s)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn perl_fc_unicode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\u{00B5}' => out.push('\u{03BC}'),            // µ -> μ
            '\u{00DF}' | '\u{1E9E}' => out.push_str("ss"), // ß / ẞ -> ss
            '\u{0130}' => out.push_str("i\u{0307}"),       // İ -> i̇
            '\u{0149}' => out.push_str("\u{02BC}n"),       // ŉ
            '\u{017F}' => out.push('s'),                   // ſ -> s
            '\u{01F0}' => out.push_str("j\u{030C}"),       // ǰ
            '\u{0345}' => out.push('\u{03B9}'),            // combining ypogegrammeni -> ι
            '\u{0390}' => out.push_str("\u{03B9}\u{0308}\u{0301}"), // ΐ
            '\u{03B0}' => out.push_str("\u{03C5}\u{0308}\u{0301}"), // ΰ
            '\u{03C2}' => out.push('\u{03C3}'),            // ς (final sigma) -> σ
            '\u{03D0}' => out.push('\u{03B2}'),            // ϐ -> β
            '\u{03D1}' => out.push('\u{03B8}'),            // ϑ -> θ
            '\u{03D5}' => out.push('\u{03C6}'),            // ϕ -> φ
            '\u{03D6}' => out.push('\u{03C0}'),            // ϖ -> π
            '\u{03F0}' => out.push('\u{03BA}'),            // ϰ -> κ
            '\u{03F1}' => out.push('\u{03C1}'),            // ϱ -> ρ
            '\u{03F4}' => out.push('\u{03B8}'),            // ϴ -> θ
            '\u{03F5}' => out.push('\u{03B5}'),            // ϵ -> ε
            '\u{0587}' => out.push_str("\u{0565}\u{0582}"), // և -> եւ
            // Historic Cyrillic lowercase variants
            '\u{1C80}' => out.push('\u{0432}'),
            '\u{1C81}' => out.push('\u{0434}'),
            '\u{1C82}' => out.push('\u{043E}'),
            '\u{1C83}' => out.push('\u{0441}'),
            '\u{1C84}' | '\u{1C85}' => out.push('\u{0442}'),
            '\u{1C86}' => out.push('\u{044A}'),
            '\u{1C87}' => out.push('\u{0463}'),
            '\u{1C88}' => out.push('\u{A64B}'),
            '\u{1E96}' => out.push_str("h\u{0331}"),       // ẖ
            '\u{1E97}' => out.push_str("t\u{0308}"),       // ẗ
            '\u{1E98}' => out.push_str("w\u{030A}"),       // ẘ
            '\u{1E99}' => out.push_str("y\u{030A}"),       // ẙ
            '\u{1E9A}' => out.push_str("a\u{02BE}"),       // ẚ
            '\u{1E9B}' => out.push('\u{1E61}'),            // ẛ -> ṡ
            '\u{1F50}' => out.push_str("\u{03C5}\u{0313}"), // ὐ
            '\u{1F52}' => out.push_str("\u{03C5}\u{0313}\u{0300}"),
            '\u{1F54}' => out.push_str("\u{03C5}\u{0313}\u{0301}"),
            '\u{1F56}' => out.push_str("\u{03C5}\u{0313}\u{0342}"),
            '\u{1F80}'..='\u{1F87}' => {
                let base = char::from_u32(0x1F00 + (c as u32 - 0x1F80)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1F88}'..='\u{1F8F}' => {
                let base = char::from_u32(0x1F00 + (c as u32 - 0x1F88)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1F90}'..='\u{1F97}' => {
                let base = char::from_u32(0x1F20 + (c as u32 - 0x1F90)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1F98}'..='\u{1F9F}' => {
                let base = char::from_u32(0x1F20 + (c as u32 - 0x1F98)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1FA0}'..='\u{1FA7}' => {
                let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA0)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1FA8}'..='\u{1FAF}' => {
                let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA8)).unwrap();
                out.push(base);
                out.push('\u{03B9}');
            }
            '\u{1FB2}' => out.push_str("\u{1F70}\u{03B9}"),
            '\u{1FB3}' | '\u{1FBC}' => out.push_str("\u{03B1}\u{03B9}"),
            '\u{1FB4}' => out.push_str("\u{03AC}\u{03B9}"),
            '\u{1FB6}' => out.push_str("\u{03B1}\u{0342}"),
            '\u{1FB7}' => out.push_str("\u{03B1}\u{0342}\u{03B9}"),
            '\u{1FBE}' => out.push('\u{03B9}'),
            '\u{1FC2}' => out.push_str("\u{1F74}\u{03B9}"),
            '\u{1FC3}' | '\u{1FCC}' => out.push_str("\u{03B7}\u{03B9}"),
            '\u{1FC4}' => out.push_str("\u{03AE}\u{03B9}"),
            '\u{1FC6}' => out.push_str("\u{03B7}\u{0342}"),
            '\u{1FC7}' => out.push_str("\u{03B7}\u{0342}\u{03B9}"),
            '\u{1FD2}' => out.push_str("\u{03B9}\u{0308}\u{0300}"),
            '\u{1FD3}' => out.push_str("\u{03B9}\u{0308}\u{0301}"),
            '\u{1FD6}' => out.push_str("\u{03B9}\u{0342}"),
            '\u{1FD7}' => out.push_str("\u{03B9}\u{0308}\u{0342}"),
            '\u{1FE2}' => out.push_str("\u{03C5}\u{0308}\u{0300}"),
            '\u{1FE3}' => out.push_str("\u{03C5}\u{0308}\u{0301}"),
            '\u{1FE4}' => out.push_str("\u{03C1}\u{0313}"),
            '\u{1FE6}' => out.push_str("\u{03C5}\u{0342}"),
            '\u{1FE7}' => out.push_str("\u{03C5}\u{0308}\u{0342}"),
            '\u{1FF2}' => out.push_str("\u{1F7C}\u{03B9}"),
            '\u{1FF3}' | '\u{1FFC}' => out.push_str("\u{03C9}\u{03B9}"),
            '\u{1FF4}' => out.push_str("\u{03CE}\u{03B9}"),
            '\u{1FF6}' => out.push_str("\u{03C9}\u{0342}"),
            '\u{1FF7}' => out.push_str("\u{03C9}\u{0342}\u{03B9}"),
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            '\u{FB13}' => out.push_str("\u{0574}\u{0576}"),
            '\u{FB14}' => out.push_str("\u{0574}\u{0565}"),
            '\u{FB15}' => out.push_str("\u{0574}\u{056B}"),
            '\u{FB16}' => out.push_str("\u{057E}\u{0576}"),
            '\u{FB17}' => out.push_str("\u{0574}\u{056D}"),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}
