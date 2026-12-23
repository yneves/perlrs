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
pub(crate) const TAG_SSTR_TOP_BASE: u64 = 0xFFF8;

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

    /// True if value is defined (everything except `undef`).
    #[inline]
    pub fn is_defined(self, heap: &Heap) -> bool {
        if self.is_undef() {
            return false;
        }
        if self.is_false_singleton() || self.is_small_str() {
            return true;
        }
        if let Some(id) = self.as_heap() {
            if let Some(HeapObj::ScalarCell(inner)) = heap.get(id) {
                return inner.is_defined(heap);
            }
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
            return f != 0.0 && !f.is_nan();
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => false,
                Some(HeapObj::Str(s)) => !s.is_empty() && s != "0",
                Some(HeapObj::DualVar { str_val, .. }) => !str_val.is_empty() && str_val != "0",
                Some(HeapObj::BigInt(i)) => *i != 0,
                Some(HeapObj::ScalarCell(inner)) => inner.is_truthy(heap),
                Some(HeapObj::Ref(_))
                | Some(HeapObj::WeakRef(_, _))
                | Some(HeapObj::Array(_))
                | Some(HeapObj::Hash(_))
                | Some(HeapObj::Closure { .. })
                | Some(HeapObj::Glob(_))
                | Some(HeapObj::Io(_))
                | Some(HeapObj::Regex(_)) => true,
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
            let f = perl_str_to_f64(s);
            return if f.is_finite() { float_to_i64(f) } else { 0 };
        }
        if let Some(id) = self.as_heap() {
            return match heap.get(id) {
                None => 0,
                Some(HeapObj::Str(s)) => {
                    let f = perl_str_to_f64(s);
                    if f.is_finite() {
                        float_to_i64(f)
                    } else {
                        0
                    }
                }
                Some(HeapObj::DualVar { iv, num, .. }) => iv.unwrap_or_else(|| float_to_i64(*num)),
                Some(HeapObj::BigInt(i)) => *i as i64,
                Some(HeapObj::ScalarCell(inner)) => inner.to_i64(heap),
                Some(_) => id.0 as i64 + 0x1000_0000,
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
                Some(HeapObj::Ref(target)) => Cow::Owned(format_ref(*target, heap, interner)),
                Some(HeapObj::WeakRef(target, gen)) => {
                    if heap.is_alive_gen(*target, *gen) {
                        Cow::Owned(format_ref(*target, heap, interner))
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
                Some(HeapObj::Closure { .. }) => Cow::Owned(format!("CODE(0x{:x})", id.0 as usize + 0x1000_0000)),
                Some(HeapObj::Io(_)) => Cow::Owned(format!("GLOB(0x{:x})", id.0 as usize + 0x1000_0000)),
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
        return Some(0);
    }
    let (neg, digs) = if b[0] == b'-' {
        (true, &b[1..])
    } else if b[0] == b'+' {
        (false, &b[1..])
    } else {
        (false, b)
    };
    if digs.is_empty() || digs.len() > 20 {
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
        return Some(0);
    }
    let (neg, digs) = if b[0] == b'-' {
        (true, &b[1..])
    } else if b[0] == b'+' {
        (false, &b[1..])
    } else {
        (false, b)
    };
    if digs.is_empty() || digs.len() > 18 {
        return None;
    }
    let mut acc: i64 = 0;
    for &d in digs {
        if !d.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((d - b'0') as i64)?;
    }
    if neg { acc.checked_neg() } else { Some(acc) }
}

impl Value {

    /// True if value is numeric (not just a string that parses as a number).
    #[inline]
    pub fn is_numeric_value(self, heap: &Heap) -> bool {
        if self.is_inline_int() || self.is_float() {
            return true;
        }
        if let Some(id) = self.as_heap() {
            return matches!(heap.get(id), Some(HeapObj::BigInt(_)));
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
        return if f.is_sign_negative() {
            "-0".to_owned()
        } else {
            "0".to_owned()
        };
    }
    let abs = f.abs();
    // Perl uses scientific notation for very small or very large numbers (>= 1e15 or < 1e-4)
    if (1e-4..1e15).contains(&abs) {
        // Format with up to 15 significant digits cleanly
        let s = format!("{:.15}", f);
        let s = if abs >= 1.0 {
            let digits_before = (abs.log10().floor() as usize) + 1;
            let frac = 15usize.saturating_sub(digits_before);
            format!("{:.prec$}", f, prec = frac)
        } else {
            s
        };
        if s.contains('.') {
            let trimmed = s.trim_end_matches('0').trim_end_matches('.');
            if trimmed == "-0" {
                "-0".to_owned()
            } else {
                trimmed.to_owned()
            }
        } else {
            s
        }
    } else {
        let s = format!("{:.14e}", f);
        if let Some(e_pos) = s.find('e') {
            let mantissa = s[..e_pos].trim_end_matches('0').trim_end_matches('.');
            let exp_str = &s[e_pos + 1..];
            let exp: i32 = exp_str.parse().unwrap_or(0);
            if exp >= 0 {
                format!("{}e+{:02}", mantissa, exp)
            } else {
                format!("{}e-{:02}", mantissa, -exp)
            }
        } else {
            s
        }
    }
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
    if rest.len() >= 3 {
        let low3 = [
            rest[0].to_ascii_lowercase(),
            rest[1].to_ascii_lowercase(),
            rest[2].to_ascii_lowercase(),
        ];
        if &low3 == b"inf" {
            return if neg { f64::NEG_INFINITY } else { f64::INFINITY };
        }
        if &low3 == b"nan" {
            return f64::NAN;
        }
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
    let rest_lower = String::from_utf8_lossy(&bytes[i..]).to_ascii_lowercase();
    if rest_lower == "inf" || rest_lower == "infinity" || rest_lower == "nan" {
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
