//! Kani formal verification harnesses for `perlrs` 64-bit NaN-boxed `Value` invariants.
//!
//! Mirrors `src/value.rs` constants and bit-layout operations verbatim so that
//! `kani proofs/kani/value_nanbox.rs` exhaustively verifies bijection, tag disjointness,
//! 48-bit signed integer round-trip, and inline `SmallStr` (`len <= 6`) bounds safety.
//!
//! Gated with `#[cfg(kani)]` so standard `rustc --crate-type lib --edition 2021`
//! parses and type-checks this file cleanly even without `cargo-kani` installed.

/// Canonical quiet NaN used for IEEE-754 floating-point NaN values.
pub const CANON_NAN: u64 = 0x7FF8_0000_0000_0000;

/// Mask checking the top 14 bits to distinguish tagged payloads from IEEE-754 floats.
pub const TAG_PREFIX_MASK: u64 = 0xFFFC_0000_0000_0000;
pub const TAG_PREFIX: u64 = 0x7FFC_0000_0000_0000;

pub const TAG_MASK: u64 = 0xFFFF_0000_0000_0000;
pub const TAG_UNDEF: u64 = 0x7FFC_0000_0000_0000;
pub const TAG_FALSE: u64 = 0x7FFC_0000_0000_0001;
pub const TAG_INT: u64 = 0x7FFD_0000_0000_0000;
pub const TAG_HEAP: u64 = 0x7FFE_0000_0000_0000;
pub const TAG_SSTR_BASE: u64 = 0xFFF8_0000_0000_0000;
pub const TAG_SSTR_TOP_BASE: u64 = 0xFFF8;

pub const PAYLOAD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Minimum signed 48-bit integer representable inline (`-2^47`).
pub const INT48_MIN: i64 = -(1i64 << 47);
/// Maximum signed 48-bit integer representable inline (`2^47 - 1`).
pub const INT48_MAX: i64 = (1i64 << 47) - 1;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GcId(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Value(u64);

impl Value {
    pub const UNDEF: Value = Value(TAG_UNDEF);
    pub const FALSE: Value = Value(TAG_FALSE);
    pub const ZERO: Value = Value(TAG_INT);
    pub const ONE: Value = Value(TAG_INT | 1);

    #[inline(always)]
    pub const fn to_bits(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn from_raw_bits(bits: u64) -> Self {
        Self(bits)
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
    pub const fn from_i48(i: i64) -> Option<Self> {
        if i >= INT48_MIN && i <= INT48_MAX {
            Some(Value(TAG_INT | ((i as u64) & PAYLOAD_MASK)))
        } else {
            None
        }
    }

    #[inline]
    pub const fn from_heap(id: GcId) -> Self {
        Value(TAG_HEAP | (id.0 as u64))
    }

    /// Pack 0..=6 valid UTF-8 bytes into an inline `TAG_SSTR` `Value`.
    /// Returns `None` if `bytes.len() > 6` or `bytes` is not valid UTF-8.
    #[inline]
    pub fn from_small_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 6 {
            return None;
        }
        core::str::from_utf8(bytes).ok()?;
        // SAFETY: `bytes.len() <= 6` and `bytes` was just validated as UTF-8.
        Some(unsafe { Self::from_small_bytes_unchecked(bytes) })
    }

    /// Pack 0..=6 UTF-8 bytes directly into an inline `TAG_SSTR` `Value`.
    /// Panics in all build profiles if `bytes.len() > 6`.
    #[inline]
    pub unsafe fn from_small_bytes_unchecked(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= 6);
        let mut raw = [0u8; 8];
        let len = bytes.len();
        raw[..len].copy_from_slice(bytes);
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
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For every possible 64-bit pattern, all tag predicates are pairwise disjoint
    /// and `is_tagged()` is the exact boolean complement of `is_float()`.
    #[kani::proof]
    fn verify_tag_disjointness_exhaustive() {
        let bits: u64 = kani::any();
        let v = Value::from_raw_bits(bits);

        let count = (v.is_float() as u8)
            + (v.is_undef() as u8)
            + (v.is_false_singleton() as u8)
            + (v.is_inline_int() as u8)
            + (v.is_heap() as u8)
            + (v.is_small_str() as u8);

        assert!(count <= 1, "NaN-box value tags must be pairwise disjoint");
        assert_eq!(v.is_tagged(), !v.is_float());
        assert_eq!(v.as_float().is_some(), v.is_float());
        assert_eq!(v.as_inline_int().is_some(), v.is_inline_int());
        assert_eq!(v.as_heap().is_some(), v.is_heap());
        if let Some((_, len)) = v.as_small_str() {
            assert!(v.is_small_str());
            assert!(len <= 6);
        }
    }

    /// `Value::from_f64` never collides with any tagged space: non-NaN floats
    /// round-trip bit-for-bit, and every NaN canonicalizes to `CANON_NAN`.
    #[kani::proof]
    fn verify_f64_nanbox_bijection() {
        let bits: u64 = kani::any();
        let f = f64::from_bits(bits);
        let v = Value::from_f64(f);

        assert!(v.is_float());
        assert!(!v.is_tagged());
        assert!(!v.is_undef());
        assert!(!v.is_false_singleton());
        assert!(!v.is_inline_int());
        assert!(!v.is_heap());
        assert!(!v.is_small_str());

        let decoded = v.as_float().unwrap();
        if f.is_nan() {
            assert_eq!(v.to_bits(), CANON_NAN);
            assert!(decoded.is_nan());
        } else {
            assert_eq!(v.to_bits(), bits);
            assert_eq!(decoded.to_bits(), bits);
        }
    }

    /// `Value::from_i48` accepts exactly `INT48_MIN..=INT48_MAX`, is disjoint from
    /// every other tag, and round-trips losslessly through `as_inline_int()`.
    #[kani::proof]
    fn verify_i48_roundtrip_and_bounds() {
        let i: i64 = kani::any();
        let in_range = i >= INT48_MIN && i <= INT48_MAX;
        match Value::from_i48(i) {
            Some(v) => {
                assert!(in_range);
                assert!(v.is_inline_int());
                assert!(v.is_tagged());
                assert!(!v.is_float());
                assert!(!v.is_undef());
                assert!(!v.is_false_singleton());
                assert!(!v.is_heap());
                assert!(!v.is_small_str());
                assert_eq!(v.as_inline_int(), Some(i));
            }
            None => {
                assert!(!in_range);
            }
        }
    }

    /// `Value::from_heap` is an exact bijection on `GcId(u32)` and disjoint from all other tags.
    #[kani::proof]
    fn verify_gcid_roundtrip_and_disjointness() {
        let raw_id: u32 = kani::any();
        let id = GcId(raw_id);
        let v = Value::from_heap(id);

        assert!(v.is_heap());
        assert!(v.is_tagged());
        assert!(!v.is_float());
        assert!(!v.is_undef());
        assert!(!v.is_false_singleton());
        assert!(!v.is_inline_int());
        assert!(!v.is_small_str());
        assert_eq!(v.as_heap(), Some(id));
    }

    /// `Value::UNDEF` and `Value::FALSE` are distinct tagged singletons.
    #[kani::proof]
    fn verify_undef_and_false_singletons() {
        assert_ne!(Value::UNDEF, Value::FALSE);
        assert!(Value::UNDEF.is_undef() && Value::UNDEF.is_tagged() && !Value::UNDEF.is_float());
        assert!(
            Value::FALSE.is_false_singleton()
                && Value::FALSE.is_tagged()
                && !Value::FALSE.is_float()
        );
        assert!(!Value::UNDEF.is_false_singleton());
        assert!(!Value::FALSE.is_undef());
    }

    /// `Value::from_small_bytes` rejects `len > 6` and invalid UTF-8 without panicking,
    /// and round-trips every valid `0..=6` UTF-8 byte sequence losslessly.
    #[kani::proof]
    #[kani::unwind(9)]
    fn verify_small_bytes_bounds_and_roundtrip() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());

        let slice = &buf[..len];
        let res = Value::from_small_bytes(slice);
        if len > 6 {
            assert!(res.is_none());
            return;
        }

        let utf8_ok = core::str::from_utf8(slice).is_ok();
        match res {
            Some(v) => {
                assert!(utf8_ok);
                assert!(v.is_small_str());
                assert!(v.is_tagged());
                assert!(!v.is_float());
                assert!(!v.is_undef());
                assert!(!v.is_false_singleton());
                assert!(!v.is_inline_int());
                assert!(!v.is_heap());

                let (out, out_len) = v.as_small_str().unwrap();
                assert_eq!(out_len, len);
                let mut i = 0usize;
                while i < len {
                    assert_eq!(out[i], buf[i]);
                    i += 1;
                }
                while i < 6 {
                    assert_eq!(out[i], 0);
                    i += 1;
                }
            }
            None => {
                assert!(!utf8_ok);
            }
        }
    }

    /// Any forged raw bits in `0xFFFF_xxxx_xxxx_xxxx` (`len == 7 > 6`) are safely
    /// rejected by `as_small_str()` so callers never slice past the 6-byte inline array.
    #[kani::proof]
    fn verify_sstr_out_of_range_len_rejected() {
        let low: u64 = kani::any();
        let raw = 0xFFFF_0000_0000_0000u64 | (low & PAYLOAD_MASK);
        let v = Value::from_raw_bits(raw);
        assert!(v.is_small_str());
        assert!(v.as_small_str().is_none());
    }
}
