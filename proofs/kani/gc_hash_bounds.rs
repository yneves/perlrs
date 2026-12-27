//! Kani formal verification harnesses for GC hash-map indexing, arena offset arithmetic,
//! capacity bounds, and `Heap::resolve_hash_mut` / disjoint-slot non-aliasing invariants.
//!
//! Mirrors `SmallKeyMap`, `MedKeyMap`, `ArenaStrMap`, and `Heap::resolve_hash_mut` in
//! `src/gc.rs`. Gated with `#[cfg(kani)]` so standard `rustc --crate-type lib --edition 2021`
//! compiles cleanly without `cargo-kani`.

pub type MedKey = [u64; 2];

/// Compute power-of-two table parameters `(cap, mask, shift)` matching `src/gc.rs`.
#[inline]
pub fn pow2_table_params(requested_cap: usize) -> Option<(usize, usize, u32)> {
    let min_cap = if requested_cap < 8 { 8 } else { requested_cap };
    let p = min_cap.checked_next_power_of_two()?;
    let tz = p.trailing_zeros();
    if tz == 0 || tz >= 64 {
        return None;
    }
    Some((p, p - 1, 64 - tz))
}

/// Exact `SmallKeyMap::hash_idx` index computation.
#[inline]
pub fn small_key_hash_idx(key_bits: u64, seed: u64, shift: u32) -> usize {
    (((key_bits ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> shift) as usize
}

/// Exact `MedKeyMap::hash_idx_key` index computation.
#[inline]
pub fn med_key_hash_idx(k: MedKey, seed: u64, shift: u32) -> usize {
    ((((k[0] ^ seed) ^ (k[1] ^ seed.rotate_left(31)).wrapping_mul(0x517c_c1b7_2722_0a95))
        .wrapping_mul(0x9E37_79B9_7F4A_7C15))
        >> shift) as usize
}

/// Exact `ArenaStrMap::idx` index computation.
#[inline]
pub fn arena_str_hash_idx(h32: u32, shift: u32) -> usize {
    (((h32 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> shift) as usize
}

/// Exact load-factor grow condition for `SmallKeyMap`.
#[inline]
pub fn small_key_need_grow(len: usize, mask: usize) -> bool {
    if mask == 7 {
        len >= 6
    } else {
        (len + 1) * 12 >= (mask + 1) * 7
    }
}

/// Exact load-factor grow condition for `MedKeyMap`.
#[inline]
pub fn med_key_need_grow(len: usize, mask: usize) -> bool {
    if mask == 7 {
        len >= 6
    } else {
        (len + 1) * 10 >= (mask + 1) * 7
    }
}

/// Exact load-factor grow condition for `ArenaStrMap`.
#[inline]
pub fn arena_str_need_grow(len: usize, mask: usize) -> bool {
    (len + 1) * 4 >= (mask + 1) * 3
}

/// Branchless short-byte copy model matching `copy_short_bytes_le24` in `src/gc.rs`.
#[inline]
pub fn copy_short_bytes_le24_checked(src: &[u8], dst: &mut [u8], len: usize) {
    assert!(len <= 24);
    assert!(src.len() >= len);
    assert!(dst.len() >= len);
    if len >= 16 {
        dst[0..8].copy_from_slice(&src[0..8]);
        dst[8..16].copy_from_slice(&src[8..16]);
        dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
    } else if len >= 8 {
        dst[0..8].copy_from_slice(&src[0..8]);
        dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
    } else if len >= 4 {
        dst[0..4].copy_from_slice(&src[0..4]);
        dst[len - 4..len].copy_from_slice(&src[len - 4..len]);
    } else if len >= 2 {
        dst[0..2].copy_from_slice(&src[0..2]);
        dst[len - 2..len].copy_from_slice(&src[len - 2..len]);
    } else if len == 1 {
        dst[0] = src[0];
    }
}

/// Safe model of `pack_med_key` (1-byte length prefix `len + 1` followed by `<= 15` bytes).
#[inline]
pub fn pack_med_key_bytes(bytes: &[u8]) -> Option<[u8; 16]> {
    let len = bytes.len();
    if len > 15 {
        return None;
    }
    let mut out = [0u8; 16];
    out[0] = (len + 1) as u8;
    copy_short_bytes_le24_checked(bytes, &mut out[1..], len);
    Some(out)
}

/// Model of `ArenaStrMap::alloc_key_bytes` offset & `try_reserve` arithmetic.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArenaAllocPlan {
    pub off: u32,
    pub header_bytes: usize,
    pub total_bytes: usize,
    pub new_arena_len: usize,
}

#[inline]
pub fn plan_arena_alloc(
    current_arena_len: usize,
    key_len: usize,
    reserve_limit: usize,
) -> Option<ArenaAllocPlan> {
    if current_arena_len > u32::MAX as usize {
        return None;
    }
    let extra: usize = if key_len < 255 { 1 } else { 5 };
    let need = extra.checked_add(key_len)?;
    let new_len = current_arena_len.checked_add(need)?;
    if new_len > u32::MAX as usize {
        return None;
    }
    // Models fallible `Vec::try_reserve(need)` bounded by host allocator capacity.
    if new_len > reserve_limit {
        return None;
    }
    Some(ArenaAllocPlan {
        off: current_arena_len as u32,
        header_bytes: extra,
        total_bytes: need,
        new_arena_len: new_len,
    })
}

/// Abstract heap slot kind for proving `resolve_hash_mut` and disjoint-slot non-aliasing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Hash,
    Ref(u32),
    Str,
    Other,
}

/// Mirrors `Heap::resolve_hash_mut` index resolution (`src/gc.rs:5424`).
#[inline]
pub fn resolve_hash_mut_target(slots: &[Option<SlotKind>], id: u32) -> Option<usize> {
    let idx = id as usize;
    let tid = match slots.get(idx)?.as_ref()? {
        SlotKind::Hash => idx,
        SlotKind::Ref(target) => {
            let ti = *target as usize;
            if ti == idx {
                return None;
            }
            ti
        }
        _ => return None,
    };
    match slots.get(tid)?.as_ref()? {
        SlotKind::Hash => Some(tid),
        _ => None,
    }
}

/// Mirrors `Heap::hash_inc_by_str_id` / `Heap::hash_set_by_str_id` disjoint-slot
/// resolution (`src/gc.rs:5445-5505`), guaranteeing `&mut slots[tid]` and `&slots[ki]`
/// never alias.
#[inline]
pub fn resolve_disjoint_hash_str_slots(
    slots: &[Option<SlotKind>],
    hash_or_ref_id: u32,
    key_str_id: u32,
) -> Option<(usize, usize)> {
    let len = slots.len();
    let hi = hash_or_ref_id as usize;
    if hi >= len {
        return None;
    }
    let tid = match slots[hi].as_ref()? {
        SlotKind::Hash => hi,
        SlotKind::Ref(t) => *t as usize,
        _ => return None,
    };
    let ki = key_str_id as usize;
    if tid == ki || tid >= len || ki >= len {
        return None;
    }
    match (slots[tid].as_ref()?, slots[ki].as_ref()?) {
        (SlotKind::Hash, SlotKind::Str) => Some((tid, ki)),
        _ => None,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves power-of-two indexing and probe wrapping for `SmallKeyMap`, `MedKeyMap`,
    /// and `ArenaStrMap` always stay strictly in-bounds (`< cap`).
    #[kani::proof]
    fn verify_pow2_hash_indexing_and_probe_bounds() {
        let exp: u32 = kani::any();
        kani::assume(exp >= 3 && exp <= 30);
        let cap = 1usize << exp;
        let (p, mask, shift) = pow2_table_params(cap).unwrap();
        assert_eq!(p, cap);
        assert_eq!(mask, cap - 1);
        assert_eq!(shift, 64 - exp);

        let k: u64 = kani::any();
        let seed: u64 = kani::any();
        let idx_s = small_key_hash_idx(k, seed, shift);
        assert!(idx_s < p);
        assert!(((idx_s + 1) & mask) < p);

        let mk: MedKey = [kani::any(), kani::any()];
        let idx_m = med_key_hash_idx(mk, seed, shift);
        assert!(idx_m < p);
        assert!(((idx_m + 1) & mask) < p);

        let h32: u32 = kani::any();
        let idx_a = arena_str_hash_idx(h32, shift);
        assert!(idx_a < p);
        assert!(((idx_a + 1) & mask) < p);
    }

    /// Proves load-factor grow guards leave at least one empty slot before insertion,
    /// guaranteeing linear-probing loops in `SmallKeyMap`, `MedKeyMap`, and `ArenaStrMap`
    /// always terminate on a valid slot.
    #[kani::proof]
    fn verify_load_factor_preserves_empty_slot() {
        let exp: u32 = kani::any();
        kani::assume(exp >= 3 && exp <= 24);
        let cap = 1usize << exp;
        let mask = cap - 1;
        let len: usize = kani::any();
        kani::assume(len <= cap);

        if !small_key_need_grow(len, mask) {
            assert!(len + 1 < cap, "SmallKeyMap must retain >= 1 empty slot");
        }
        if !med_key_need_grow(len, mask) {
            assert!(len + 1 < cap, "MedKeyMap must retain >= 1 empty slot");
        }
        if !arena_str_need_grow(len, mask) {
            assert!(len + 1 < cap, "ArenaStrMap must retain >= 1 empty slot");
        }
    }

    /// Proves `pack_med_key` and `copy_short_bytes_le24` never index out of bounds,
    /// reject `len > 15`, produce non-zero `key[0]` sentinel, and preserve exact bytes.
    #[kani::proof]
    #[kani::unwind(22)]
    fn verify_med_key_pack_bounds_and_roundtrip() {
        let src: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= src.len());

        let packed = pack_med_key_bytes(&src[..len]);
        if len > 15 {
            assert!(packed.is_none());
            return;
        }
        let buf = packed.unwrap();
        assert_eq!(buf[0] as usize, len + 1);
        assert_ne!(buf[0], 0, "packed MedKey length byte must never equal empty sentinel 0");
        let mut i = 0usize;
        while i < len {
            assert_eq!(buf[1 + i], src[i]);
            i += 1;
        }
        while i < 15 {
            assert_eq!(buf[1 + i], 0);
            i += 1;
        }
    }

    /// Proves `ArenaStrMap` offset arithmetic, `checked_add`, `u32::MAX` cap, and
    /// fallible `try_reserve` never wrap or truncate `off: u32`.
    #[kani::proof]
    fn verify_arena_offset_and_try_reserve_bounds() {
        let current_len: usize = kani::any();
        let key_len: usize = kani::any();
        let reserve_limit: usize = kani::any();

        if let Some(plan) = plan_arena_alloc(current_len, key_len, reserve_limit) {
            assert_eq!(plan.off as usize, current_len);
            assert!(plan.header_bytes == 1 || plan.header_bytes == 5);
            assert_eq!(plan.total_bytes, plan.header_bytes + key_len);
            assert_eq!(plan.new_arena_len, current_len + plan.total_bytes);
            assert!(plan.new_arena_len <= u32::MAX as usize);
            assert!(plan.new_arena_len <= reserve_limit);
            assert!((plan.off as usize) + plan.header_bytes + key_len == plan.new_arena_len);
        }
    }

    /// Helper generating an arbitrary `Option<SlotKind>` for bounded heap verification.
    fn any_slot() -> Option<SlotKind> {
        let tag: u8 = kani::any();
        match tag % 5 {
            0 => None,
            1 => Some(SlotKind::Hash),
            2 => Some(SlotKind::Ref(kani::any())),
            3 => Some(SlotKind::Str),
            _ => Some(SlotKind::Other),
        }
    }

    /// Proves `resolve_hash_mut` rejects self-referential `Ref(idx)` (`ti == idx`)
    /// and never resolves to an out-of-bounds or non-`Hash` slot.
    #[kani::proof]
    fn verify_resolve_hash_mut_self_ref_non_aliasing() {
        let slots = [
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
        ];
        let id: u32 = kani::any();
        let idx = id as usize;

        if idx < slots.len() {
            if let Some(SlotKind::Ref(target)) = slots[idx] {
                if target as usize == idx {
                    assert!(
                        resolve_hash_mut_target(&slots, id).is_none(),
                        "self-referential Ref(idx) must be rejected"
                    );
                }
            }
        }

        if let Some(ti) = resolve_hash_mut_target(&slots, id) {
            assert!(ti < slots.len());
            assert_eq!(slots[ti], Some(SlotKind::Hash));
            if let Some(SlotKind::Ref(_)) = slots[idx] {
                assert_ne!(ti, idx, "dereferenced Ref target must not alias source slot");
            }
        }
    }

    /// Proves `hash_inc_by_str_id` / `hash_set_by_str_id` split-slot resolution always
    /// yields strictly disjoint in-bounds indices (`tid != ki`) before unsafe pointer split.
    #[kani::proof]
    fn verify_disjoint_hash_str_non_aliasing() {
        let slots = [
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
            any_slot(),
        ];
        let hash_or_ref_id: u32 = kani::any();
        let key_str_id: u32 = kani::any();

        if let Some((tid, ki)) = resolve_disjoint_hash_str_slots(&slots, hash_or_ref_id, key_str_id)
        {
            assert!(tid < slots.len());
            assert!(ki < slots.len());
            assert_ne!(tid, ki, "mutable hash slot and shared string key slot must not alias");
            assert_eq!(slots[tid], Some(SlotKind::Hash));
            assert_eq!(slots[ki], Some(SlotKind::Str));
        }
    }
}
