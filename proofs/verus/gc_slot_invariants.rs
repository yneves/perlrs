//! Scoped Verus formal specification for `perlrs` `Heap` GC slot invariants.
//!
//! Formalizes four core memory-safety invariants of `src/gc.rs`:
//! 1. Slot liveness & free-list well-formedness (`slots.len() == generations.len()`,
//!    free-list indices are unique, in-bounds, and map to `None`, live slots have
//!    `rc >= 1` and `slot.gen == generations[idx] >= 1`).
//! 2. Generation ABA monotonicity (`alloc` on recycled slots and `free_slot` strictly
//!    advance `generations[idx]`, preventing stale `GcId` reuse collisions).
//! 3. Weak-reference validity (`is_alive_gen` becomes `false` on `free_slot` and stays
//!    `false` even after the same slot index is reallocated).
//! 4. `resolve_hash_mut` non-aliasing (`ti != idx` on `Ref` dereference) and disjoint
//!    hash/key split-borrow safety (`tid != ki`).
//!
//! Verify with: `verus proofs/verus/gc_slot_invariants.rs`

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

/// Abstract heap object classification relevant to GC slot liveness and hash aliasing.
pub enum SlotKind {
    Scalar,
    Hash,
    Str,
    Ref { target: usize },
    WeakRef { target: usize, gen: u64 },
}

/// Abstract live heap slot mirroring `Slot { header: ObjHeader, obj: HeapObj }` in `src/gc.rs`.
pub struct Slot {
    pub rc: u32,
    pub gen: u64,
    pub kind: SlotKind,
}

/// Abstract model of `Heap` (`slots`, `generations`, `free_list`) in `src/gc.rs`.
pub struct HeapModel {
    pub slots: Seq<Option<Slot>>,
    pub generations: Seq<u64>,
    pub free_list: Seq<usize>,
}

impl HeapModel {
    /// Pairwise distinctness of indices in `free_list`.
    pub open spec fn free_list_no_dups(&self) -> bool {
        forall|i: int, j: int|
            0 <= i < self.free_list.len()
                && 0 <= j < self.free_list.len()
                && i != j
                ==> self.free_list[i] != self.free_list[j]
    }

    /// Core structural well-formedness invariant of `Heap`.
    pub open spec fn wf(&self) -> bool {
        &&& self.slots.len() == self.generations.len()
        &&& self.free_list_no_dups()
        &&& forall|k: int|
            0 <= k < self.free_list.len() ==> {
                let idx = (#[trigger] self.free_list[k]) as int;
                &&& 0 <= idx < self.slots.len()
                &&& self.slots[idx].is_none()
            }
        &&& forall|i: int|
            0 <= i < self.slots.len() ==> match #[trigger] self.slots[i] {
                Some(slot) => {
                    &&& slot.rc >= 1
                    &&& slot.gen == self.generations[i]
                    &&& slot.gen >= 1
                }
                None => true,
            }
    }

    /// Mirrors `Heap::is_alive_gen(id, gen)` (`src/gc.rs:5721`).
    pub open spec fn is_alive_gen(&self, id: usize, gen: u64) -> bool {
        &&& (id as int) < self.slots.len()
        &&& match self.slots[id as int] {
            Some(slot) => slot.gen == gen,
            None => false,
        }
    }

    /// Mirrors `Heap::alloc` when recycling a slot from the top of `free_list` (`src/gc.rs:5296`).
    pub open spec fn alloc_reuse_spec(&self, kind: SlotKind) -> (HeapModel, usize)
        recommends
            self.wf(),
            self.free_list.len() > 0,
            self.generations[self.free_list.last() as int] < u64::MAX,
    {
        let idx = self.free_list.last();
        let next_gen = (self.generations[idx as int] + 1) as u64;
        let new_slot = Slot { rc: 1, gen: next_gen, kind };
        let next = HeapModel {
            slots: self.slots.update(idx as int, Some(new_slot)),
            generations: self.generations.update(idx as int, next_gen),
            free_list: self.free_list.drop_last(),
        };
        (next, idx)
    }

    /// Mirrors `Heap::alloc` when pushing a brand-new slot (`src/gc.rs:5305`).
    pub open spec fn alloc_fresh_spec(&self, kind: SlotKind) -> (HeapModel, usize)
        recommends
            self.wf(),
            self.free_list.len() == 0,
            self.slots.len() < usize::MAX,
    {
        let idx = self.slots.len() as usize;
        let new_slot = Slot { rc: 1, gen: 1, kind };
        let next = HeapModel {
            slots: self.slots.push(Some(new_slot)),
            generations: self.generations.push(1),
            free_list: self.free_list,
        };
        (next, idx)
    }

    /// Mirrors `Heap::free_slot_fast` (`src/gc.rs:6863`): empties `slots[id]`,
    /// bumps `generations[id]`, and pushes `id` onto `free_list`.
    pub open spec fn free_slot_spec(&self, id: usize) -> HeapModel
        recommends
            self.wf(),
            (id as int) < self.slots.len(),
            self.slots[id as int].is_some(),
            self.generations[id as int] < u64::MAX,
    {
        let next_gen = (self.generations[id as int] + 1) as u64;
        HeapModel {
            slots: self.slots.update(id as int, None),
            generations: self.generations.update(id as int, next_gen),
            free_list: self.free_list.push(id),
        }
    }

    /// Mirrors `Heap::resolve_hash_mut` target-index selection (`src/gc.rs:5424`):
    /// explicitly rejects self-referential `Ref { target: ti }` when `ti == idx`.
    pub open spec fn resolve_hash_mut_target(&self, id: usize) -> Option<usize> {
        let idx = id as int;
        if idx >= self.slots.len() {
            None
        } else {
            match self.slots[idx] {
                Some(Slot { kind: SlotKind::Hash, .. }) => Some(id),
                Some(Slot { kind: SlotKind::Ref { target }, .. }) => {
                    if target == id || (target as int) >= self.slots.len() {
                        None
                    } else {
                        match self.slots[target as int] {
                            Some(Slot { kind: SlotKind::Hash, .. }) => Some(target),
                            _ => None,
                        }
                    }
                }
                _ => None,
            }
        }
    }

    /// Mirrors `Heap::hash_inc_by_str_id` / `Heap::hash_set_by_str_id` split-slot
    /// resolution (`src/gc.rs:5445-5505`), requiring `tid != ki`.
    pub open spec fn resolve_disjoint_hash_str(
        &self,
        hash_or_ref_id: usize,
        key_str_id: usize,
    ) -> Option<(usize, usize)> {
        let hi = hash_or_ref_id as int;
        let ki = key_str_id as int;
        if hi >= self.slots.len() || ki >= self.slots.len() {
            None
        } else {
            let tid_opt = match self.slots[hi] {
                Some(Slot { kind: SlotKind::Hash, .. }) => Some(hash_or_ref_id),
                Some(Slot { kind: SlotKind::Ref { target }, .. }) => Some(target),
                _ => None,
            };
            match tid_opt {
                Some(tid) => {
                    if tid == key_str_id || (tid as int) >= self.slots.len() {
                        None
                    } else {
                        match (self.slots[tid as int], self.slots[ki]) {
                            (
                                Some(Slot { kind: SlotKind::Hash, .. }),
                                Some(Slot { kind: SlotKind::Str, .. }),
                            ) => Some((tid, key_str_id)),
                            _ => None,
                        }
                    }
                }
                None => None,
            }
        }
    }
}

/// Proof 1: Recycling a freed slot via `alloc_reuse_spec` preserves `HeapModel::wf()`
/// and strictly increases the slot's generation counter.
pub proof fn lemma_alloc_reuse_preserves_wf_and_monotonic_gen(
    heap: HeapModel,
    kind: SlotKind,
)
    requires
        heap.wf(),
        heap.free_list.len() > 0,
        heap.generations[heap.free_list.last() as int] < u64::MAX,
    ensures
        ({
            let (next, idx) = heap.alloc_reuse_spec(kind);
            &&& next.wf()
            &&& (idx as int) < next.slots.len()
            &&& next.slots[idx as int].is_some()
            &&& next.generations[idx as int] > heap.generations[idx as int]
            &&& next.is_alive_gen(idx, next.generations[idx as int])
        }),
{
    let (next, idx) = heap.alloc_reuse_spec(kind);
    let last_pos = heap.free_list.len() - 1;
    assert(heap.free_list[last_pos] == idx);
    assert(forall|k: int|
        0 <= k < next.free_list.len() ==> next.free_list[k] != idx) by {
        assert(heap.free_list_no_dups());
    };
}

/// Proof 2: Freeing a live slot preserves `HeapModel::wf()`, strictly advances its
/// generation counter, and immediately invalidates any `WeakRef(id, old_gen)`.
pub proof fn lemma_free_preserves_wf_and_invalidates_weak_ref(
    heap: HeapModel,
    id: usize,
    old_gen: u64,
)
    requires
        heap.wf(),
        heap.is_alive_gen(id, old_gen),
        heap.generations[id as int] < u64::MAX,
    ensures
        ({
            let next = heap.free_slot_spec(id);
            &&& next.wf()
            &&& !next.is_alive_gen(id, old_gen)
            &&& next.generations[id as int] > old_gen
            &&& next.free_list.last() == id
        }),
{
    let next = heap.free_slot_spec(id);
    assert(heap.slots[id as int].is_some());
    // Since `id` is live (`Some`), `id` cannot already appear in `heap.free_list`.
    assert(forall|k: int| 0 <= k < heap.free_list.len() ==> heap.free_list[k] != id);
    assert(next.free_list_no_dups());
    assert(next.generations[id as int] == old_gen + 1);
    assert(next.slots[id as int].is_none());
}

/// Proof 3 (Generation ABA Monotonicity): A `WeakRef(id, old_gen)` that observed slot `id`
/// live at `old_gen` stays permanently dead even after `free_slot_spec(id)` followed by
/// immediate slot reuse via `alloc_reuse_spec(new_kind)`.
pub proof fn lemma_aba_weak_ref_stays_dead_after_realloc(
    heap: HeapModel,
    id: usize,
    old_gen: u64,
    new_kind: SlotKind,
)
    requires
        heap.wf(),
        heap.is_alive_gen(id, old_gen),
        heap.generations[id as int] < u64::MAX - 1,
    ensures
        ({
            let freed = heap.free_slot_spec(id);
            let (reused, reused_id) = freed.alloc_reuse_spec(new_kind);
            &&& reused_id == id
            &&& reused.wf()
            &&& reused.generations[id as int] == old_gen + 2
            &&& !reused.is_alive_gen(id, old_gen)
            &&& reused.is_alive_gen(id, (old_gen + 2) as u64)
        }),
{
    lemma_free_preserves_wf_and_invalidates_weak_ref(heap, id, old_gen);
    let freed = heap.free_slot_spec(id);
    lemma_alloc_reuse_preserves_wf_and_monotonic_gen(freed, new_kind);
    let (reused, reused_id) = freed.alloc_reuse_spec(new_kind);
    assert(reused_id == id);
    assert(reused.generations[id as int] == old_gen + 2);
    assert(old_gen != old_gen + 2);
}

/// Proof 4: `resolve_hash_mut_target` rejects self-referential `Ref { target: id }` (`ti == idx`)
/// and guarantees every resolved `Ref` target satisfies `ti != idx` and points to a live `Hash`.
pub proof fn lemma_resolve_hash_mut_non_aliasing(heap: HeapModel, id: usize)
    requires
        heap.wf(),
    ensures
        // Self-reference is always rejected.
        ((id as int) < heap.slots.len()
            && match heap.slots[id as int] {
                Some(Slot { kind: SlotKind::Ref { target }, .. }) => target == id,
                _ => false,
            })
            ==> heap.resolve_hash_mut_target(id).is_none(),
        // Any resolved target is an in-bounds live Hash, and for Ref slots strictly `ti != id`.
        match heap.resolve_hash_mut_target(id) {
            Some(ti) => {
                &&& (ti as int) < heap.slots.len()
                &&& match heap.slots[ti as int] {
                    Some(Slot { kind: SlotKind::Hash, .. }) => true,
                    _ => false,
                }
                &&& match heap.slots[id as int] {
                    Some(Slot { kind: SlotKind::Ref { .. }, .. }) => ti != id,
                    _ => true,
                }
            }
            None => true,
        },
{
}

/// Proof 5: Disjoint hash/key split-borrow resolution (`hash_inc_by_str_id` / `hash_set_by_str_id`)
/// guarantees `tid != ki` and both indices are in-bounds live slots of the expected kinds.
pub proof fn lemma_disjoint_hash_str_non_aliasing(
    heap: HeapModel,
    hash_or_ref_id: usize,
    key_str_id: usize,
)
    requires
        heap.wf(),
    ensures
        match heap.resolve_disjoint_hash_str(hash_or_ref_id, key_str_id) {
            Some((tid, ki)) => {
                &&& tid != ki
                &&& (tid as int) < heap.slots.len()
                &&& (ki as int) < heap.slots.len()
                &&& match heap.slots[tid as int] {
                    Some(Slot { kind: SlotKind::Hash, .. }) => true,
                    _ => false,
                }
                &&& match heap.slots[ki as int] {
                    Some(Slot { kind: SlotKind::Str, .. }) => true,
                    _ => false,
                }
            }
            None => true,
        },
{
}

} // verus!

fn main() {}
