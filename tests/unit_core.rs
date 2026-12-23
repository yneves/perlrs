use perlrs::gc::{Heap, HeapObj};
use perlrs::intern::Interner;
use perlrs::regex_engine::{apply_tr, CompiledRegex, RegexCache, RegexFlags};
use perlrs::value::{perl_looks_like_number, perl_str_inc, Value, CANON_NAN, INT48_MAX, INT48_MIN};
use rustc_hash::FxHashMap;

#[test]
fn nan_boxing_ints_floats_undef_heap() {
    let mut heap = Heap::new();
    assert!(Value::UNDEF.is_undef());
    assert!(!Value::UNDEF.is_float());
    assert!(!Value::UNDEF.is_inline_int());
    assert!(!Value::UNDEF.is_heap());

    for n in [0i64, 1, -1, 42, -42, INT48_MIN, INT48_MAX, 1_000_000_000_000, -1_000_000_000_000] {
        let v = Value::from_i64(n, &mut heap);
        assert!(v.is_inline_int(), "expected inline int for {n}");
        assert_eq!(v.as_inline_int(), Some(n));
        assert!(!v.is_float());
        assert!(!v.is_heap());
    }

    // Beyond 48 bits promotes seamlessly to heap BigInt
    let big = Value::from_i64(INT48_MAX + 1, &mut heap);
    assert!(big.is_heap());
    assert_eq!(big.as_exact_int(&heap), Some(INT48_MAX + 1));
    heap.release(big);

    for f in [0.0f64, -0.0, 3.14159265358979, -1e200, 1e-200, f64::INFINITY, f64::NEG_INFINITY] {
        let v = Value::from_f64(f);
        assert!(v.is_float(), "expected float for {f}");
        assert_eq!(v.as_float().unwrap().to_bits(), f.to_bits());
    }

    let nan_v = Value::from_f64(f64::NAN);
    assert!(nan_v.is_float());
    assert_eq!(nan_v.0, CANON_NAN);
    assert!(nan_v.as_float().unwrap().is_nan());
    assert_eq!(heap.stats.live_objects, 0);
}

#[test]
fn perl_truthiness_rules() {
    let mut heap = Heap::new();
    // False values in classic Perl 5
    assert!(!Value::UNDEF.is_truthy(&heap));
    assert!(!Value::ZERO.is_truthy(&heap));
    assert!(!Value::from_f64(0.0).is_truthy(&heap));
    assert!(!Value::from_f64(-0.0).is_truthy(&heap));
    let empty = heap.alloc_str(String::new());
    let zero_s = heap.alloc_str("0".to_owned());
    assert!(!empty.is_truthy(&heap));
    assert!(!zero_s.is_truthy(&heap));

    // True values in classic Perl 5 (famous gotchas!)
    let dbl_zero = heap.alloc_str("00".to_owned());
    let zero_dot = heap.alloc_str("0.0".to_owned());
    let space = heap.alloc_str(" ".to_owned());
    let false_s = heap.alloc_str("false".to_owned());
    let arr_id = heap.alloc(HeapObj::Array(Vec::new()));
    let arr_ref = heap.alloc_ref(arr_id);
    heap.release_id(arr_id);
    assert!(dbl_zero.is_truthy(&heap));
    assert!(zero_dot.is_truthy(&heap));
    assert!(space.is_truthy(&heap));
    assert!(false_s.is_truthy(&heap));
    assert!(arr_ref.is_truthy(&heap));
    assert!(Value::ONE.is_truthy(&heap));
    assert!(Value::from_i48_unchecked(-1).is_truthy(&heap));

    for v in [empty, zero_s, dbl_zero, zero_dot, space, false_s, arr_ref] {
        heap.release(v);
    }
    assert_eq!(heap.stats.live_objects, 0);
}

#[test]
fn coercions_and_str_inc() {
    let mut heap = Heap::new();
    let interner = Interner::new();
    let s1 = heap.alloc_str("  42abc".to_owned());
    assert_eq!(s1.to_i64(&heap), 42);
    assert!(!s1.looks_like_number(&heap));
    let s2 = heap.alloc_str(" -3.5e2 ".to_owned());
    assert_eq!(s2.to_f64(&heap), -350.0);
    assert!(s2.looks_like_number(&heap));
    assert_eq!(s1.to_perl_string(&heap, &interner), "  42abc");
    assert_eq!(Value::UNDEF.to_perl_string(&heap, &interner), "");
    assert_eq!(Value::from_i48_unchecked(-99).to_perl_string(&heap, &interner), "-99");

    assert!(perl_looks_like_number("123"));
    assert!(perl_looks_like_number("Inf"));
    assert!(!perl_looks_like_number("123px"));

    assert_eq!(perl_str_inc("a").as_deref(), Some("b"));
    assert_eq!(perl_str_inc("z").as_deref(), Some("aa"));
    assert_eq!(perl_str_inc("Z").as_deref(), Some("AA"));
    assert_eq!(perl_str_inc("A9").as_deref(), Some("B0"));
    assert_eq!(perl_str_inc("ZZ").as_deref(), Some("AAA"));
    assert_eq!(perl_str_inc("99").as_deref(), Some("100"));
    assert_eq!(perl_str_inc("hello!"), None);

    heap.release(s1);
    heap.release(s2);
    assert_eq!(heap.stats.live_objects, 0);
}

#[test]
fn bacon_rajan_cycle_collection_and_weak_ref_aba() {
    let mut heap = Heap::new();

    // Build A -> B -> A hash cycle
    let a = heap.alloc(HeapObj::Hash(FxHashMap::default()));
    let b = heap.alloc(HeapObj::Hash(FxHashMap::default()));
    let ra = heap.alloc_ref(a);
    let rb = heap.alloc_ref(b);
    let wa = heap.alloc_weak_ref(a);

    if let Some(HeapObj::Hash(m)) = heap.get_mut(a) {
        m.insert("next".to_owned(), rb);
    }
    if let Some(HeapObj::Hash(m)) = heap.get_mut(b) {
        m.insert("prev".to_owned(), ra);
    }

    // Weak ref sees A alive before cycle collection
    assert!(wa.as_ref_target(&heap).is_some());

    // Drop external handles to A and B (cycle keeps rc == 1 on both!)
    heap.release_id(a);
    heap.release_id(b);
    assert_eq!(heap.rc_of(a), 1);
    assert_eq!(heap.rc_of(b), 1);

    let collected = heap.collect_cycles();
    assert!(collected >= 4, "expected cycle of 2 hashes + 2 refs to collect, got {collected}");
    assert!(wa.as_ref_target(&heap).is_none(), "weak ref must be dead after cycle collected");

    // Reallocate into freed slot to test generation ABA guard
    let new_slot = heap.alloc(HeapObj::Str("reused".to_owned()));
    assert!(wa.as_ref_target(&heap).is_none(), "weak ref generation guard must prevent ABA");

    heap.release(wa);
    heap.release_id(new_slot);
    assert_eq!(heap.stats.live_objects, 0);
}

#[test]
fn two_tier_regex_and_translit() {
    // Tier 1: linear-time DFA fast path
    let fast = CompiledRegex::compile(r"(\w+)=(\d+)", RegexFlags::default()).unwrap();
    assert!(fast.is_fast(), "simple pattern must use fast DFA engine");
    let m = fast.find_from("foo=123 bar=456", 0).unwrap();
    assert_eq!(m.full_span, (0, 7));
    assert_eq!(m.captures[0], Some((0, 3)));
    assert_eq!(m.captures[1], Some((4, 7)));

    // Tier 2: backreference forces fancy-regex fallback
    let fancy = CompiledRegex::compile(r"(\w+)=\1", RegexFlags::default()).unwrap();
    assert!(!fancy.is_fast(), "backreference must fall back to fancy-regex");
    let m2 = fancy.find_from("ab=cd xy=xy", 0).unwrap();
    assert_eq!(m2.full_span, (6, 11));

    // Lookaround forces fancy-regex
    let look = CompiledRegex::compile(r"\d+(?=px)", RegexFlags::default()).unwrap();
    assert!(!look.is_fast());
    let m3 = look.find_from("12em 42px", 0).unwrap();
    assert_eq!(m3.full_span, (5, 7));

    // Bounded regex cache evicts old entries cleanly
    let mut cache = RegexCache::new(4);
    for i in 0..20 {
        let _ = cache.get_or_compile(&format!("pat{}", i), RegexFlags::default()).unwrap();
    }
    assert_eq!(cache.len(), 4);

    // Transliteration tr///
    let (res, cnt) = apply_tr("hello world", "a-z", "A-Z", RegexFlags::default());
    assert_eq!(res, "HELLO WORLD");
    assert_eq!(cnt, 10);

    let (del, dcnt) = apply_tr("a1b2c3", "0-9", "", RegexFlags::from_str("d"));
    assert_eq!(del, "abc");
    assert_eq!(dcnt, 3);

    let (sq, _) = apply_tr("aaabbbccc", "a-z", "a-z", RegexFlags::from_str("s"));
    assert_eq!(sq, "abc");
}
