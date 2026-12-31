//! Platform abstractions so `perlrs` compiles cleanly across macOS, Linux (glibc & musl),
//! BSDs, Solaris/illumos, Android, Windows, WebAssembly (browser & WASI), 32-bit, and big-endian targets.

/// Zero-overhead portable 64-bit unsigned atomic: native `AtomicU64` where supported,
/// with a `Mutex<u64>` fallback on 32-bit architectures lacking 64-bit hardware atomics
/// (e.g. `powerpc-unknown-linux-gnu`, `mips32`, `armv5te`).
pub struct PortableAtomicU64 {
    #[cfg(target_has_atomic = "64")]
    inner: std::sync::atomic::AtomicU64,
    #[cfg(not(target_has_atomic = "64"))]
    inner: std::sync::Mutex<u64>,
}

impl PortableAtomicU64 {
    #[inline]
    pub const fn new(v: u64) -> Self {
        #[cfg(target_has_atomic = "64")]
        {
            Self {
                inner: std::sync::atomic::AtomicU64::new(v),
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            Self {
                inner: std::sync::Mutex::new(v),
            }
        }
    }

    #[inline]
    pub fn load(&self, order: std::sync::atomic::Ordering) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.load(order)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = order;
            *self.inner.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    #[inline]
    pub fn store(&self, val: u64, order: std::sync::atomic::Ordering) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, order);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = order;
            *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = val;
        }
    }

    #[inline]
    pub fn fetch_add(&self, val: u64, order: std::sync::atomic::Ordering) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.fetch_add(val, order)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = order;
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev = *g;
            *g = prev.wrapping_add(val);
            prev
        }
    }

    #[inline]
    pub fn compare_exchange(
        &self,
        current: u64,
        new: u64,
        success: std::sync::atomic::Ordering,
        failure: std::sync::atomic::Ordering,
    ) -> Result<u64, u64> {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.compare_exchange(current, new, success, failure)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = (success, failure);
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if *g == current {
                *g = new;
                Ok(current)
            } else {
                Err(*g)
            }
        }
    }
}

/// Zero-overhead portable 64-bit signed atomic with `Mutex<i64>` fallback on 32-bit targets
/// lacking 64-bit hardware atomics.
pub struct PortableAtomicI64 {
    #[cfg(target_has_atomic = "64")]
    inner: std::sync::atomic::AtomicI64,
    #[cfg(not(target_has_atomic = "64"))]
    inner: std::sync::Mutex<i64>,
}

impl PortableAtomicI64 {
    #[inline]
    pub const fn new(v: i64) -> Self {
        #[cfg(target_has_atomic = "64")]
        {
            Self {
                inner: std::sync::atomic::AtomicI64::new(v),
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            Self {
                inner: std::sync::Mutex::new(v),
            }
        }
    }

    #[inline]
    pub fn fetch_add(&self, val: i64, order: std::sync::atomic::Ordering) -> i64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.fetch_add(val, order)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = order;
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev = *g;
            *g = prev.wrapping_add(val);
            prev
        }
    }
}

/// Canonical Perl `$^O` / `%Config{osname}` string for the compiled target.
#[inline]
pub const fn perl_osname() -> &'static str {
    if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "MSWin32"
    } else if cfg!(target_os = "illumos") || cfg!(target_os = "solaris") {
        "solaris"
    } else if cfg!(target_os = "wasi") {
        "wasi"
    } else {
        std::env::consts::OS
    }
}

/// Canonical Perl `%Config{byteorder}` for 64-bit IVs (`12345678` LE, `87654321` BE).
#[inline]
pub const fn perl_byteorder() -> &'static str {
    if cfg!(target_endian = "big") {
        "87654321"
    } else {
        "12345678"
    }
}

/// Native pointer width in bytes (`4` on 32-bit, `8` on 64-bit).
#[inline]
pub const fn perl_ptrsize() -> usize {
    std::mem::size_of::<usize>()
}

/// Native `PATH` separator (`;` on Windows, `:` on Unix/WASM).
#[inline]
pub const fn perl_path_sep() -> &'static str {
    if cfg!(windows) {
        ";"
    } else {
        ":"
    }
}

/// Native executable suffix (`.exe` on Windows, empty on Unix/WASM).
#[inline]
pub const fn perl_exe_ext() -> &'static str {
    if cfg!(windows) {
        ".exe"
    } else {
        ""
    }
}

/// True on BSD-derived targets whose `sockaddr_*` begins with `(sa_len: u8, sa_family: u8)`.
#[inline]
pub const fn is_bsd_sockaddr() -> bool {
    cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod time_imp {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[inline]
    pub fn unix_time_secs_f64() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }

    #[inline(never)]
    pub fn unix_time_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    #[inline]
    pub fn unix_time_nanos() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }

    #[inline]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (d.as_secs() as i64, d.subsec_micros() as i64)
    }

    #[inline]
    pub fn sleep_secs(secs: f64) {
        if secs > 0.0 {
            if let Ok(dur) = std::time::Duration::try_from_secs_f64(secs) {
                std::thread::sleep(dur);
            } else if secs.is_sign_positive() {
                std::thread::sleep(std::time::Duration::MAX);
            }
        }
    }

    #[inline(never)]
    pub fn process_id() -> i64 {
        #[cfg(target_arch = "wasm32")]
        {
            1
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::process::id() as i64
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod time_imp {
    #[link(wasm_import_module = "env")]
    extern "C" {
        fn perlrs_now_ms() -> f64;
    }

    #[inline]
    fn now_ms() -> f64 {
        unsafe { perlrs_now_ms() }
    }

    #[inline]
    pub fn unix_time_secs_f64() -> f64 {
        now_ms() / 1000.0
    }

    #[inline(never)]
    pub fn unix_time_secs() -> i64 {
        (now_ms() / 1000.0).floor() as i64
    }

    #[inline]
    pub fn unix_time_nanos() -> u64 {
        let ms = now_ms();
        if ms.is_finite() && ms > 0.0 {
            (ms * 1_000_000.0) as u64
        } else {
            1
        }
    }

    #[inline]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let ms = now_ms().max(0.0);
        let secs = (ms / 1000.0).floor() as i64;
        let micros = ((ms - (secs as f64) * 1000.0) * 1000.0).floor() as i64;
        (secs, micros.clamp(0, 999_999))
    }

    #[inline]
    pub fn sleep_secs(_secs: f64) {
        // Non-blocking no-op on browser/WASM main or worker thread.
    }

    #[inline(never)]
    pub fn process_id() -> i64 {
        1
    }
}

pub use time_imp::{
    process_id, sleep_secs, unix_time_nanos, unix_time_secs, unix_time_secs_f64,
    unix_time_secs_micros,
};

fn epoch_to_tm_with_offset(
    secs: i64,
    offset_secs: i64,
) -> (i64, i64, i64, i64, i64, i64, i64, i64, i64) {
    let adj = secs.saturating_add(offset_secs);
    let days = adj.div_euclid(86_400);
    let sod = adj.rem_euclid(86_400);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let wday = (days + 4).rem_euclid(7);

    // Howard Hinnant's civil-from-days algorithm (exact for negative and positive epochs).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let mday = (doy - (153 * mp + 2) / 5 + 1) as i64;
    let month_1based = if mp < 10 { mp + 3 } else { mp - 9 } as i64;
    let year_full = if month_1based <= 2 { y + 1 } else { y };
    let mon = month_1based - 1;
    let year = year_full - 1900;

    let is_leap = (year_full % 4 == 0 && year_full % 100 != 0) || (year_full % 400 == 0);
    const CUM_DAYS: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = CUM_DAYS[mon as usize] + (mday - 1) + if is_leap && mon >= 2 { 1 } else { 0 };
    (sec, min, hour, mday, mon, year, wday, yday, 0)
}

fn epoch_to_tm_with_offset_and_dst(
    secs: i64,
    offset_secs: i64,
    is_dst: i64,
) -> (i64, i64, i64, i64, i64, i64, i64, i64, i64) {
    let (sec, min, hour, mday, mon, year, wday, yday, _) = epoch_to_tm_with_offset(secs, offset_secs);
    (sec, min, hour, mday, mon, year, wday, yday, is_dst)
}

fn civil_to_days_from_epoch(year_full: i64, month_1based: i64, mday: i64) -> i64 {
    let y = if month_1based <= 2 { year_full - 1 } else { year_full };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if month_1based > 2 { month_1based - 3 } else { month_1based + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (mday - 1) as u64;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn parse_posix_tz_rule_date(spec: &str, year_full: i64) -> Option<i64> {
    let (date_part, time_part) = match spec.split_once('/') {
        Some((d, t)) => (d, Some(t)),
        None => (spec, None),
    };
    let time_secs: i64 = if let Some(tp) = time_part {
        let (neg, rest) = if let Some(r) = tp.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = tp.strip_prefix('+') {
            (false, r)
        } else {
            (false, tp)
        };
        let mut parts = rest.split(':');
        let hh: i64 = parts.next()?.parse().ok()?;
        let mm: i64 = parts.next().map(|s| s.parse().ok()).unwrap_or(Some(0))?;
        let ss: i64 = parts.next().map(|s| s.parse().ok()).unwrap_or(Some(0))?;
        let mag = hh * 3_600 + mm * 60 + ss;
        if neg { -mag } else { mag }
    } else {
        2 * 3_600
    };
    let is_leap = (year_full % 4 == 0 && year_full % 100 != 0) || (year_full % 400 == 0);
    let days = if let Some(m_spec) = date_part.strip_prefix('M') {
        let mut it = m_spec.split('.');
        let month: i64 = it.next()?.parse().ok()?;
        let week: i64 = it.next()?.parse().ok()?;
        let dow: i64 = it.next()?.parse().ok()?;
        if !(1..=12).contains(&month) || !(1..=5).contains(&week) || !(0..=6).contains(&dow) {
            return None;
        }
        let month_len = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => if is_leap { 29 } else { 28 },
            _ => return None,
        };
        let first_day = civil_to_days_from_epoch(year_full, month, 1);
        let first_dow = (first_day + 4).rem_euclid(7);
        let mut mday = 1 + (dow - first_dow).rem_euclid(7) + (week - 1) * 7;
        if mday > month_len {
            mday -= 7;
        }
        civil_to_days_from_epoch(year_full, month, mday)
    } else if let Some(j_spec) = date_part.strip_prefix('J') {
        let j: i64 = j_spec.parse().ok()?;
        if !(1..=365).contains(&j) {
            return None;
        }
        let jan1 = civil_to_days_from_epoch(year_full, 1, 1);
        jan1 + (j - 1) + if is_leap && j >= 60 { 1 } else { 0 }
    } else {
        let n: i64 = date_part.parse().ok()?;
        if !(0..=365).contains(&n) {
            return None;
        }
        civil_to_days_from_epoch(year_full, 1, 1) + n
    };
    Some(days * 86_400 + time_secs)
}

fn parse_posix_tz_name_and_offset(s: &str) -> Option<(Option<i64>, &str)> {
    let rest = if let Some(after_lt) = s.strip_prefix('<') {
        let close = after_lt.find('>')?;
        &after_lt[close + 1..]
    } else {
        let idx = s.bytes().position(|b| !b.is_ascii_alphabetic()).unwrap_or(s.len());
        if idx == 0 {
            return None;
        }
        &s[idx..]
    };
    if rest.is_empty() || rest.starts_with(',') {
        return Some((None, rest));
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let neg_posix = match bytes[0] {
        b'+' => { i += 1; false }
        b'-' => { i += 1; true }
        b'0'..=b'9' => false,
        _ => return Some((None, rest)),
    };
    let read_u32 = |pos: &mut usize| -> Option<i64> {
        let start = *pos;
        let mut val = 0i64;
        let mut digits = 0usize;
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() && digits < 2 {
            val = val * 10 + (bytes[*pos] - b'0') as i64;
            *pos += 1;
            digits += 1;
        }
        if *pos == start { None } else { Some(val) }
    };
    let hh = read_u32(&mut i)?;
    if hh > 24 {
        return None;
    }
    let mm = if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let m = read_u32(&mut i)?;
        if m >= 60 { return None; }
        m
    } else { 0 };
    let ss = if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let sec = read_u32(&mut i)?;
        if sec >= 60 { return None; }
        sec
    } else { 0 };
    let mag = hh * 3_600 + mm * 60 + ss;
    let off = if neg_posix { mag } else { -mag };
    Some((Some(off), &rest[i..]))
}

/// Evaluate a POSIX TZ string (including optional DST rule such as `EST5EDT,M3.2.0,M11.1.0`)
/// into `(utc_offset_secs, is_dst)` for the given Unix epoch seconds.
fn eval_posix_tz_rule(rule: &str, epoch: i64) -> Option<(i64, i64)> {
    let rule = rule.trim();
    let (std_opt, rest) = parse_posix_tz_name_and_offset(rule)?;
    let std_off = std_opt?;
    if rest.is_empty() {
        return Some((std_off, 0));
    }
    let (dst_opt, rest2) = parse_posix_tz_name_and_offset(rest)?;
    let dst_off = dst_opt.unwrap_or(std_off + 3_600);
    let rules_str = rest2.strip_prefix(',')?;
    let (start_rule, end_rule) = rules_str.split_once(',')?;
    let (_, _, _, _, _, year_m1900, _, _, _) = epoch_to_tm_with_offset(epoch, std_off);
    let year_full = year_m1900 + 1900;
    let start_local = parse_posix_tz_rule_date(start_rule, year_full)?;
    let end_local = parse_posix_tz_rule_date(end_rule, year_full)?;
    let start_utc = start_local - std_off;
    let end_utc = end_local - dst_off;
    let is_dst = if start_utc < end_utc {
        epoch >= start_utc && epoch < end_utc
    } else {
        epoch >= start_utc || epoch < end_utc
    };
    Some(if is_dst { (dst_off, 1) } else { (std_off, 0) })
}

/// Pure-Rust, zero-`unsafe` TZif v1/v2/v3 parser returning `(utc_offset_secs, is_dst)`.
fn parse_tzif_offset_and_dst(data: &[u8], epoch: i64) -> Option<(i64, i64)> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let ver = data[4];
    let read_be_u32 = |off: usize| -> Option<usize> {
        let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b) as usize)
    };
    let read_be_i32 = |off: usize| -> Option<i64> {
        let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(i32::from_be_bytes(b) as i64)
    };
    let read_be_i64 = |off: usize| -> Option<i64> {
        let b: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
        Some(i64::from_be_bytes(b))
    };
    let mut base = 0usize;
    let mut is_64 = false;
    if matches!(ver, b'2' | b'3' | b'4') {
        let v1_isutcnt = read_be_u32(20)?;
        let v1_isstdcnt = read_be_u32(24)?;
        let v1_leapcnt = read_be_u32(28)?;
        let v1_timecnt = read_be_u32(32)?;
        let v1_typecnt = read_be_u32(36)?;
        let v1_charcnt = read_be_u32(40)?;
        let v1_body = v1_timecnt.checked_mul(5)?
            .checked_add(v1_typecnt.checked_mul(6)?)?
            .checked_add(v1_charcnt)?
            .checked_add(v1_leapcnt.checked_mul(8)?)?
            .checked_add(v1_isstdcnt)?
            .checked_add(v1_isutcnt)?;
        let v2_off = 44usize.checked_add(v1_body)?;
        if data.get(v2_off..v2_off + 4) == Some(b"TZif") {
            base = v2_off;
            is_64 = true;
        }
    }
    let isutcnt = read_be_u32(base + 20)?;
    let isstdcnt = read_be_u32(base + 24)?;
    let leapcnt = read_be_u32(base + 28)?;
    let timecnt = read_be_u32(base + 32)?;
    let typecnt = read_be_u32(base + 36)?;
    let charcnt = read_be_u32(base + 40)?;
    if typecnt == 0 {
        return None;
    }
    let time_sz = if is_64 { 8usize } else { 4usize };
    let times_off = base.checked_add(44)?;
    let types_off = times_off.checked_add(timecnt.checked_mul(time_sz)?)?;
    let ttinfo_off = types_off.checked_add(timecnt)?;
    let chars_off = ttinfo_off.checked_add(typecnt.checked_mul(6)?)?;
    let leap_off = chars_off.checked_add(charcnt)?;
    let leap_rec = if is_64 { 12usize } else { 8usize };
    let footer_off = leap_off
        .checked_add(leapcnt.checked_mul(leap_rec)?)?
        .checked_add(isstdcnt)?
        .checked_add(isutcnt)?;
    if ttinfo_off.checked_add(typecnt.checked_mul(6)?)? > data.len() {
        return None;
    }
    let read_ttinfo = |tidx: usize| -> Option<(i64, i64)> {
        if tidx >= typecnt {
            return None;
        }
        let off = ttinfo_off + tidx * 6;
        let utoff = read_be_i32(off)?;
        let isdst = (*data.get(off + 4)? != 0) as i64;
        Some((utoff, isdst))
    };
    let read_trans = |i: usize| -> Option<i64> {
        let off = times_off + i * time_sz;
        if is_64 { read_be_i64(off) } else { read_be_i32(off) }
    };
    if timecnt == 0 {
        if is_64 && footer_off < data.len() {
            if let Ok(footer) = std::str::from_utf8(&data[footer_off..]) {
                if let Some(res) = eval_posix_tz_rule(footer, epoch) {
                    return Some(res);
                }
            }
        }
        return read_ttinfo(0);
    }
    let first_t = read_trans(0)?;
    if epoch < first_t {
        for ti in 0..typecnt {
            if let Some((utoff, isdst)) = read_ttinfo(ti) {
                if isdst == 0 {
                    return Some((utoff, 0));
                }
            }
        }
        return read_ttinfo(0);
    }
    let last_t = read_trans(timecnt - 1)?;
    if epoch >= last_t && is_64 && footer_off < data.len() {
        if let Ok(footer) = std::str::from_utf8(&data[footer_off..]) {
            if let Some(res) = eval_posix_tz_rule(footer, epoch) {
                return Some(res);
            }
        }
    }
    let mut lo = 0usize;
    let mut hi = timecnt;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if read_trans(mid)? <= epoch {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let tidx = *data.get(types_off + lo)? as usize;
    read_ttinfo(tidx)
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
fn lookup_iana_zoneinfo_offset_and_dst(raw_tz: &str, epoch: i64) -> Option<(i64, i64)> {
    let tz = raw_tz.split('\0').next().unwrap_or("").trim();
    let tz = tz.strip_prefix(':').unwrap_or(tz);
    if tz.is_empty() || tz.len() > 256 || tz.starts_with('/') || tz.contains("..") {
        return None;
    }
    if !tz
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        return None;
    }
    for root in ["/usr/share/zoneinfo", "/var/db/timezone/zoneinfo"] {
        let path = format!("{root}/{tz}");
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.is_file() && meta.len() <= 65_536 {
                if let Ok(bytes) = std::fs::read(&path) {
                    if let Some(res) = parse_tzif_offset_and_dst(&bytes, epoch) {
                        return Some(res);
                    }
                }
            }
        }
    }
    None
}

fn parse_posix_offset_tail(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let neg_posix = match bytes[0] {
        b'+' => {
            i += 1;
            false
        }
        b'-' => {
            i += 1;
            true
        }
        b'0'..=b'9' => false,
        _ => return None,
    };
    let read_u32 = |pos: &mut usize| -> Option<i64> {
        let start = *pos;
        let mut val = 0i64;
        let mut digits = 0usize;
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() && digits < 2 {
            val = val * 10 + (bytes[*pos] - b'0') as i64;
            *pos += 1;
            digits += 1;
        }
        if *pos == start {
            None
        } else {
            Some(val)
        }
    };
    let hh = read_u32(&mut i)?;
    if hh > 24 {
        return None;
    }
    let mm = if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let m = read_u32(&mut i)?;
        if m >= 60 {
            return None;
        }
        m
    } else {
        0
    };
    let ss = if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let sec = read_u32(&mut i)?;
        if sec >= 60 {
            return None;
        }
        sec
    } else {
        0
    };
    if i < bytes.len() && !(bytes[i].is_ascii_alphabetic() || matches!(bytes[i], b'<' | b',')) {
        return None;
    }
    let mag = hh * 3_600 + mm * 60 + ss;
    // POSIX TZ sign convention: positive offset is WEST of UTC (`local = utc - mag`).
    Some(if neg_posix { mag } else { -mag })
}

/// Pure-Rust, thread-safe POSIX TZ offset parser (never mutates process environment).
fn parse_posix_tz_offset_secs(raw_tz: &str) -> Option<i64> {
    let tz = raw_tz.split('\0').next().unwrap_or("").trim();
    let tz = tz.strip_prefix(':').unwrap_or(tz);
    if tz.is_empty() {
        return Some(0);
    }
    match tz {
        "UTC" | "GMT" | "UT" | "Z" | "UCT" | "WET" | "Etc/UTC" | "Etc/GMT" | "Etc/GMT+0"
        | "Etc/GMT-0" | "Etc/GMT0" | "GMT0" | "UTC0" => return Some(0),
        "EST" => return Some(-5 * 3_600),
        "EDT" => return Some(-4 * 3_600),
        "CST" => return Some(-6 * 3_600),
        "CDT" => return Some(-5 * 3_600),
        "MST" => return Some(-7 * 3_600),
        "MDT" => return Some(-6 * 3_600),
        "PST" => return Some(-8 * 3_600),
        "PDT" => return Some(-7 * 3_600),
        "AST" => return Some(-4 * 3_600),
        "AKST" => return Some(-9 * 3_600),
        "HST" => return Some(-10 * 3_600),
        "CET" => return Some(3_600),
        "CEST" => return Some(2 * 3_600),
        "EET" => return Some(2 * 3_600),
        "EEST" => return Some(3 * 3_600),
        "JST" | "KST" => return Some(9 * 3_600),
        "IST" => return Some(5 * 3_600 + 30 * 60),
        "AEST" => return Some(10 * 3_600),
        "NZST" => return Some(12 * 3_600),
        _ => {}
    }
    if let Some(rest) = tz.strip_prefix("Etc/GMT") {
        return parse_posix_offset_tail(rest);
    }
    let rest = if let Some(after_lt) = tz.strip_prefix('<') {
        let close = after_lt.find('>')?;
        &after_lt[close + 1..]
    } else {
        let idx = tz
            .bytes()
            .position(|b| !b.is_ascii_alphabetic())
            .unwrap_or(tz.len());
        if idx == 0 {
            return None;
        }
        &tz[idx..]
    };
    parse_posix_offset_tail(rest)
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
mod posix_imp {
    use std::ffi::{c_void, CString};
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    // `libc 0.2` deprecates `time_t`/`suseconds_t` on `musl` (rust-lang/libc#1848) pending
    // libc 1.0, even though `libc::timeval` and `libc::localtime_r` still require these types.
    #[allow(deprecated)]
    pub(crate) type OsTimeT = libc::time_t;
    #[allow(deprecated)]
    pub(crate) type OsSusecondsT = libc::suseconds_t;

    // Compile-time ABI layout guards on `libc` POSIX structs.
    const _: () = {
        assert!(std::mem::size_of::<libc::sigaction>() > 0);
        assert!(std::mem::align_of::<libc::sigaction>() >= std::mem::align_of::<usize>());
        assert!(std::mem::size_of::<libc::timeval>() >= std::mem::size_of::<OsTimeT>());
        assert!(std::mem::size_of::<libc::fd_set>() >= libc::FD_SETSIZE / 8);
        assert!(std::mem::size_of::<libc::tm>() >= 9 * std::mem::size_of::<libc::c_int>());
    };

    pub const O_RDONLY: i32 = libc::O_RDONLY;
    pub const O_WRONLY: i32 = libc::O_WRONLY;
    pub const O_RDWR: i32 = libc::O_RDWR;
    pub const O_NONBLOCK: i32 = libc::O_NONBLOCK;
    pub const O_APPEND: i32 = libc::O_APPEND;
    pub const O_CREAT: i32 = libc::O_CREAT;
    pub const O_TRUNC: i32 = libc::O_TRUNC;
    pub const O_EXCL: i32 = libc::O_EXCL;

    pub const F_DUPFD: i32 = libc::F_DUPFD;
    pub const F_GETFL: i32 = libc::F_GETFL;
    pub const F_SETFL: i32 = libc::F_SETFL;

    pub const SOL_SOCKET: i32 = libc::SOL_SOCKET;
    pub const SO_REUSEADDR: i32 = libc::SO_REUSEADDR;

    pub const AF_UNIX: i32 = libc::AF_UNIX;
    pub const AF_INET: i32 = libc::AF_INET;
    pub const SOCK_STREAM: i32 = libc::SOCK_STREAM;
    pub const SOCK_DGRAM: i32 = libc::SOCK_DGRAM;
    pub const WNOHANG: i32 = libc::WNOHANG;
    pub const WUNTRACED: i32 = libc::WUNTRACED;
    pub const SEEK_SET: i32 = libc::SEEK_SET;
    pub const SEEK_CUR: i32 = libc::SEEK_CUR;
    pub const SEEK_END: i32 = libc::SEEK_END;
    pub const SHUT_RD: i32 = libc::SHUT_RD;
    pub const SHUT_WR: i32 = libc::SHUT_WR;
    pub const SHUT_RDWR: i32 = libc::SHUT_RDWR;
    pub const TIOCGWINSZ: usize = libc::TIOCGWINSZ as usize;
    pub const EAGAIN: i32 = libc::EAGAIN;
    pub const EWOULDBLOCK: i32 = libc::EWOULDBLOCK;
    pub const ENOSYS: i32 = libc::ENOSYS;

    pub fn errno_table() -> &'static [(&'static str, i64)] {
        &[
            ("EPERM", libc::EPERM as i64),
            ("ENOENT", libc::ENOENT as i64),
            ("ESRCH", libc::ESRCH as i64),
            ("EINTR", libc::EINTR as i64),
            ("EIO", libc::EIO as i64),
            ("ENXIO", libc::ENXIO as i64),
            ("E2BIG", libc::E2BIG as i64),
            ("ENOEXEC", libc::ENOEXEC as i64),
            ("EBADF", libc::EBADF as i64),
            ("ECHILD", libc::ECHILD as i64),
            ("ENOMEM", libc::ENOMEM as i64),
            ("EACCES", libc::EACCES as i64),
            ("EFAULT", libc::EFAULT as i64),
            ("EBUSY", libc::EBUSY as i64),
            ("EEXIST", libc::EEXIST as i64),
            ("EXDEV", libc::EXDEV as i64),
            ("ENODEV", libc::ENODEV as i64),
            ("ENOTDIR", libc::ENOTDIR as i64),
            ("EISDIR", libc::EISDIR as i64),
            ("EINVAL", libc::EINVAL as i64),
            ("ENFILE", libc::ENFILE as i64),
            ("EMFILE", libc::EMFILE as i64),
            ("ENOTTY", libc::ENOTTY as i64),
            ("EFBIG", libc::EFBIG as i64),
            ("ENOSPC", libc::ENOSPC as i64),
            ("ESPIPE", libc::ESPIPE as i64),
            ("EROFS", libc::EROFS as i64),
            ("EMLINK", libc::EMLINK as i64),
            ("EPIPE", libc::EPIPE as i64),
            ("EDOM", libc::EDOM as i64),
            ("ERANGE", libc::ERANGE as i64),
            ("EAGAIN", libc::EAGAIN as i64),
            ("EWOULDBLOCK", libc::EWOULDBLOCK as i64),
            ("EOPNOTSUPP", libc::EOPNOTSUPP as i64),
            ("EADDRINUSE", libc::EADDRINUSE as i64),
            ("EADDRNOTAVAIL", libc::EADDRNOTAVAIL as i64),
            ("ECONNRESET", libc::ECONNRESET as i64),
            ("ETIMEDOUT", libc::ETIMEDOUT as i64),
            ("ECONNREFUSED", libc::ECONNREFUSED as i64),
            ("ELOOP", libc::ELOOP as i64),
            ("ENAMETOOLONG", libc::ENAMETOOLONG as i64),
            ("ENOTEMPTY", libc::ENOTEMPTY as i64),
            ("ENOSYS", libc::ENOSYS as i64),
        ]
    }

    pub fn sysv_ipc_consts() -> &'static [(&'static str, i64)] {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        {
            &[
                ("IPC_PRIVATE", 0),
                ("IPC_CREAT", 512),
                ("IPC_EXCL", 1024),
                ("IPC_NOWAIT", 2048),
                ("IPC_RMID", 0),
                ("IPC_SET", 1),
                ("IPC_STAT", 2),
                ("S_IRUSR", 256),
                ("S_IWUSR", 128),
                ("S_IRWXU", 448),
                ("SETVAL", 8),
                ("GETVAL", 5),
                ("SETALL", 9),
                ("GETALL", 6),
                ("GETNCNT", 3),
                ("GETPID", 4),
                ("GETZCNT", 7),
                ("ENOSPC", libc::ENOSPC as i64),
                ("ENOSYS", libc::ENOSYS as i64),
                ("ENOMEM", libc::ENOMEM as i64),
                ("EACCES", libc::EACCES as i64),
            ]
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        )))]
        {
            &[
                ("IPC_PRIVATE", 0),
                ("IPC_CREAT", 512),
                ("IPC_EXCL", 1024),
                ("IPC_NOWAIT", 2048),
                ("IPC_RMID", 0),
                ("IPC_SET", 1),
                ("IPC_STAT", 2),
                ("S_IRUSR", 256),
                ("S_IWUSR", 128),
                ("S_IRWXU", 448),
                ("SETVAL", 16),
                ("GETVAL", 12),
                ("SETALL", 17),
                ("GETALL", 13),
                ("GETNCNT", 14),
                ("GETPID", 11),
                ("GETZCNT", 15),
                ("ENOSPC", libc::ENOSPC as i64),
                ("ENOSYS", libc::ENOSYS as i64),
                ("ENOMEM", libc::ENOMEM as i64),
                ("EACCES", libc::EACCES as i64),
            ]
        }
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::__error()
    }

    #[cfg(any(target_os = "linux", target_os = "hurd"))]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::__errno_location()
    }

    #[cfg(any(
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "android",
    ))]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::__errno()
    }

    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::___errno()
    }

    #[cfg(target_os = "aix")]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::_Errno()
    }

    #[cfg(target_os = "haiku")]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::_errnop()
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "hurd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix",
        target_os = "haiku",
    )))]
    #[inline(never)]
    unsafe fn errno_ptr() -> *mut i32 {
        libc::__error()
    }

    /// Host-only pending-signal bitmask confined to `platform` helpers invoked by `HostSysOps`.
    /// Stored as two 32-bit lock-free atomics so it remains async-signal-safe on every 32-bit
    /// and 64-bit CPU (including targets without 64-bit hardware atomics).
    /// Never accessed by `DenyAllSysOps`.
    static PENDING_SIGNALS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

    #[inline(never)]
    extern "C" fn rust_sig_handler(sig: i32) {
        if sig > 0 && (sig as u32) < 64 {
            let s = sig as u32;
            PENDING_SIGNALS[(s >> 5) as usize].fetch_or(1u32 << (s & 31), Ordering::SeqCst);
        }
    }

    #[inline(never)]
    pub fn os_last_errno() -> i32 {
        unsafe { *errno_ptr() }
    }

    #[inline]
    pub fn os_set_last_errno(e: i32) {
        unsafe {
            *errno_ptr() = e;
        }
    }

    #[inline]
    pub fn os_getuid() -> u32 {
        #[cfg(not(miri))]
        {
            unsafe { libc::getuid() }
        }
        #[cfg(miri)]
        {
            0
        }
    }

    #[inline]
    pub fn os_geteuid() -> u32 {
        #[cfg(not(miri))]
        {
            unsafe { libc::geteuid() }
        }
        #[cfg(miri)]
        {
            0
        }
    }

    #[inline]
    pub fn os_getgid() -> u32 {
        #[cfg(not(miri))]
        {
            unsafe { libc::getgid() }
        }
        #[cfg(miri)]
        {
            0
        }
    }

    #[inline]
    pub fn os_getegid() -> u32 {
        #[cfg(not(miri))]
        {
            unsafe { libc::getegid() }
        }
        #[cfg(miri)]
        {
            0
        }
    }

    #[inline(never)]
    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    pub fn os_flush_stdio() {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        #[cfg(not(miri))]
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
    }

    #[inline(never)]
    pub fn os_fork() -> Result<i32, i32> {
        os_flush_stdio();
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            Err(os_last_errno())
        } else {
            if pid == 0 {
                PENDING_SIGNALS[0].store(0, Ordering::SeqCst);
                PENDING_SIGNALS[1].store(0, Ordering::SeqCst);
            }
            Ok(pid)
        }
    }

    #[inline(never)]
    pub fn os_waitpid(pid: i32, flags: i32) -> Result<(i32, i32), i32> {
        let mut status: i32 = 0;
        let ret = unsafe { libc::waitpid(pid, &mut status, flags) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            Ok((ret, status))
        }
    }

    #[inline(never)]
    pub fn os_pipe() -> Result<(i32, i32), i32> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok((fds[0], fds[1]))
        }
    }

    #[inline(never)]
    pub fn os_dup(oldfd: i32) -> Result<i32, i32> {
        let fd = unsafe { libc::dup(oldfd) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(fd)
        }
    }

    pub fn os_dup2(oldfd: i32, newfd: i32) -> Result<(), i32> {
        if unsafe { libc::dup2(oldfd, newfd) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(())
        }
    }

    #[inline(never)]
    pub fn os_set_cloexec(fd: i32, cloexec: bool) {
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, if cloexec { libc::FD_CLOEXEC } else { 0 });
        }
    }

    pub fn os_fcntl_dupfd(fd: i32, min_fd: i32) -> Result<i32, i32> {
        let ret = unsafe { libc::fcntl(fd, F_DUPFD, min_fd) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(ret)
        }
    }

    pub fn os_flock(fd: i32, op: i32) -> Result<(), i32> {
        #[cfg(not(any(target_os = "solaris", target_os = "aix")))]
        {
            if unsafe { libc::flock(fd, op) } < 0 {
                Err(os_last_errno())
            } else {
                Ok(())
            }
        }
        #[cfg(any(target_os = "solaris", target_os = "aix"))]
        {
            const LOCK_SH: i32 = 1;
            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;
            const LOCK_UN: i32 = 8;
            let mut fl: libc::flock = unsafe { std::mem::zeroed() };
            fl.l_whence = libc::SEEK_SET as _;
            fl.l_start = 0;
            fl.l_len = 0;
            fl.l_type = if (op & LOCK_UN) != 0 {
                libc::F_UNLCK as _
            } else if (op & LOCK_EX) != 0 {
                libc::F_WRLCK as _
            } else if (op & LOCK_SH) != 0 {
                libc::F_RDLCK as _
            } else {
                return Err(libc::EINVAL);
            };
            let cmd = if (op & LOCK_NB) != 0 {
                libc::F_SETLK
            } else {
                libc::F_SETLKW
            };
            if unsafe { libc::fcntl(fd, cmd, &fl) } < 0 {
                Err(os_last_errno())
            } else {
                Ok(())
            }
        }
    }

    #[inline(never)]
    pub fn os_kill(pid: i32, sig: i32) -> Result<(), i32> {
        if unsafe { libc::kill(pid, sig) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    pub fn os_alarm(secs: u32) -> u32 {
        unsafe { libc::alarm(secs) }
    }

    #[inline(never)]
    pub fn os_install_sig_handler(sig: i32, ignore: bool, default: bool) -> Result<(), i32> {
        let handler: libc::sighandler_t = if default {
            libc::SIG_DFL
        } else if ignore {
            libc::SIG_IGN
        } else {
            rust_sig_handler as *const () as libc::sighandler_t
        };
        let flags = if default || ignore || sig == libc::SIGALRM {
            0
        } else {
            libc::SA_RESTART
        };
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        act.sa_sigaction = handler;
        act.sa_flags = flags;
        unsafe {
            libc::sigemptyset(&mut act.sa_mask);
        }
        if unsafe { libc::sigaction(sig, &act, std::ptr::null_mut()) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    pub fn take_pending_signals() -> u64 {
        let lo = PENDING_SIGNALS[0].swap(0, Ordering::SeqCst) as u64;
        let hi = PENDING_SIGNALS[1].swap(0, Ordering::SeqCst) as u64;
        lo | (hi << 32)
    }

    #[inline]
    pub fn has_pending_signals() -> bool {
        (PENDING_SIGNALS[0].load(Ordering::Relaxed) | PENDING_SIGNALS[1].load(Ordering::Relaxed))
            != 0
    }

    #[inline(never)]
    pub fn sig_name_to_num(name: &str) -> Option<i32> {
        let trimmed = name.trim();
        if let Ok(n) = trimmed.parse::<i32>() {
            if (0..64).contains(&n) {
                return Some(n);
            }
            return None;
        }
        let s = trimmed.strip_prefix("SIG").unwrap_or(trimmed);
        Some(match s {
            "ZERO" => 0,
            "HUP" => libc::SIGHUP,
            "INT" => libc::SIGINT,
            "QUIT" => libc::SIGQUIT,
            "ILL" => libc::SIGILL,
            "TRAP" => libc::SIGTRAP,
            "ABRT" | "IOT" => libc::SIGABRT,
            "BUS" => libc::SIGBUS,
            "FPE" => libc::SIGFPE,
            "KILL" => libc::SIGKILL,
            "USR1" => libc::SIGUSR1,
            "SEGV" => libc::SIGSEGV,
            "USR2" => libc::SIGUSR2,
            "PIPE" => libc::SIGPIPE,
            "ALRM" => libc::SIGALRM,
            "TERM" => libc::SIGTERM,
            "CHLD" | "CLD" => libc::SIGCHLD,
            "CONT" => libc::SIGCONT,
            "STOP" => libc::SIGSTOP,
            "TSTP" => libc::SIGTSTP,
            "TTIN" => libc::SIGTTIN,
            "TTOU" => libc::SIGTTOU,
            "URG" => libc::SIGURG,
            "XCPU" => libc::SIGXCPU,
            "XFSZ" => libc::SIGXFSZ,
            "VTALRM" => libc::SIGVTALRM,
            "PROF" => libc::SIGPROF,
            "WINCH" => libc::SIGWINCH,
            "IO" | "POLL" => libc::SIGIO,
            "SYS" => libc::SIGSYS,
            _ => return None,
        })
    }

    #[inline(never)]
    pub fn sig_num_to_name(num: i32) -> Option<&'static str> {
        Some(match num {
            0 => "ZERO",
            libc::SIGHUP => "HUP",
            libc::SIGINT => "INT",
            libc::SIGQUIT => "QUIT",
            libc::SIGILL => "ILL",
            libc::SIGTRAP => "TRAP",
            libc::SIGABRT => "ABRT",
            libc::SIGBUS => "BUS",
            libc::SIGFPE => "FPE",
            libc::SIGKILL => "KILL",
            libc::SIGUSR1 => "USR1",
            libc::SIGSEGV => "SEGV",
            libc::SIGUSR2 => "USR2",
            libc::SIGPIPE => "PIPE",
            libc::SIGALRM => "ALRM",
            libc::SIGTERM => "TERM",
            libc::SIGCHLD => "CHLD",
            libc::SIGCONT => "CONT",
            libc::SIGSTOP => "STOP",
            libc::SIGTSTP => "TSTP",
            libc::SIGTTIN => "TTIN",
            libc::SIGTTOU => "TTOU",
            libc::SIGURG => "URG",
            libc::SIGXCPU => "XCPU",
            libc::SIGXFSZ => "XFSZ",
            libc::SIGVTALRM => "VTALRM",
            libc::SIGPROF => "PROF",
            libc::SIGWINCH => "WINCH",
            libc::SIGIO => "IO",
            libc::SIGSYS => "SYS",
            _ => return None,
        })
    }

    #[inline(never)]
    fn timeval_from_micros(us: u64) -> libc::timeval {
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        tv.tv_sec = (us / 1_000_000).min(OsTimeT::MAX as u64) as OsTimeT;
        tv.tv_usec = (us % 1_000_000) as OsSusecondsT;
        tv
    }

    #[inline(never)]
    fn encode_fd_set(slice: &[u8], max_fd: usize) -> libc::fd_set {
        let mut set: libc::fd_set = unsafe { std::mem::zeroed() };
        unsafe {
            libc::FD_ZERO(&mut set);
        }
        let limit = max_fd.min(libc::FD_SETSIZE);
        let nbytes = limit.div_ceil(8).min(slice.len());
        for (bi, &b) in slice[..nbytes].iter().enumerate() {
            let mut m = b;
            let base = bi * 8;
            while m != 0 {
                let tz = m.trailing_zeros() as usize;
                let fd = base + tz;
                if fd < limit {
                    unsafe {
                        libc::FD_SET(fd as libc::c_int, &mut set);
                    }
                }
                m &= m - 1;
            }
        }
        set
    }

    #[inline(never)]
    fn decode_fd_set(set: &libc::fd_set, slice: &mut [u8], max_fd: usize) {
        slice.fill(0);
        let limit = max_fd.min(libc::FD_SETSIZE).min(slice.len().saturating_mul(8));
        for fd in 0..limit {
            if unsafe { libc::FD_ISSET(fd as libc::c_int, set) } {
                slice[fd / 8] |= 1u8 << (fd % 8);
            }
        }
    }

    static FD_CHANGE_EPOCH: AtomicUsize = AtomicUsize::new(1);

    #[inline]
    pub fn notify_fd_changed() {
        FD_CHANGE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(target_os = "macos")]
    mod macos_kq {
        use std::cell::RefCell;

        // Compile-time ABI layout guards on macOS kqueue `libc` types.
        const _: () = {
            assert!(std::mem::size_of::<libc::kevent>() >= 24);
            assert!(std::mem::align_of::<libc::kevent>() >= 4);
            assert!(
                std::mem::size_of::<libc::timespec>() == 2 * std::mem::size_of::<libc::time_t>()
            );
        };

        struct KqCache {
            kq: i32,
            pid: i32,
            epoch: u64,
            reg_r: [u64; 8],
            reg_w: [u64; 8],
        }

        impl KqCache {
            const fn new() -> Self {
                Self {
                    kq: -1,
                    pid: 0,
                    epoch: 0,
                    reg_r: [0; 8],
                    reg_w: [0; 8],
                }
            }

            #[inline(never)]
            fn reset(&mut self, cur_pid: i32, cur_epoch: u64) -> bool {
                if self.kq >= 0 && self.pid == cur_pid {
                    unsafe {
                        libc::close(self.kq);
                    }
                }
                let fd = unsafe { libc::kqueue() };
                if fd < 0 {
                    self.kq = -1;
                    return false;
                }
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                self.kq = fd;
                self.pid = cur_pid;
                self.epoch = cur_epoch;
                self.reg_r = [0; 8];
                self.reg_w = [0; 8];
                true
            }
        }

        impl Drop for KqCache {
            fn drop(&mut self) {
                if self.kq >= 0 && unsafe { libc::getpid() } == self.pid {
                    unsafe {
                        libc::close(self.kq);
                    }
                }
            }
        }

        thread_local! {
            /// Host-only per-thread kqueue cache confined to `platform::os_select` (invoked by `HostSysOps`).
            /// Never touched by `DenyAllSysOps`.
            static KQ_CACHE: RefCell<KqCache> = const { RefCell::new(KqCache::new()) };
        }

        #[inline(never)]
        fn read_mask_words(slice: Option<&[u8]>, max_fd: usize) -> [u64; 8] {
            let mut words = [0u64; 8];
            let Some(s) = slice else {
                return words;
            };
            let nbytes = ((max_fd + 7) >> 3).min(s.len()).min(64);
            if nbytes == 0 {
                return words;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    s.as_ptr(),
                    words.as_mut_ptr() as *mut u8,
                    nbytes,
                );
            }
            let rem_bits = max_fd & 63;
            let full_words = max_fd >> 6;
            if full_words < 8 {
                if rem_bits > 0 {
                    words[full_words] &= (1u64 << rem_bits) - 1;
                    for w in &mut words[full_words + 1..] {
                        *w = 0;
                    }
                } else {
                    for w in &mut words[full_words..] {
                        *w = 0;
                    }
                }
            }
            words
        }

        #[inline(never)]
        pub fn try_select_kqueue(
            max_fd: usize,
            r: Option<&mut [u8]>,
            w: Option<&mut [u8]>,
            timeout_us: Option<u64>,
        ) -> Option<Result<i32, i32>> {
            if max_fd == 0 || max_fd > 512 {
                return None;
            }
            let req_r = read_mask_words(r.as_deref(), max_fd);
            let req_w = read_mask_words(w.as_deref(), max_fd);
            let total_filters: u32 = req_r.iter().map(|x| x.count_ones()).sum::<u32>()
                + req_w.iter().map(|x| x.count_ones()).sum::<u32>();
            if total_filters == 0 || total_filters > 128 {
                return None;
            }

            let cur_pid = unsafe { libc::getpid() };
            let cur_epoch = super::FD_CHANGE_EPOCH.load(std::sync::atomic::Ordering::Relaxed) as u64;

            KQ_CACHE.with(|cell| {
                let mut cache = cell.borrow_mut();
                if cache.kq < 0 || cache.pid != cur_pid || cache.epoch != cur_epoch {
                    if !cache.reset(cur_pid, cur_epoch) {
                        return None;
                    }
                }

                let mut changes = [libc::kevent {
                    ident: 0,
                    filter: 0,
                    flags: 0,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                }; 64];
                let mut nchanges = 0usize;

                let nwords = ((max_fd + 63) >> 6).min(8);
                for wi in 0..8 {
                    let nr = if wi < nwords { req_r[wi] } else { 0 };
                    let mut diff_r = nr ^ cache.reg_r[wi];
                    while diff_r != 0 {
                        if nchanges >= changes.len() {
                            return None;
                        }
                        let bit = diff_r.trailing_zeros() as usize;
                        diff_r &= diff_r - 1;
                        let fd = (wi << 6) | bit;
                        let add = ((nr >> bit) & 1) != 0;
                        if add
                            && super::os_getsockopt_int(fd as i32, super::SOL_SOCKET, libc::SO_TYPE)
                                .is_err()
                        {
                            return None;
                        }
                        changes[nchanges] = libc::kevent {
                            ident: fd,
                            filter: libc::EVFILT_READ,
                            flags: if add {
                                libc::EV_ADD | libc::EV_ENABLE
                            } else {
                                libc::EV_DELETE
                            },
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        nchanges += 1;
                    }
                    let nw = if wi < nwords { req_w[wi] } else { 0 };
                    let mut diff_w = nw ^ cache.reg_w[wi];
                    while diff_w != 0 {
                        if nchanges >= changes.len() {
                            return None;
                        }
                        let bit = diff_w.trailing_zeros() as usize;
                        diff_w &= diff_w - 1;
                        let fd = (wi << 6) | bit;
                        let add = ((nw >> bit) & 1) != 0;
                        if add
                            && super::os_getsockopt_int(fd as i32, super::SOL_SOCKET, libc::SO_TYPE)
                                .is_err()
                        {
                            return None;
                        }
                        changes[nchanges] = libc::kevent {
                            ident: fd,
                            filter: libc::EVFILT_WRITE,
                            flags: if add {
                                libc::EV_ADD | libc::EV_ENABLE
                            } else {
                                libc::EV_DELETE
                            },
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        nchanges += 1;
                    }
                }

                let ts = timeout_us.map(|us| libc::timespec {
                    tv_sec: (us / 1_000_000).min(libc::time_t::MAX as u64) as libc::time_t,
                    tv_nsec: ((us % 1_000_000) * 1_000) as libc::c_long,
                });
                let ts_ptr = ts
                    .as_ref()
                    .map_or(std::ptr::null(), |t| t as *const libc::timespec);
                let ch_ptr = if nchanges > 0 {
                    changes.as_ptr()
                } else {
                    std::ptr::null()
                };

                let mut events = [libc::kevent {
                    ident: 0,
                    filter: 0,
                    flags: 0,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                }; 128];

                let ret = unsafe {
                    libc::kevent(
                        cache.kq,
                        ch_ptr,
                        nchanges as i32,
                        events.as_mut_ptr(),
                        events.len() as i32,
                        ts_ptr,
                    )
                };
                if ret < 0 {
                    let err = super::os_last_errno();
                    if nchanges > 0 {
                        cache.epoch = 0;
                    }
                    return Some(Err(err));
                }

                let count = ret as usize;
                let mut had_err = false;
                for ev in &events[..count] {
                    if (ev.flags & libc::EV_ERROR) != 0 && ev.data != 0 {
                        had_err = true;
                        break;
                    }
                }
                if had_err {
                    cache.epoch = 0;
                    return None;
                }

                cache.reg_r = req_r;
                cache.reg_w = req_w;

                if let Some(rs) = r {
                    rs.fill(0);
                    if let Some(ws) = w {
                        ws.fill(0);
                        let mut nready = 0i32;
                        for ev in &events[..count] {
                            let fd = ev.ident;
                            let byte_idx = fd >> 3;
                            let bit = 1u8 << (fd & 7);
                            if ev.filter == libc::EVFILT_READ && byte_idx < rs.len() {
                                if (rs[byte_idx] & bit) == 0 {
                                    rs[byte_idx] |= bit;
                                    nready += 1;
                                }
                            } else if ev.filter == libc::EVFILT_WRITE && byte_idx < ws.len() {
                                if (ws[byte_idx] & bit) == 0 {
                                    ws[byte_idx] |= bit;
                                    nready += 1;
                                }
                            }
                        }
                        return Some(Ok(nready));
                    } else {
                        let mut nready = 0i32;
                        for ev in &events[..count] {
                            if ev.filter == libc::EVFILT_READ {
                                let fd = ev.ident;
                                let byte_idx = fd >> 3;
                                let bit = 1u8 << (fd & 7);
                                if byte_idx < rs.len() && (rs[byte_idx] & bit) == 0 {
                                    rs[byte_idx] |= bit;
                                    nready += 1;
                                }
                            }
                        }
                        return Some(Ok(nready));
                    }
                } else if let Some(ws) = w {
                    ws.fill(0);
                    let mut nready = 0i32;
                    for ev in &events[..count] {
                        if ev.filter == libc::EVFILT_WRITE {
                            let fd = ev.ident;
                            let byte_idx = fd >> 3;
                            let bit = 1u8 << (fd & 7);
                            if byte_idx < ws.len() && (ws[byte_idx] & bit) == 0 {
                                ws[byte_idx] |= bit;
                                nready += 1;
                            }
                        }
                    }
                    return Some(Ok(nready));
                }
                Some(Ok(0))
            })
        }
    }

    #[inline(never)]
    pub fn os_select(
        nfds: i32,
        mut r: Option<&mut [u8]>,
        mut w: Option<&mut [u8]>,
        mut e: Option<&mut [u8]>,
        timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        let clamped_nfds = nfds.clamp(0, libc::FD_SETSIZE as i32);
        let max_fd = clamped_nfds as usize;
        #[cfg(target_os = "macos")]
        if e.is_none() && max_fd > 0 && max_fd <= 512 {
            if let Some(res) = macos_kq::try_select_kqueue(
                max_fd,
                r.as_deref_mut(),
                w.as_deref_mut(),
                timeout_us,
            ) {
                return res;
            }
        }
        let mut r_set = r.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut w_set = w.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut e_set = e.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut tv = timeout_us.map(timeval_from_micros);

        let r_ptr = r_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let w_ptr = w_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let e_ptr = e_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let tv_ptr = tv.as_mut().map_or(std::ptr::null_mut(), |t| t as *mut _);

        let ret = unsafe { libc::select(clamped_nfds, r_ptr, w_ptr, e_ptr, tv_ptr) };
        if ret < 0 {
            return Err(os_last_errno());
        }
        if let (Some(slice), Some(set)) = (r.as_deref_mut(), r_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        if let (Some(slice), Some(set)) = (w.as_deref_mut(), w_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        if let (Some(slice), Some(set)) = (e.as_deref_mut(), e_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        Ok(ret)
    }

    pub fn os_socketpair(domain: i32, ty: i32, proto: i32) -> Result<(i32, i32), i32> {
        let mut sv = [0i32; 2];
        if unsafe { libc::socketpair(domain, ty, proto, sv.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok((sv[0], sv[1]))
        }
    }

    pub fn os_set_nonblock(fd: i32, nonblock: bool) -> Result<(), i32> {
        let flags = unsafe { libc::fcntl(fd, F_GETFL, 0) };
        if flags < 0 {
            return Err(os_last_errno());
        }
        let new_flags = if nonblock {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        if unsafe { libc::fcntl(fd, F_SETFL, new_flags) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    pub fn os_open_fd(path: &str, flags: i32, mode: u32) -> Result<i32, i32> {
        let cpath = CString::new(path).map_err(|_| libc::EINVAL)?;
        let fd = unsafe { libc::open(cpath.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(fd)
        }
    }

    pub fn os_read_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_write_fd(fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    #[inline(never)]
    pub fn os_lseek_fd(fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        let pos = unsafe { libc::lseek(fd, offset as libc::off_t, whence) };
        if pos < 0 {
            Err(os_last_errno())
        } else {
            Ok(pos as u64)
        }
    }

    #[inline(never)]
    pub fn os_close_fd(fd: i32) -> Result<(), i32> {
        notify_fd_changed();
        if unsafe { libc::close(fd) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_setsockopt_int(fd: i32, level: i32, optname: i32, val: i32) -> Result<(), i32> {
        if unsafe {
            libc::setsockopt(
                fd,
                level,
                optname,
                &val as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        } < 0
        {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    pub fn os_getsockopt_int(fd: i32, level: i32, optname: i32) -> Result<i32, i32> {
        let mut val: i32 = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                level,
                optname,
                &mut val as *mut i32 as *mut c_void,
                &mut len,
            )
        } < 0
        {
            Err(os_last_errno())
        } else {
            Ok(val)
        }
    }

    pub fn os_shutdown_fd(fd: i32, how: i32) -> Result<(), i32> {
        if unsafe { libc::shutdown(fd, how) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_send_fd(fd: i32, buf: &[u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { libc::send(fd, buf.as_ptr() as *const c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_recv_fd(fd: i32, buf: &mut [u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if !(secs.is_finite() && secs > 0.0) {
            return 0.0;
        }
        let target = Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX);
        let chunk = Duration::from_millis(25);
        let start = Instant::now();
        loop {
            if has_pending_signals() {
                break;
            }
            let elapsed = start.elapsed();
            if elapsed >= target {
                break;
            }
            let rem = target - elapsed;
            std::thread::sleep(rem.min(chunk));
        }
        start.elapsed().as_secs_f64()
    }

    /// Thread-safe localtime conversion without mutating process `TZ` environment variables.
    /// Explicit POSIX `TZ` strings (`UTC`, `GMT`, `EST`, `UTC±HH[:MM]`, etc.) are parsed in
    /// pure Rust; otherwise `libc::localtime_r` is called directly against the process timezone.
    #[cold]
    #[inline(never)]
    pub fn os_localtime_r_with_tz(
        secs: i64,
        tz_opt: Option<&str>,
    ) -> Option<(i64, i64, i64, i64, i64, i64, i64, i64, i64)> {
        if let Some(tz) = tz_opt {
            if let Some((offset_secs, is_dst)) = super::eval_posix_tz_rule(tz, secs) {
                return Some(super::epoch_to_tm_with_offset_and_dst(secs, offset_secs, is_dst));
            }
            if let Some((offset_secs, is_dst)) = super::lookup_iana_zoneinfo_offset_and_dst(tz, secs) {
                return Some(super::epoch_to_tm_with_offset_and_dst(secs, offset_secs, is_dst));
            }
            if let Some(offset_secs) = super::parse_posix_tz_offset_secs(tz) {
                return Some(super::epoch_to_tm_with_offset(secs, offset_secs));
            }
        }
        let t = OsTimeT::try_from(secs).ok()?;
        unsafe {
            let mut out: libc::tm = std::mem::zeroed();
            let p = libc::localtime_r(&t as *const OsTimeT, &mut out as *mut libc::tm);
            if p.is_null() {
                None
            } else {
                Some((
                    out.tm_sec as i64,
                    out.tm_min as i64,
                    out.tm_hour as i64,
                    out.tm_mday as i64,
                    out.tm_mon as i64,
                    out.tm_year as i64,
                    out.tm_wday as i64,
                    out.tm_yday as i64,
                    out.tm_isdst as i64,
                ))
            }
        }
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
mod posix_imp {
    pub const O_RDONLY: i32 = 0x0000;
    pub const O_WRONLY: i32 = 0x0001;
    pub const O_RDWR: i32 = 0x0002;
    pub const O_CREAT: i32 = 0x0100;
    pub const O_EXCL: i32 = 0x0400;
    pub const O_TRUNC: i32 = 0x0200;
    pub const O_APPEND: i32 = 0x0008;
    pub const O_NONBLOCK: i32 = 0x0800;

    pub const F_DUPFD: i32 = 0;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;

    pub const AF_UNIX: i32 = 1;
    pub const AF_INET: i32 = 2;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOCK_DGRAM: i32 = 2;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_REUSEADDR: i32 = 0x0004;
    pub const WNOHANG: i32 = 1;
    pub const WUNTRACED: i32 = 2;
    pub const SEEK_SET: i32 = 0;
    pub const SEEK_CUR: i32 = 1;
    pub const SEEK_END: i32 = 2;
    pub const SHUT_RD: i32 = 0;
    pub const SHUT_WR: i32 = 1;
    pub const SHUT_RDWR: i32 = 2;
    pub const TIOCGWINSZ: usize = 0x5413;
    pub const EAGAIN: i32 = 11;
    pub const EWOULDBLOCK: i32 = 11;
    pub const ENOSYS: i32 = 38;

    pub fn errno_table() -> &'static [(&'static str, i64)] {
        &[
            ("EPERM", 1), ("ENOENT", 2), ("ESRCH", 3), ("EINTR", 4), ("EIO", 5),
            ("ENXIO", 6), ("E2BIG", 7), ("ENOEXEC", 8), ("EBADF", 9), ("ECHILD", 10),
            ("EAGAIN", 11), ("EWOULDBLOCK", 11), ("ENOMEM", 12), ("EACCES", 13), ("EFAULT", 14),
            ("EBUSY", 16), ("EEXIST", 17), ("EXDEV", 18), ("ENODEV", 19), ("ENOTDIR", 20),
            ("EISDIR", 21), ("EINVAL", 22), ("ENFILE", 23), ("EMFILE", 24), ("ENOTTY", 25),
            ("EFBIG", 27), ("ENOSPC", 28), ("ESPIPE", 29), ("EROFS", 30), ("EMLINK", 31),
            ("EPIPE", 32), ("EDOM", 33), ("ERANGE", 34), ("ENAMETOOLONG", 36), ("ENOSYS", 38),
            ("ENOTEMPTY", 39), ("ELOOP", 40), ("EOPNOTSUPP", 95), ("EADDRINUSE", 98),
            ("EADDRNOTAVAIL", 99), ("ECONNRESET", 104), ("ETIMEDOUT", 110), ("ECONNREFUSED", 111),
        ]
    }

    pub fn sysv_ipc_consts() -> &'static [(&'static str, i64)] {
        &[
            ("IPC_PRIVATE", 0), ("IPC_CREAT", 512), ("IPC_EXCL", 1024), ("IPC_NOWAIT", 2048),
            ("IPC_RMID", 0), ("IPC_SET", 1), ("IPC_STAT", 2),
            ("S_IRUSR", 256), ("S_IWUSR", 128), ("S_IRWXU", 448),
            ("SETVAL", 16), ("GETVAL", 12), ("SETALL", 17), ("GETALL", 13),
            ("GETNCNT", 14), ("GETPID", 11), ("GETZCNT", 15),
            ("ENOSPC", 28), ("ENOSYS", 38), ("ENOMEM", 12), ("EACCES", 13),
        ]
    }

    const ENOSYS_ERR: i32 = 38;

    #[inline(never)]
    pub fn os_last_errno() -> i32 {
        ENOSYS_ERR
    }

    #[inline]
    pub fn os_set_last_errno(_e: i32) {}

    #[cfg(not(target_arch = "wasm32"))]
    #[inline(never)]
    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[inline(never)]
    pub fn os_strerror(errno: i32) -> String {
        format!("OS error {errno}")
    }

    pub fn os_flush_stdio() {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
        }
    }

    #[inline(never)]
    pub fn os_fork() -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_waitpid(_pid: i32, _flags: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_pipe() -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_dup(_oldfd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_dup2(_oldfd: i32, _newfd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_set_cloexec(_fd: i32, _cloexec: bool) {}

    pub fn os_fcntl_dupfd(_fd: i32, _min_fd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_flock(_fd: i32, _op: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_kill(_pid: i32, _sig: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_alarm(_secs: u32) -> u32 {
        0
    }

    #[inline(never)]
    pub fn os_install_sig_handler(_sig: i32, _ignore: bool, _default: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn take_pending_signals() -> u64 {
        0
    }

    #[inline]
    pub fn has_pending_signals() -> bool {
        false
    }

    #[inline(never)]
    pub fn sig_name_to_num(_name: &str) -> Option<i32> {
        None
    }

    #[inline(never)]
    pub fn sig_num_to_name(_num: i32) -> Option<&'static str> {
        None
    }

    #[inline(never)]
    pub fn os_select(
        _nfds: i32,
        _r: Option<&mut [u8]>,
        _w: Option<&mut [u8]>,
        _e: Option<&mut [u8]>,
        _timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_socketpair(_domain: i32, _ty: i32, _proto: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_set_nonblock(_fd: i32, _nonblock: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_open_fd(_path: &str, _flags: i32, _mode: u32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_read_fd(_fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_write_fd(_fd: i32, _buf: &[u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_lseek_fd(_fd: i32, _offset: i64, _whence: i32) -> Result<u64, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn notify_fd_changed() {}

    #[inline(never)]
    pub fn os_close_fd(_fd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_setsockopt_int(_fd: i32, _level: i32, _optname: i32, _val: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    pub fn os_getsockopt_int(_fd: i32, _level: i32, _optname: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_shutdown_fd(_fd: i32, _how: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_send_fd(_fd: i32, _buf: &[u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_recv_fd(_fd: i32, _buf: &mut [u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if secs > 0.0 && secs.is_finite() {
            super::sleep_secs(secs);
            return secs;
        }
        0.0
    }

    pub fn os_getuid() -> u32 { 0 }
    pub fn os_geteuid() -> u32 { 0 }
    pub fn os_getgid() -> u32 { 0 }
    pub fn os_getegid() -> u32 { 0 }
    #[cold]
    #[inline(never)]
    pub fn os_localtime_r_with_tz(
        secs: i64,
        tz_opt: Option<&str>,
    ) -> Option<(i64, i64, i64, i64, i64, i64, i64, i64, i64)> {
        if let Some(tz) = tz_opt {
            if let Some((offset_secs, is_dst)) = super::eval_posix_tz_rule(tz, secs) {
                return Some(super::epoch_to_tm_with_offset_and_dst(secs, offset_secs, is_dst));
            }
            if let Some(offset_secs) = super::parse_posix_tz_offset_secs(tz) {
                return Some(super::epoch_to_tm_with_offset(secs, offset_secs));
            }
        }
        None
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub(crate) use posix_imp::{OsSusecondsT, OsTimeT};

pub use posix_imp::{
    errno_table, has_pending_signals, notify_fd_changed, os_alarm, os_close_fd, os_dup, os_dup2,
    os_fcntl_dupfd, os_flock, os_flush_stdio, os_fork, os_getegid, os_geteuid, os_getgid,
    os_getsockopt_int, os_getuid, os_install_sig_handler, os_kill, os_last_errno,
    os_localtime_r_with_tz, os_lseek_fd, os_open_fd, os_pipe, os_read_fd, os_recv_fd, os_select,
    os_send_fd, os_set_cloexec, os_set_last_errno, os_set_nonblock, os_setsockopt_int,
    os_shutdown_fd, os_sleep_interruptible, os_socketpair, os_strerror, os_waitpid, os_write_fd,
    sig_name_to_num, sig_num_to_name, sysv_ipc_consts, take_pending_signals, AF_INET, AF_UNIX,
    EAGAIN, ENOSYS, EWOULDBLOCK, F_DUPFD, F_GETFL, F_SETFL, O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET, SHUT_RD, SHUT_RDWR,
    SHUT_WR, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR, TIOCGWINSZ, WNOHANG, WUNTRACED,
};
