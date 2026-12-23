//! Platform abstractions so `perlrs` compiles cleanly on both native targets and `wasm32-unknown-unknown`.

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[inline]
    pub fn unix_time_secs_f64() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }

    #[inline]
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
            std::thread::sleep(std::time::Duration::from_secs_f64(secs));
        }
    }

    #[inline]
    pub fn process_id() -> i64 {
        std::process::id() as i64
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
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

    #[inline]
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

    #[inline]
    pub fn process_id() -> i64 {
        1
    }
}

pub use imp::{
    process_id, sleep_secs, unix_time_nanos, unix_time_secs, unix_time_secs_f64,
    unix_time_secs_micros,
};
