//! Kani formal verification harnesses for SysV IPC and `ioctl` buffer bounds.
//!
//! Mirrors `os_shmread`, `os_shmwrite`, `os_msgrcv`, `os_msgsnd`, `os_semop`, and
//! `os_ioctl` validation guards in `src/perlfunc_ext.rs`. Gated with `#[cfg(kani)]`
//! so standard `rustc --crate-type lib --edition 2021` compiles cleanly without `cargo-kani`.

/// Hard 16 MiB cap enforced on SysV IPC transfers and `ioctl` user buffers (`src/perlfunc_ext.rs`).
pub const MAX_IPC_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SEMOP_COUNT: usize = 1024;
pub const EINVAL: i32 = 22;

/// Validated byte span `[start, end)` within a SysV shared-memory segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShmReadPlan {
    pub pos: usize,
    pub size: usize,
    pub end: usize,
}

/// Validated write + zero-padding plan within a SysV shared-memory segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShmWritePlan {
    pub pos: usize,
    pub copy_len: usize,
    pub zero_off: usize,
    pub zero_len: usize,
    pub end: usize,
}

/// Exact bounds check from `os_shmread` (`src/perlfunc_ext.rs:853`).
#[inline]
pub fn validate_shmread(segsz: usize, pos: usize, size: usize) -> Result<ShmReadPlan, i32> {
    if size > MAX_IPC_BYTES {
        return Err(EINVAL);
    }
    let Some(end) = pos.checked_add(size) else {
        return Err(EINVAL);
    };
    if end > segsz {
        return Err(EINVAL);
    }
    Ok(ShmReadPlan { pos, size, end })
}

/// Exact bounds check from `os_shmwrite` (`src/perlfunc_ext.rs:878`).
#[inline]
pub fn validate_shmwrite(
    segsz: usize,
    data_len: usize,
    pos: usize,
    size: usize,
) -> Result<ShmWritePlan, i32> {
    if size > MAX_IPC_BYTES {
        return Err(EINVAL);
    }
    let Some(end) = pos.checked_add(size) else {
        return Err(EINVAL);
    };
    if end > segsz {
        return Err(EINVAL);
    }
    let copy_len = if data_len < size { data_len } else { size };
    let zero_off = pos + copy_len;
    let zero_len = size - copy_len;
    Ok(ShmWritePlan {
        pos,
        copy_len,
        zero_off,
        zero_len,
        end,
    })
}

/// Exact buffer sizing check from `os_msgrcv` (`src/perlfunc_ext.rs:1109`).
#[inline]
pub fn validate_msgrcv_alloc(size: usize, long_sz: usize) -> Result<usize, i32> {
    if size > MAX_IPC_BYTES {
        return Err(EINVAL);
    }
    let Some(total) = long_sz.checked_add(size) else {
        return Err(EINVAL);
    };
    Ok(total)
}

/// Post-syscall truncation length check for `os_msgrcv` when kernel returns `0 <= rc <= size`.
#[inline]
pub fn validate_msgrcv_truncate(
    total: usize,
    long_sz: usize,
    size: usize,
    rc: isize,
) -> Result<usize, i32> {
    if rc < 0 {
        return Err(EINVAL);
    }
    let n = rc as usize;
    if n > size {
        return Err(EINVAL);
    }
    let Some(final_len) = long_sz.checked_add(n) else {
        return Err(EINVAL);
    };
    if final_len > total {
        return Err(EINVAL);
    }
    Ok(final_len)
}

/// Exact `os_msgsnd` message-length check (`src/perlfunc_ext.rs:1095`).
#[inline]
pub fn validate_msgsnd(msg_len: usize, long_sz: usize) -> Result<usize, i32> {
    if msg_len < long_sz {
        return Err(EINVAL);
    }
    Ok(msg_len - long_sz)
}

/// Exact `os_semop` array count and byte-length check (`src/perlfunc_ext.rs:943`).
#[inline]
pub fn validate_semop(ops_bytes_len: usize, elem_sz: usize) -> Result<(usize, usize), i32> {
    if elem_sz == 0 {
        return Err(EINVAL);
    }
    let nsops = ops_bytes_len / elem_sz;
    if nsops == 0 || nsops > MAX_SEMOP_COUNT {
        return Err(EINVAL);
    }
    let Some(copy_bytes) = nsops.checked_mul(elem_sz) else {
        return Err(EINVAL);
    };
    Ok((nsops, copy_bytes))
}

/// Exact macOS/BSD `os_ioctl` buffer-length & IOCPARM validation (`src/perlfunc_ext.rs:594`).
#[inline]
pub fn validate_ioctl_darwin(req: usize, buf_len: usize) -> Result<usize, i32> {
    const IOC_OUT: usize = 0x4000_0000;
    const IOC_IN: usize = 0x8000_0000;
    const IOCPARM_MASK: usize = 0x1fff;

    if buf_len > MAX_IPC_BYTES {
        return Err(EINVAL);
    }
    let encoded_size = if (req & (IOC_IN | IOC_OUT)) != 0 {
        (req >> 16) & IOCPARM_MASK
    } else {
        0
    };
    if encoded_size > 0 && buf_len < encoded_size {
        return Err(EINVAL);
    }
    Ok(encoded_size)
}

/// Exact Linux `os_ioctl` buffer-length & `_IOC_SIZE` validation (`src/perlfunc_ext.rs:611`).
#[inline]
pub fn validate_ioctl_linux(req: usize, buf_len: usize) -> Result<usize, i32> {
    if buf_len > MAX_IPC_BYTES {
        return Err(EINVAL);
    }
    let dir = (req >> 30) & 0x3;
    let encoded_size = if dir != 0 {
        (req >> 16) & 0x3fff
    } else {
        0
    };
    if encoded_size > 0 && buf_len < encoded_size {
        return Err(EINVAL);
    }
    Ok(encoded_size)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves `os_shmread` enforces the 16 MiB cap and non-wrapping `[pos..pos+size] <= segsz`.
    #[kani::proof]
    fn verify_shmread_cap_and_non_wrapping_bounds() {
        let segsz: usize = kani::any();
        let pos: usize = kani::any();
        let size: usize = kani::any();

        match validate_shmread(segsz, pos, size) {
            Ok(plan) => {
                assert!(size <= MAX_IPC_BYTES);
                assert_eq!(plan.pos, pos);
                assert_eq!(plan.size, size);
                assert_eq!(plan.end, pos + size);
                assert!(plan.pos <= plan.end);
                assert!(plan.end <= segsz);
                assert_eq!(plan.end - plan.pos, size);
            }
            Err(e) => {
                assert_eq!(e, EINVAL);
                let out_of_bounds = size > MAX_IPC_BYTES
                    || pos.checked_add(size).map_or(true, |end| end > segsz);
                assert!(out_of_bounds);
            }
        }
    }

    /// Proves `os_shmwrite` enforces 16 MiB cap, non-wrapping bounds, safe `copy_len <= data_len`,
    /// and non-overlapping zero-fill strictly inside `[pos..end] <= segsz`.
    #[kani::proof]
    fn verify_shmwrite_copy_and_zero_fill_bounds() {
        let segsz: usize = kani::any();
        let data_len: usize = kani::any();
        let pos: usize = kani::any();
        let size: usize = kani::any();

        match validate_shmwrite(segsz, data_len, pos, size) {
            Ok(plan) => {
                assert!(size <= MAX_IPC_BYTES);
                assert!(plan.copy_len <= data_len);
                assert!(plan.copy_len <= size);
                assert_eq!(plan.zero_off, pos + plan.copy_len);
                assert_eq!(plan.zero_len, size - plan.copy_len);
                assert_eq!(plan.zero_off + plan.zero_len, plan.end);
                assert!(plan.pos <= plan.zero_off);
                assert!(plan.zero_off <= plan.end);
                assert!(plan.end <= segsz);
            }
            Err(e) => {
                assert_eq!(e, EINVAL);
                let out_of_bounds = size > MAX_IPC_BYTES
                    || pos.checked_add(size).map_or(true, |end| end > segsz);
                assert!(out_of_bounds);
            }
        }
    }

    /// Proves `os_msgrcv` enforces the 16 MiB cap, non-wrapping `long_sz + size` buffer allocation,
    /// and safe `buf.truncate(long_sz + rc)` for any valid kernel return `0 <= rc <= size`.
    #[kani::proof]
    fn verify_msgrcv_cap_and_truncate_bounds() {
        let long_sz = core::mem::size_of::<isize>();
        let size: usize = kani::any();
        let rc: isize = kani::any();

        match validate_msgrcv_alloc(size, long_sz) {
            Ok(total) => {
                assert!(size <= MAX_IPC_BYTES);
                assert_eq!(total, long_sz + size);
                assert!(total >= long_sz);
                assert!(total <= MAX_IPC_BYTES + long_sz);

                if rc >= 0 && (rc as usize) <= size {
                    let final_len = validate_msgrcv_truncate(total, long_sz, size, rc).unwrap();
                    assert!(final_len >= long_sz);
                    assert!(final_len <= total);
                } else {
                    assert!(validate_msgrcv_truncate(total, long_sz, size, rc).is_err());
                }
            }
            Err(e) => {
                assert_eq!(e, EINVAL);
                assert!(size > MAX_IPC_BYTES || long_sz.checked_add(size).is_none());
            }
        }
    }

    /// Proves `os_ioctl` rejects buffers exceeding 16 MiB or smaller than the kernel
    /// ioctl request's encoded read/write parameter size on both Darwin and Linux ABIs.
    #[kani::proof]
    fn verify_ioctl_buffer_bounds_darwin_and_linux() {
        let req: usize = kani::any();
        let buf_len: usize = kani::any();

        if let Ok(encoded_darwin) = validate_ioctl_darwin(req, buf_len) {
            assert!(buf_len <= MAX_IPC_BYTES);
            assert!(encoded_darwin <= 0x1fff);
            assert!(encoded_darwin == 0 || buf_len >= encoded_darwin);
        } else {
            let dir = (req & 0xC000_0000) != 0;
            let enc = if dir { (req >> 16) & 0x1fff } else { 0 };
            assert!(buf_len > MAX_IPC_BYTES || (enc > 0 && buf_len < enc));
        }

        if let Ok(encoded_linux) = validate_ioctl_linux(req, buf_len) {
            assert!(buf_len <= MAX_IPC_BYTES);
            assert!(encoded_linux <= 0x3fff);
            assert!(encoded_linux == 0 || buf_len >= encoded_linux);
        } else {
            let dir = ((req >> 30) & 0x3) != 0;
            let enc = if dir { (req >> 16) & 0x3fff } else { 0 };
            assert!(buf_len > MAX_IPC_BYTES || (enc > 0 && buf_len < enc));
        }
    }

    /// Proves `os_semop` and `os_msgsnd` byte-count arithmetic never overflows or underflows.
    #[kani::proof]
    fn verify_semop_and_msgsnd_bounds() {
        let ops_len: usize = kani::any();
        // `struct sembuf` is 6 bytes (`u16 + i16 + i16`) on Unix/Darwin/Linux.
        let elem_sz = 6usize;
        if let Ok((nsops, copy_bytes)) = validate_semop(ops_len, elem_sz) {
            assert!(nsops >= 1 && nsops <= MAX_SEMOP_COUNT);
            assert_eq!(copy_bytes, nsops * elem_sz);
            assert!(copy_bytes <= ops_len);
        }

        let long_sz = core::mem::size_of::<isize>();
        let msg_len: usize = kani::any();
        match validate_msgsnd(msg_len, long_sz) {
            Ok(msgsz) => {
                assert!(msg_len >= long_sz);
                assert_eq!(msgsz + long_sz, msg_len);
            }
            Err(e) => {
                assert_eq!(e, EINVAL);
                assert!(msg_len < long_sz);
            }
        }
    }
}
