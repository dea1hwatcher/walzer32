//! Lock-free guest-PC -> host-entry table used by in-JIT indirect dispatch.
//!
//! Compiled `BX LR` / `POP {pc}` / `BLX rm` / `TBB` exits probe this table
//! before falling back to the host loop, so returns and indirect calls stay
//! inside generated code. The table has a fixed address for the lifetime of
//! the process; blocks bake that address into their exit stubs at compile
//! time (see `walzer32_emitter_a64::set_indirect_dispatch_table`).
//!
//! The table is 4-way set associative: `BUCKET_COUNT` buckets of `WAYS`
//! entries. A bucket is exactly one 64-byte cache line, so a probe that
//! misses the first way still hits the same line for the remaining ways. The
//! guest profile compiles roughly 30k blocks; a direct-mapped table of the
//! same size loses about a third of them to collisions (and with them most
//! of the indirect exits that target those blocks), while four ways keep the
//! loss below half a percent.
//!
//! Entry layout (16 bytes, matches the AArch64 probe):
//! `u32 key` (guest pc with the Thumb bit, EMPTY_KEY = empty), `u32 pad`, `u64 host_entry`.
//! `host_entry` is the block code pointer plus the prologue size: entering
//! there keeps X19-X26 pinned with guest R0-R7 and NZCV live, exactly like a
//! chained direct branch.
//!
//! Publishers (`publish`/`retract`/`clear`) are serialized by the JIT cache
//! write lock; the probe runs concurrently and only reads.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;

/// Number of buckets; 32768 * 4 ways * 16 B = 2 MB.
pub const BUCKET_COUNT: usize = 32768;
/// Bucket index width in bits; must match `BUCKET_COUNT`.
pub const BUCKET_BITS: u32 = 15;
/// Ways per bucket; must match the probe emitted in `A64Compiler::emit_indirect_tail`.
pub const WAYS: usize = walzer32_emitter_a64::INDIRECT_BUCKET_WAYS;
/// Bytes per bucket (one cache line).
pub const BUCKET_STRIDE: usize = WAYS * 16;
/// Key stored in an unoccupied entry. The probe compares the full 32-bit key
/// with `cmp w12, w9`, so an empty entry must not match guest pc 0.
pub const EMPTY_KEY: u32 = 0xFFFF_FFFF;

#[repr(C, align(16))]
struct Entry {
    key: AtomicU32,
    _pad: u32,
    target: AtomicU64,
}

#[repr(C, align(64))]
struct Bucket([Entry; WAYS]);

const _: () = assert!(std::mem::size_of::<Bucket>() == BUCKET_STRIDE);
const _: () = assert!(BUCKET_STRIDE.is_power_of_two());

fn table() -> &'static [Bucket] {
    static TABLE: OnceLock<Box<[Bucket]>> = OnceLock::new();
    TABLE.get_or_init(|| {
        (0..BUCKET_COUNT)
            .map(|_| {
                Bucket(std::array::from_fn(|_| Entry {
                    key: AtomicU32::new(EMPTY_KEY),
                    _pad: 0,
                    target: AtomicU64::new(0),
                }))
            })
            .collect()
    })
}

/// Allocates the table (once) and configures the emitter to use it.
/// Returns the table base address.
pub fn init() -> u64 {
    let base = table().as_ptr() as u64;
    walzer32_emitter_a64::set_indirect_dispatch_table(base, BUCKET_BITS);
    base
}

/// Bucket index; must match the probe emitted in `A64Compiler::emit_indirect_tail`.
#[inline]
fn bucket_index(key: u32) -> usize {
    (((key >> 2) ^ (key >> 13)) as usize) & (BUCKET_COUNT - 1)
}

/// Publishes `target` (host entry address) for `key` (guest pc | thumb bit).
/// An existing mapping for the same key is updated in place; otherwise the
/// first empty way is used, and a full bucket evicts the last way (the newest
/// blocks are the coldest, so the early hot blocks keep the low ways).
#[inline]
pub fn publish(key: u32, target: u64) {
    if key == 0 {
        return;
    }
    let bucket = &table()[bucket_index(key)];
    for way in 0..WAYS {
        let entry = &bucket.0[way];
        if entry.key.load(Ordering::Acquire) == key {
            entry.target.store(target, Ordering::Relaxed);
            return;
        }
    }
    for way in 0..WAYS {
        let entry = &bucket.0[way];
        if entry.key.load(Ordering::Acquire) == EMPTY_KEY {
            entry.target.store(target, Ordering::Relaxed);
            entry.key.store(key, Ordering::Release);
            return;
        }
    }
    let entry = &bucket.0[WAYS - 1];
    entry.key.store(EMPTY_KEY, Ordering::Release);
    entry.target.store(target, Ordering::Relaxed);
    entry.key.store(key, Ordering::Release);
}

/// Removes `key` from the table if a way of its bucket still maps that key.
#[inline]
pub fn retract(key: u32) {
    if key == 0 {
        return;
    }
    let bucket = &table()[bucket_index(key)];
    for way in 0..WAYS {
        let entry = &bucket.0[way];
        if entry.key.load(Ordering::Acquire) == key {
            entry.key.store(EMPTY_KEY, Ordering::Release);
            return;
        }
    }
}

/// Drops every mapping (used when the whole cache is invalidated).
pub fn clear() {
    for bucket in table() {
        for entry in &bucket.0 {
            entry.key.store(EMPTY_KEY, Ordering::Release);
        }
    }
}

/// Reads back the mapping for `key` (diagnostics and tests).
#[inline]
pub fn lookup(key: u32) -> Option<u64> {
    if key == 0 {
        return None;
    }
    let bucket = &table()[bucket_index(key)];
    for way in 0..WAYS {
        let entry = &bucket.0[way];
        if entry.key.load(Ordering::Acquire) == key {
            return Some(entry.target.load(Ordering::Relaxed));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dispatch table is process-global, so tests that publish or clear
    /// entries must not run concurrently with each other.
    fn lock_table() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn colliding_keys(n: usize) -> Vec<u32> {
        let base = 0x7000_1004u32;
        let mut keys = vec![base];
        let mut k = base;
        while keys.len() < n {
            k = k.wrapping_add(1 << 2);
            if bucket_index(k) == bucket_index(base) && !keys.contains(&k) {
                keys.push(k);
            }
        }
        keys
    }

    #[test]
    fn publish_lookup_and_retract_roundtrip() {
        let _guard = lock_table();
        init();
        clear();
        let key = 0x7123_4565u32; // thumb bit set
        publish(key, 0x1234_5678);
        assert_eq!(lookup(key), Some(0x1234_5678));
        // The ARM-mode key at the same address is a different mapping.
        assert_eq!(lookup(key & !1), None);
        retract(key);
        assert_eq!(lookup(key), None);
    }

    #[test]
    fn republishing_the_same_key_updates_the_target() {
        let _guard = lock_table();
        init();
        clear();
        let key = 0x7000_2004u32;
        publish(key, 0xAAAA);
        publish(key, 0xBBBB);
        assert_eq!(lookup(key), Some(0xBBBB));
        retract(key);
        assert_eq!(lookup(key), None);
    }

    #[test]
    fn up_to_four_colliding_keys_coexist() {
        let _guard = lock_table();
        init();
        clear();
        let keys = colliding_keys(WAYS);
        for (i, &k) in keys.iter().enumerate() {
            assert_eq!(bucket_index(k), bucket_index(keys[0]));
            publish(k, 0x1000 + i as u64);
        }
        for (i, &k) in keys.iter().enumerate() {
            assert_eq!(lookup(k), Some(0x1000 + i as u64));
        }
        // Retracting a stale key must not clear the other occupants.
        retract(keys[1]);
        assert_eq!(lookup(keys[1]), None);
        for (i, &k) in keys.iter().enumerate() {
            if i != 1 {
                assert_eq!(lookup(k), Some(0x1000 + i as u64));
            }
        }
        clear();
        for &k in &keys {
            assert_eq!(lookup(k), None);
        }
    }

    #[test]
    fn a_fifth_key_evicts_the_last_way() {
        let _guard = lock_table();
        init();
        clear();
        let keys = colliding_keys(WAYS + 1);
        for (i, &k) in keys.iter().enumerate() {
            publish(k, 0x2000 + i as u64);
        }
        // Ways 0..3 hold the first four keys; the fifth replaced way 3.
        assert_eq!(lookup(keys[3]), None);
        assert_eq!(lookup(keys[WAYS]), Some(0x2000 + WAYS as u64));
        for (i, &k) in keys[..3].iter().enumerate() {
            assert_eq!(lookup(k), Some(0x2000 + i as u64));
        }
        clear();
    }

    #[test]
    fn empty_slot_never_matches_key_zero() {
        let _guard = lock_table();
        init();
        clear();
        assert_eq!(lookup(0), None);
        // Guest pc 0 (even) must not hit an empty entry's sentinel key.
        assert_ne!(EMPTY_KEY, 0);
        assert_ne!(EMPTY_KEY & !1, 0);
    }
}
