// Consolidated integration test runner (avoids per-file link overhead).
#[path = "test_aot_disk_cache.rs"] mod test_aot_disk_cache;
#[path = "test_async_jit.rs"] mod test_async_jit;
#[path = "test_modern_linux_syscalls.rs"] mod test_modern_linux_syscalls;
#[path = "test_multithreading_and_futex.rs"] mod test_multithreading_and_futex;
#[path = "test_smc_invalidation.rs"] mod test_smc_invalidation;
#[path = "test_tombstone_and_telemetry.rs"] mod test_tombstone_and_telemetry;
#[path = "test_vfs_and_environment.rs"] mod test_vfs_and_environment;
