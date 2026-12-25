// Consolidated integration test runner (avoids per-file link overhead).
#[path = "test_arena_memory_execution.rs"] mod test_arena_memory_execution;
#[path = "test_arm_simd_media_parallel.rs"] mod test_arm_simd_media_parallel;
#[path = "test_ashmem_and_mmap.rs"] mod test_ashmem_and_mmap;
#[path = "test_core_bitfield_and_byte_rev.rs"] mod test_core_bitfield_and_byte_rev;
#[path = "test_core_saturation_and_smmul.rs"] mod test_core_saturation_and_smmul;
#[path = "test_elf_execution.rs"] mod test_elf_execution;
#[path = "test_exclusive_monitor.rs"] mod test_exclusive_monitor;
#[path = "test_jit_coresat_and_bitsat.rs"] mod test_jit_coresat_and_bitsat;
#[path = "test_memory_protection.rs"] mod test_memory_protection;
#[path = "test_movw_cbz_and_table_branch.rs"] mod test_movw_cbz_and_table_branch;
#[path = "test_neon_interleaved_load_store.rs"] mod test_neon_interleaved_load_store;
#[path = "test_neon_vector_math.rs"] mod test_neon_vector_math;
#[path = "test_thumb_bx_pc_veneer.rs"] mod test_thumb_bx_pc_veneer;
#[path = "test_thumb_uikit_png_rowpointers.rs"] mod test_thumb_uikit_png_rowpointers;
#[path = "test_tier2_superblock.rs"] mod test_tier2_superblock;
#[path = "test_vfp_conversions_and_vpop.rs"] mod test_vfp_conversions_and_vpop;
#[path = "test_vmov_two_core_and_dsp_mul.rs"] mod test_vmov_two_core_and_dsp_mul;
