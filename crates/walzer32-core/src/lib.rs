pub mod addr;
pub mod arena;
pub mod cpsr;
pub mod cpu;
pub mod crc32;
pub mod memory;
pub mod exclusive;
pub mod reg;

pub use addr::GuestAddr;
pub use arena::{ArenaMemory, SharedArenaMemory, ARENA_4GB_SIZE};
pub use cpsr::{Cond, Cpsr};
pub use crc32::{calculate_crc32_ieee, crc32_ieee_update};
pub use cpu::{
    fpscr, CpuState, OFFSET_CPSR, OFFSET_EXCLUSIVE, OFFSET_FPSCR, OFFSET_LR, OFFSET_PC, OFFSET_R0,
    OFFSET_SP, OFFSET_TLS, OFFSET_VFP,
};
pub use exclusive::{GlobalExclusiveMonitor, INVALID_RESERVATION, RESERVATION_GRANULE, RESERVATION_MASK};
pub use memory::{
    read_guest_cstring, read_guest_cstring_bytes, FlatMemory, Memory, MemoryError, SharedMemory,
    DEFAULT_MAX_CSTRING_LEN, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};
pub use reg::Reg;
