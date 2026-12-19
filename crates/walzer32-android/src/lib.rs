#![allow(clippy::missing_safety_doc, clippy::too_many_arguments, clippy::collapsible_if, clippy::manual_div_ceil)]
#[macro_use]
pub mod log;
pub mod dynamic_jni;
pub mod jni_exports;
pub mod session;

pub use dynamic_jni::{JniMethodInfo, JniMethodRegistry, parse_jni_export};
pub use jni_exports::*;
pub use session::{
    finish_session_guard_with_host_registrations, get_or_init_session, reset_session,
    walzer32_universal_jni_dispatcher, CompiledJniThunk, SessionError, SessionGuard,
    UniversalJniDescriptor, Walzer32Session,
};
pub use walzer32_elf::LoadedLibrary;
pub use walzer32_rt::{TelemetryManager, TombstoneReport, TombstoneSignal};
