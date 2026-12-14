//! Linux `aarch64` syscall ABI (`svc #0`).

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

crate::define_syscall!(
    instruction: "svc #0",
    syscall_number: "x8",
    inputs: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    lateout: [],
    options: nostack,
);
