//! Linux `riscv64` syscall ABI (`ecall`).

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

crate::define_syscall!(
    instruction: "ecall",
    syscall_number: "a7",
    inputs: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    lateout: [],
    options: nostack,
);
