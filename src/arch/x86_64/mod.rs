//! Linux `x86_64` syscall ABI (`syscall`).

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

crate::define_syscall!(
    instruction: "syscall",
    syscall_number: "rax",
    inputs: ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    result: "rax",
    lateout: ["rcx", "r11"],
    options: nostack,
);
