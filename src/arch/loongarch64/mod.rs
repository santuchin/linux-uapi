//! Linux `loongarch64` syscall ABI (`syscall 0`).

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

crate::define_syscall!(
    instruction: "syscall 0",
    syscall_number: "$a7",
    inputs: ["$a0", "$a1", "$a2", "$a3", "$a4", "$a5"],
    result: "$a0",
    lateout: ["$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8"],
    options: nostack,
);
