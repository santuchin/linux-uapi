//! Linux `s390x` syscall ABI (`svc 0`).

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

crate::define_syscall!(
    instruction: "svc 0",
    syscall_number: "r1",
    inputs: ["r2", "r3", "r4", "r5", "r6", "r7"],
    result: "r2",
    lateout: [],
    options: nostack,
);
