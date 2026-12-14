//! Linux `arm` (32-bit EABI) syscall ABI (`svc #0`).
//!
//! - Syscall number: `r7` (passed via `r12` while preserving LLVM's frame pointer `r7`)
//! - Arguments 1..=6: `r0`, `r1`, `r2`, `r3`, `r4`, `r5`
//! - Return value: `r0`

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

/// Invokes a Linux `arm` EABI syscall directly with 0 to 6 arguments.
///
/// Preserves `r7` around `svc #0` because LLVM may reserve `r7` as the Thumb
/// frame pointer.
///
/// # Safety
/// Every syscall carries kernel ABI, pointer validity, lifetime, and
/// side-effect preconditions that the caller must uphold.
#[macro_export]
macro_rules! syscall {
    (
        $number:expr
        $(,
            $a:expr
            $(, $b:expr
            $(, $c:expr
            $(, $d:expr
            $(, $e:expr
            $(, $f:expr
            )?)?)?)?)?
        )?
        $(,)?
    ) => {{
        let result: usize;
        ::core::arch::asm!(
            "push {{r7}}",
            "mov r7, r12",
            "svc #0",
            "pop {{r7}}",
            in("r12") ($number as usize),
            $(
                in("r0") ($a as usize),
                $(in("r1") ($b as usize),
                $(in("r2") ($c as usize),
                $(in("r3") ($d as usize),
                $(in("r4") ($e as usize),
                $(in("r5") ($f as usize),
                )?)?)?)?)?
            )?
            lateout("r0") result,
        );
        $crate::error::RawResult::from_raw(result)
    }};
}

pub use syscall;

/// Invokes a 1-argument non-returning Linux `arm` syscall (`exit`, `exit_group`).
///
/// # Safety
/// The caller must ensure terminating the thread or process with `nr` and `a1` is valid
/// and does not violate invariants expected by surrounding unsafe code.
#[inline(always)]
pub unsafe fn syscall_noreturn(nr: usize, a1: usize) -> ! {
    unsafe {
        ::core::arch::asm!(
            "mov r7, r12",
            "svc #0",
            in("r12") nr,
            in("r0") a1,
            options(noreturn),
        );
    }
}
