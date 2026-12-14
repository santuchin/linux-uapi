//! Linux `x86` (32-bit `i686`) syscall ABI (`int 0x80`).
//!
//! - Syscall number: `eax`
//! - Arguments 1..=6: `ebx`, `ecx`, `edx`, `esi`, `edi`, `ebp`
//! - Return value: `eax`
//!
//! Because LLVM reserves `ebx` (PIC/GOT), `esi`, and `ebp` (frame pointer) on
//! `i686`, each distinct register-preservation regime (`0`, `1..=3`, `4..=5`, `6`)
//! uses the minimal save/restore sequence required by the ABI.

pub mod abi;
pub mod nr;
#[cfg(feature = "sys")]
pub mod sys;

/// Invokes a Linux `x86` (`i686`) syscall directly with 0 to 6 arguments.
///
/// # Safety
/// Every syscall carries kernel ABI, pointer validity, lifetime, and
/// side-effect preconditions that the caller must uphold.
#[macro_export]
macro_rules! syscall {
    ($number:expr $(,)?) => {{
        let result: usize;
        ::core::arch::asm!(
            "int 0x80",
            in("eax") ($number as usize),
            lateout("eax") result,
            options(nostack),
        );
        $crate::error::RawResult::from_raw(result)
    }};
    (
        $number:expr,
        $a:expr
        $(, $b:expr
        $(, $c:expr
        )?)?
        $(,)?
    ) => {{
        let result: usize;
        ::core::arch::asm!(
            "xchg ebx, {a1}",
            "int 0x80",
            "xchg ebx, {a1}",
            a1 = in(reg) ($a as usize),
            in("eax") ($number as usize),
            $(
                in("ecx") ($b as usize),
                $(in("edx") ($c as usize),)?
            )?
            lateout("eax") result,
            options(nostack),
        );
        $crate::error::RawResult::from_raw(result)
    }};
    (
        $number:expr,
        $a:expr, $b:expr, $c:expr, $d:expr
        $(, $e:expr)?
        $(,)?
    ) => {{
        let result: usize;
        let args = [$number as usize, $a as usize, $d as usize];
        ::core::arch::asm!(
            "push ebx",
            "push esi",
            "mov ebx, [eax + 4]",
            "mov esi, [eax + 8]",
            "mov eax, [eax]",
            "int 0x80",
            "pop esi",
            "pop ebx",
            inlateout("eax") args.as_ptr() => result,
            in("ecx") ($b as usize),
            in("edx") ($c as usize),
            $(in("edi") ($e as usize),)?
        );
        $crate::error::RawResult::from_raw(result)
    }};
    (
        $number:expr,
        $a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr
        $(,)?
    ) => {{
        let result: usize;
        let args = [$number as usize, $a as usize, $d as usize, $f as usize];
        ::core::arch::asm!(
            "push ebx",
            "push esi",
            "push ebp",
            "mov ebx, [eax + 4]",
            "mov esi, [eax + 8]",
            "mov ebp, [eax + 12]",
            "mov eax, [eax]",
            "int 0x80",
            "pop ebp",
            "pop esi",
            "pop ebx",
            inlateout("eax") args.as_ptr() => result,
            in("ecx") ($b as usize),
            in("edx") ($c as usize),
            in("edi") ($e as usize),
        );
        $crate::error::RawResult::from_raw(result)
    }};
}

pub use syscall;

/// Invokes a 1-argument non-returning Linux `x86` syscall (`exit`, `exit_group`).
///
/// # Safety
/// The caller must ensure terminating the thread or process with `nr` and `a1` is valid
/// and does not violate invariants expected by surrounding unsafe code.
#[inline(always)]
pub unsafe fn syscall_noreturn(nr: usize, a1: usize) -> ! {
    unsafe {
        ::core::arch::asm!(
            "mov ebx, {a1}",
            "int 0x80",
            a1 = in(reg) a1,
            in("eax") nr,
            options(noreturn),
        );
    }
}
