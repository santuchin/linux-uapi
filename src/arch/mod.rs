//! Architecture-specific backends.
//!
//! Only code that genuinely differs per CPU architecture lives under `src/arch/`:
//! - Syscall instruction & register ABI (`syscall!` macro + `syscall_noreturn`)
//! - Generated kernel syscall numbers (`nr`)
//! - Generated kernel ABI structs and constants (`abi`)
//! - Genuinely architecture-specific or 32-bit split-register Layer 2 syscalls (`sys`)

#[cfg(not(any(target_os = "linux", target_os = "android")))]
compile_error!("`linux-uapi` targets Linux (`target_os = \"linux\"` or `\"android\"`).");

/// Compile-time binds an arbitrary list of ABI input registers to an arbitrary
/// list of syscall argument expressions and emits a single zero-cost `asm!` block.
///
/// Not limited to 6 arguments: works for any `0..=N` register ABI, and emits a
/// clear `compile_error!` if a call passes more arguments than the ABI defines.
#[macro_export]
macro_rules! syscall_asm {
    // Base case: all arguments paired (remaining unused registers are omitted).
    (
        instruction: $instr:tt,
        syscall_number: $nr_reg:tt,
        nr: $nr:expr,
        result: $ret_reg:tt,
        lateout: [$($clobber:tt),*],
        options: [$($opt:ident),+],
        regs: [$($unused_reg:tt),*],
        args: [],
        acc: [$(in($acc_reg:tt) $acc_val:expr,)*],
    ) => {{
        let result: usize;
        ::core::arch::asm!(
            $instr,
            in($nr_reg) ($nr as usize),
            $(in($acc_reg) ($acc_val as usize),)*
            lateout($ret_reg) result,
            $(lateout($clobber) _,)*
            options($($opt),+),
        );
        $crate::error::RawResult::from_raw(result)
    }};

    // Recursive step: bind head register `$r` to head argument `$a`.
    (
        instruction: $instr:tt,
        syscall_number: $nr_reg:tt,
        nr: $nr:expr,
        result: $ret_reg:tt,
        lateout: [$($clobber:tt),*],
        options: [$($opt:ident),+],
        regs: [$r:tt $(, $rest_reg:tt)*],
        args: [$a:expr $(, $rest_arg:expr)*],
        acc: [$(in($acc_reg:tt) $acc_val:expr,)*],
    ) => {
        $crate::syscall_asm!(
            instruction: $instr,
            syscall_number: $nr_reg,
            nr: $nr,
            result: $ret_reg,
            lateout: [$($clobber),*],
            options: [$($opt),+],
            regs: [$($rest_reg),*],
            args: [$($rest_arg),*],
            acc: [$(in($acc_reg) $acc_val,)* in($r) $a,],
        )
    };

    // Overflow: caller passed more arguments than the architecture defines registers for.
    (
        instruction: $instr:tt,
        syscall_number: $nr_reg:tt,
        nr: $nr:expr,
        result: $ret_reg:tt,
        lateout: [$($clobber:tt),*],
        options: [$($opt:ident),+],
        regs: [],
        args: [$extra:expr $(, $rest_arg:expr)*],
        acc: [$($acc:tt)*],
    ) => {
        compile_error!("too many arguments passed to `syscall!` for this architecture's ABI")
    };
}

/// Generates the architecture's `syscall!` macro (supporting any `0..=N` input
/// registers) and `syscall_noreturn` helper from its declarative ABI register
/// specification.
///
/// Architectures with LLVM-reserved syscall registers (`x86` with `ebx`/`esi`/`ebp`,
/// `arm` with `r7`) define their own ABI-exact `syscall!` macro instead of forcing
/// unrelated stack-saving sequences into this macro.
#[macro_export]
macro_rules! define_syscall {
    (
        @emit $d:tt
        instruction: $instr:tt,
        syscall_number: $nr_reg:tt,
        inputs: [$r0:tt $(, $rest_reg:tt)* $(,)?],
        result: $ret_reg:tt,
        lateout: [$($clobber:tt),* $(,)?],
        options: $($opt:ident),+ $(,)?
    ) => {
        /// Invokes a Linux syscall directly using inline assembly with `0..=N` arguments
        /// matching the target architecture's register ABI.
        ///
        /// Arguments are cast to register width (`usize`) and placed directly in
        /// the architecture's syscall registers. Returns a zero-cost
        /// [`RawResult`](crate::error::RawResult).
        ///
        /// # Example
        /// ```ignore
        /// use linux_uapi::raw::{nr, syscall};
        ///
        /// let msg = b"hello from raw syscall\n";
        /// let res = unsafe { syscall!(nr::write, 1, msg.as_ptr(), msg.len()) };
        /// assert_eq!(res.as_usize(), Ok(msg.len()));
        /// ```
        ///
        /// # Safety
        /// Every syscall carries kernel ABI, pointer validity, lifetime, and
        /// side-effect preconditions that the caller must uphold.
        #[macro_export]
        macro_rules! syscall {
            ($d number:expr $d (,)?) => {
                $crate::syscall_asm!(
                    instruction: $instr,
                    syscall_number: $nr_reg,
                    nr: $d number,
                    result: $ret_reg,
                    lateout: [$($clobber),*],
                    options: [$($opt),+],
                    regs: [$r0 $(, $rest_reg)*],
                    args: [],
                    acc: [],
                )
            };
            ($d number:expr, $d ($d arg:expr),+ $d (,)?) => {
                $crate::syscall_asm!(
                    instruction: $instr,
                    syscall_number: $nr_reg,
                    nr: $d number,
                    result: $ret_reg,
                    lateout: [$($clobber),*],
                    options: [$($opt),+],
                    regs: [$r0 $(, $rest_reg)*],
                    args: [$d ($d arg),+],
                    acc: [],
                )
            };
        }

        pub use syscall;

        /// Invokes a 1-argument non-returning Linux syscall (`exit`, `exit_group`).
        #[inline(always)]
        pub unsafe fn syscall_noreturn(nr: usize, a1: usize) -> ! {
            unsafe {
                ::core::arch::asm!(
                    $instr,
                    in($nr_reg) nr,
                    in($r0) a1,
                    options(noreturn),
                );
            }
        }
    };
    (
        instruction: $instr:tt,
        syscall_number: $nr_reg:tt,
        inputs: [$($reg:tt),* $(,)?],
        result: $ret_reg:tt,
        lateout: [$($clobber:tt),* $(,)?],
        options: $($opt:ident),+ $(,)?
    ) => {
        $crate::define_syscall!(
            @emit $
            instruction: $instr,
            syscall_number: $nr_reg,
            inputs: [$($reg),*],
            result: $ret_reg,
            lateout: [$($clobber),*],
            options: $($opt),+
        );
    };
}

/// Strips a leading `"r#"` raw-identifier prefix in `const` context (`#![no_std]`).
#[inline(always)]
pub const fn strip_raw_ident(s: &'static str) -> &'static str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'r' && bytes[1] == b'#' {
        let (_, rest) = bytes.split_at(2);
        match core::str::from_utf8(rest) {
            Ok(v) => v,
            Err(_) => s,
        }
    } else {
        s
    }
}

/// Declaratively defines an architecture's Linux syscall number table from exact
/// kernel names (`name = number`), generating `pub const <name>: usize`, `COUNT`,
/// and `pub const fn name(nr: usize) -> Option<&'static str>` with zero duplication.
#[macro_export]
macro_rules! define_nr {
    ($($name:ident = $val:literal),* $(,)?) => {
        /// Total number of syscall constants generated for this architecture.
        pub const COUNT: usize = 0usize $(+ { let _ = $val; 1 })*;

        $(
            #[doc = concat!("Linux `__NR_", stringify!($name), "` = `", stringify!($val), "`.")]
            pub const $name: usize = $val;
        )*

        /// Resolves a numeric syscall number to its canonical Linux name.
        #[allow(unreachable_patterns)]
        pub const fn name(nr: usize) -> Option<&'static str> {
            match nr {
                $($val => Some($crate::arch::strip_raw_ident(stringify!($name))),)*
                _ => None,
            }
        }
    };
}

macro_rules! define_arches {
    ($($arch:ident => $cfg:literal),+ $(,)?) => {
        $(
            #[cfg(target_arch = $cfg)]
            pub mod $arch;
            #[cfg(target_arch = $cfg)]
            pub use $arch::*;
        )+

        #[cfg(not(any($(target_arch = $cfg),+)))]
        compile_error!(
            "`linux-uapi` does not yet support this `target_arch`. Supported architectures: \
             x86_64, aarch64, riscv64, loongarch64, s390x, x86, arm, riscv32."
        );
    };
}

define_arches!(
    x86_64 => "x86_64",
    aarch64 => "aarch64",
    riscv64 => "riscv64",
    loongarch64 => "loongarch64",
    s390x => "s390x",
    x86 => "x86",
    arm => "arm",
    riscv32 => "riscv32",
);
