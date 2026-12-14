//! Layer 2: Typed wrappers covering **100%** of the target architecture's Linux
//! kernel syscalls using exact kernel ABI types (`abi::c_*`, `abi::Pointer`,
//! `abi::MutablePointer`, `abi::size_t`, `abi::ssize_t`, `abi::off_t`, `abi::mode_t`).
//!
//! - Syscalls that are provably memory-safe and I/O-safe (e.g., `getpid`,
//!   `gettid`, `getuid`, `sched_yield`, `pause`, `sync`, `umask`, `exit`,
//!   `exit_group`) are exposed as **safe** `pub fn`.
//! - Syscalls with pointer, FD-ownership, or memory/stack invariants are exposed
//!   as `pub unsafe fn`.
//! - Architecture-independent kernel syscalls (from `include/linux/syscalls.h`,
//!   grouped by actual kernel entry-point ABI family) are defined once in
//!   `generated.rs`; only genuinely architecture-specific syscalls and 32-bit
//!   register-splitting wrappers live in `src/arch/<arch>/sys.rs`.

/// Converts a raw kernel [`RawResult`](crate::error::RawResult) into a typed
/// Layer 2 syscall return value with zero overhead (`#[inline(always)]`).
pub trait FromRawResult: Sized {
    fn from_raw_result(raw: crate::error::RawResult) -> Self;
}

impl FromRawResult for crate::error::Result<crate::abi::c_long> {
    #[inline(always)]
    fn from_raw_result(raw: crate::error::RawResult) -> Self {
        raw.as_c_long()
    }
}

impl<T> FromRawResult for crate::error::Result<crate::abi::MutablePointer<T>> {
    #[inline(always)]
    fn from_raw_result(raw: crate::error::RawResult) -> Self {
        raw.as_ptr()
    }
}

impl FromRawResult for () {
    #[inline(always)]
    fn from_raw_result(_raw: crate::error::RawResult) {}
}

impl FromRawResult for i32 {
    #[inline(always)]
    fn from_raw_result(raw: crate::error::RawResult) -> Self {
        raw.raw() as i32
    }
}

impl FromRawResult for u32 {
    #[inline(always)]
    fn from_raw_result(raw: crate::error::RawResult) -> Self {
        raw.raw() as u32
    }
}

impl FromRawResult for u16 {
    #[inline(always)]
    fn from_raw_result(raw: crate::error::RawResult) -> Self {
        raw.raw() as u16
    }
}

/// Declaratively defines a table of Layer 2 syscall wrapper functions in O(1)
/// macro expansion depth. Functions are `unsafe` by default; prefix with `safe`
/// for syscalls that are memory- and I/O-safe. Omitting `-> Ret` defaults to
/// `Result<c_long>`, and `for ["arch", ...] { ... }` groups arch-specific entries.
#[macro_export]
macro_rules! define_syscalls {
    (
        @item
        $(#[$meta:meta])*
        [$($head:ident)+] ( $($arg:ident : $ty:ty),* )
    ) => {
        $crate::define_syscalls! {
            @item
            $(#[$meta])*
            [$($head)+] ( $($arg : $ty),* ) -> $crate::error::Result<$crate::abi::c_long>
        }
    };
    (
        @item
        $(#[$meta:meta])*
        [safe $name:ident] ( $($arg:ident : $ty:ty),* ) -> $ret:ty
    ) => {
        #[doc = concat!("Raw Linux `", stringify!($name), "` syscall.")]
        $(#[$meta])*
        #[inline(always)]
        pub fn $name($($arg : $ty),*) -> $ret {
            <$ret as $crate::sys::FromRawResult>::from_raw_result(
                unsafe { $crate::raw::syscall!($crate::arch::nr::$name $(, $arg as usize)*) }
            )
        }
    };
    (
        @item
        $(#[$meta:meta])*
        [$name:ident] ( $($arg:ident : $ty:ty),* ) -> $ret:ty
    ) => {
        #[doc = concat!("Raw Linux `", stringify!($name), "` syscall.")]
        $(#[$meta])*
        #[inline(always)]
        pub unsafe fn $name($($arg : $ty),*) -> $ret {
            <$ret as $crate::sys::FromRawResult>::from_raw_result(
                unsafe { $crate::raw::syscall!($crate::arch::nr::$name $(, $arg as usize)*) }
            )
        }
    };
    (
        @noreturn
        $(#[$meta:meta])*
        [safe $name:ident] ( $arg:ident : $ty:ty )
    ) => {
        #[doc = concat!("Raw Linux `", stringify!($name), "` syscall.")]
        $(#[$meta])*
        #[inline(always)]
        pub fn $name($arg : $ty) -> ! {
            unsafe { $crate::arch::syscall_noreturn($crate::arch::nr::$name, $arg as usize) }
        }
    };
    (
        @noreturn
        $(#[$meta:meta])*
        [$name:ident] ( $arg:ident : $ty:ty )
    ) => {
        #[doc = concat!("Raw Linux `", stringify!($name), "` syscall.")]
        $(#[$meta])*
        #[inline(always)]
        pub unsafe fn $name($arg : $ty) -> ! {
            unsafe { $crate::arch::syscall_noreturn($crate::arch::nr::$name, $arg as usize) }
        }
    };
    (
        $(
            $(#[$meta:meta])*
            $($head:ident)+ ( $arg:ident : $ty:ty $(,)? ) -> !;
        )+
    ) => {
        $(
            $crate::define_syscalls! {
                @noreturn
                $(#[$meta])*
                [$($head)+] ($arg : $ty)
            }
        )+
    };
    (
        @arch_group $cfg:meta;
        $(
            $(#[$meta:meta])*
            [$($head:ident)+] ($($arg:ident : $ty:ty),*) $(-> $ret:ty)?;
        )*
    ) => {
        $(
            $crate::define_syscalls! {
                @item
                #[$cfg]
                $(#[$meta])*
                [$($head)+] ($($arg : $ty),*) $(-> $ret)?
            }
        )*
    };
    (
        $(
            for [$($arch:literal),+ $(,)?] {
                $(
                    $(#[$meta:meta])*
                    $($head:ident)+ ( $($arg:ident : $ty:ty),* $(,)? ) $(-> $ret:ty)?;
                )*
            }
        )+
    ) => {
        $(
            $crate::define_syscalls! {
                @arch_group cfg(any($(target_arch = $arch),+));
                $(
                    $(#[$meta])*
                    [$($head)+] ($($arg : $ty),*) $(-> $ret)?;
                )*
            }
        )+
    };
    (
        $(
            $(#[$meta:meta])*
            $($head:ident)+ ( $($arg:ident : $ty:ty),* $(,)? ) $(-> $ret:ty)?;
        )*
    ) => {
        $(
            $crate::define_syscalls! {
                @item
                $(#[$meta])*
                [$($head)+] ( $($arg : $ty),* ) $(-> $ret)?
            }
        )*
    };
}

mod generated;

pub use crate::arch::sys::*;
pub use generated::*;
