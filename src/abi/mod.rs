//! Layer 1: Unified Linux ABI types and constants.
//!
//! All types used across `linux-uapi` originate from this single module,
//! organized into three explicit sub-sources:
//! - [`pointers`]: [`Pointer<T>`] and [`MutablePointer<T>`]
//! - [`primitives`]: target-architecture C ABI primitives (`c_int`, `c_long`, `c_char`, `c_void`, ...)
//! - [`kernel`]: kernel structs, unions, typedefs, and constants generated directly
//!   from Linux `make headers_install` with zero `libc` dependency.

#![allow(non_camel_case_types)]

pub mod pointers;
pub mod primitives;

/// Kernel-generated structs, unions, typedefs, and constants for `target_arch`.
pub mod kernel {
    pub use crate::arch::abi::*;
}

pub use kernel::*;
pub use pointers::{MutablePointer, Pointer};
pub use primitives::*;

/// Linux kernel C ABI `size_t` (`__kernel_size_t` from `<asm/posix_types.h>`).
///
/// Conceptually distinct from Rust's [`usize`] (pointer/register width): Layer 2
/// (`sys::*`) uses `abi::size_t` to match the exact kernel C ABI, while Layer 3
/// uses native Rust `usize`.
pub type size_t = __kernel_size_t;

/// Linux kernel C ABI `ssize_t` (`__kernel_ssize_t` from `<asm/posix_types.h>`).
pub type ssize_t = __kernel_ssize_t;
