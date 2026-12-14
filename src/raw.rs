//! Layer 0: Direct inline-assembly Linux syscall primitives.
//!
//! Exposes the architecture-generated [`syscall!`] macro, [`syscall_noreturn`],
//! the target architecture's kernel syscall numbers ([`nr`]), and [`RawResult`].

pub use crate::arch::{nr, syscall, syscall_noreturn};
pub use crate::error::RawResult;
