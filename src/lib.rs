//! # `linux-uapi`
//!
//! Zero-cost, `#![no_std]`, zero-`libc` Linux User-Space API bindings generated
//! directly from the official Linux kernel source tree (`torvalds/linux`).
//!
//! ## Layered Zero-Cost Architecture
//!
//! Every abstraction layer compiles away (`#[inline(always)]`) and is publicly
//! exposed so you can pick the exact level of control you need:
//!
//! 1. **Layer 0 — Raw Inline Assembly ([`raw`], [`error`], [`arch`]):**
//!    Direct `core::arch::asm!` syscall entry points across 8 Linux architectures
//!    (`x86_64`, `aarch64`, `riscv64`, `loongarch64`, `s390x`, `x86`, `arm`, `riscv32`),
//!    kernel-generated syscall numbers ([`raw::nr`]), [`raw::syscall!`],
//!    [`error::RawResult`], and niche-optimized [`error::Errno`].
//! 2. **Layer 1 — Unified Linux ABI Types & Constants ([`abi`]):**
//!    Single-source ABI module combining [`abi::pointers`] (`Pointer<T>`, `MutablePointer<T>`),
//!    [`abi::primitives`] (`c_int`, `c_long`, `c_char`, `c_void`, ...), and
//!    [`abi::kernel`] (structs, unions, and constants generated from Linux `make headers_install`).
//! 3. **Layer 2 — Complete Typed Syscalls ([`sys`]):**
//!    `unsafe fn` wrappers covering **100%** of the target architecture's kernel
//!    syscall table, derived from `include/linux/syscalls.h` and `syscall*.tbl`.
//! 4. **Layer 3 — Idiomatic, Sound Rust APIs ([`abs`]):**
//!    Zero-cost `#![no_std]` RAII handles and strongly-typed wrappers (re-exported at the crate root):
//!    - [`fd`]: [`OwnedFd`](fd::OwnedFd), [`BorrowedFd`](fd::BorrowedFd), [`AtFd`](fd::AtFd)
//!    - [`io`]: `read`, `write`, `pread`, `pwrite`, `readv`, `writev`, `pipe`, `splice`, `sendfile`, `copy_file_range`
//!    - [`fs`]: [`File`](fs::File), `open_at`, `open_at2`, `statx`, `mkdir_at`, `unlink_at`, `rename_at2`, `getcwd`
//!    - [`mem`]: [`MemoryMap`](mem::MemoryMap), `memfd_create`
//!    - [`net`]: [`Socket`](net::Socket), typed [`SockAddr`](net::SockAddr), typed [`SockOpt`](net::SockOpt)
//!    - [`event`]: [`Epoll`](event::Epoll), [`EventFd`](event::EventFd), [`TimerFd`](event::TimerFd)
//!    - [`process`]: `getpid`, `gettid`, `pidfd_open`, `waitpid`, `uname`, `sysinfo`, `unsafe fn fork`
//!    - [`time`]: `clock_gettime`, `clock_getres`, `sleep`
//!    - [`random`]: `getrandom`, `fill_random`
//!    - [`uring`]: [`IoUring`](uring::IoUring) with atomic SQ/CQ rings and single-mmap support
//!
//! ## Cargo Features
//! - `default = ["sys", "abs"]`: all 4 layers in pure `#![no_std]` with zero heap allocation and zero dependencies.
//! - `--no-default-features`: Layer 0 (`raw`, `error`, `arch`) and Layer 1 (`abi`) only.
//! - `sys`: enables Layer 2 complete typed syscalls (`sys::*`).
//! - `abs` (implies `sys`): enables Layer 3 safe, zero-cost RAII abstractions (`abs::*` + root re-exports).
//! - `alloc`: optional heap convenience helpers (e.g. `fs::getcwd_alloc`).
//! - `std`: interoperability with `std::io::{Error, Read, Write}` and `std::os::fd`.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "abs")]
pub mod bitflags;

pub mod abi;
#[cfg(feature = "abs")]
pub mod abs;
pub mod arch;
pub mod error;
pub mod raw;
#[cfg(feature = "sys")]
pub mod sys;

#[cfg(feature = "abs")]
pub use abs::*;
pub use error::{Errno, RawResult, Result};
#[cfg(feature = "abs")]
pub use abs::fd::{AsFd, AsRawFd, AtFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
