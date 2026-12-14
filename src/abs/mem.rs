//! Virtual memory management (`mmap`, `munmap`, `mprotect`, `madvise`, `msync`, `memfd_create`).
//!
//! Carefully separates sound operations (private anonymous mappings via
//! [`MemoryMap::anonymous`]) from inherently unsafe operations (file-backed or
//! `MAP_FIXED` mappings).

use core::ffi::CStr;
use core::fmt;
use core::ptr::{self, NonNull};

use crate::bitflags::define_bitflags;
use crate::error::{Errno, Result};
use crate::fd::{AsFd, OwnedFd, RawFd};
use crate::sys;
use crate::abi::{self, c_int, c_uint, c_void};

define_bitflags! {
    /// Page protection flags for `mmap` / `mprotect` (`PROT_*`).
    pub struct ProtFlags: c_int {
        /// Pages may not be accessed (`PROT_NONE`).
        const NONE = abi::PROT_NONE as c_int;
        /// Pages may be read (`PROT_READ`).
        const READ = abi::PROT_READ as c_int;
        /// Pages may be written (`PROT_WRITE`).
        const WRITE = abi::PROT_WRITE as c_int;
        /// Pages may be executed (`PROT_EXEC`).
        const EXEC = abi::PROT_EXEC as c_int;
    }
}

define_bitflags! {
    /// Mapping flags for `mmap` (`MAP_*`).
    pub struct MapFlags: c_int {
        /// Share this mapping with other processes (`MAP_SHARED`).
        const SHARED = abi::MAP_SHARED as c_int;
        /// Private copy-on-write mapping (`MAP_PRIVATE`).
        const PRIVATE = abi::MAP_PRIVATE as c_int;
        /// Not backed by any file; initialized to zero (`MAP_ANONYMOUS`).
        const ANONYMOUS = abi::MAP_ANONYMOUS as c_int;
        /// Place mapping at the exact requested address (`MAP_FIXED`).
        const FIXED = abi::MAP_FIXED as c_int;
        /// Like `MAP_FIXED`, but fail with `EEXIST` instead of clobbering existing mappings.
        const FIXED_NOREPLACE = abi::MAP_FIXED_NOREPLACE as c_int;
        /// Pre-populate page tables (`MAP_POPULATE`).
        const POPULATE = abi::MAP_POPULATE as c_int;
        /// Lock mapped pages into RAM (`MAP_LOCKED`).
        const LOCKED = abi::MAP_LOCKED as c_int;
        /// Do not reserve swap space (`MAP_NORESERVE`).
        const NORESERVE = abi::MAP_NORESERVE as c_int;
    }
}

define_bitflags! {
    /// Flags for [`MemoryMap::sync`] (`MS_*`).
    pub struct MsyncFlags: c_int {
        /// Schedule an update asynchronously (`MS_ASYNC`).
        const ASYNC = abi::MS_ASYNC as c_int;
        /// Request an update and wait for completion (`MS_SYNC`).
        const SYNC = abi::MS_SYNC as c_int;
        /// Invalidate other mappings of the same file (`MS_INVALIDATE`).
        const INVALIDATE = abi::MS_INVALIDATE as c_int;
    }
}

define_bitflags! {
    /// Flags for [`memfd_create`] (`MFD_*`).
    pub struct MemfdFlags: c_uint {
        /// Set `FD_CLOEXEC` on the created memfd (`MFD_CLOEXEC`).
        const CLOEXEC = abi::MFD_CLOEXEC;
        /// Allow file sealing operations (`MFD_ALLOW_SEALING`).
        const ALLOW_SEALING = abi::MFD_ALLOW_SEALING;
        /// Create memfd in hugetlbfs (`MFD_HUGETLB`).
        const HUGETLB = abi::MFD_HUGETLB;
        /// Make the memfd non-executable (`MFD_NOEXEC_SEAL`).
        const NOEXEC_SEAL = abi::MFD_NOEXEC_SEAL;
    }
}

/// Advice hint for `madvise(2)` (`MADV_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum MadviseAdvice {
    Normal = abi::MADV_NORMAL as i32,
    Random = abi::MADV_RANDOM as i32,
    Sequential = abi::MADV_SEQUENTIAL as i32,
    WillNeed = abi::MADV_WILLNEED as i32,
    DontNeed = abi::MADV_DONTNEED as i32,
    Free = abi::MADV_FREE as i32,
    DontFork = abi::MADV_DONTFORK as i32,
    DoFork = abi::MADV_DOFORK as i32,
    HugePage = abi::MADV_HUGEPAGE as i32,
    NoHugePage = abi::MADV_NOHUGEPAGE as i32,
    DontDump = abi::MADV_DONTDUMP as i32,
    DoDump = abi::MADV_DODUMP as i32,
}

/// RAII wrapper around a Linux `mmap(2)` region.
///
/// Automatically invokes `munmap(2)` when dropped.
pub struct MemoryMap {
    ptr: NonNull<c_void>,
    len: usize,
}

// SAFETY: A `MemoryMap` owns its mapped address range exclusively (unless
// explicitly shared via `unsafe` file/shared mapping APIs).
unsafe impl Send for MemoryMap {}
unsafe impl Sync for MemoryMap {}

impl MemoryMap {
    /// Creates a **safe**, private, zero-initialized anonymous mapping
    /// (`MAP_PRIVATE | MAP_ANONYMOUS`) with `PROT_READ | PROT_WRITE`.
    ///
    /// Returns `Err(Errno::EINVAL)` if `len == 0`.
    #[inline]
    pub fn anonymous(len: usize) -> Result<Self> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        // SAFETY: `addr = NULL`, `MAP_PRIVATE | MAP_ANONYMOUS` without `MAP_FIXED`
        // allocates a fresh, zero-initialized, exclusively owned virtual memory region.
        unsafe {
            Self::map_raw(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE | MapFlags::ANONYMOUS,
                -1,
                0,
            )
        }
    }

    /// Maps a file descriptor into memory (`mmap(2)` / `mmap2(2)`).
    ///
    /// # Safety
    /// - External modifications or truncation of the underlying file can cause
    ///   data races or `SIGBUS` when dereferencing the mapped region.
    /// - `flags` must not include `MAP_FIXED` over live memory owned by Rust.
    /// - `offset` must be a multiple of the system page size (4096 bytes on 32-bit `mmap2`).
    #[inline]
    pub unsafe fn map_file<Fd: AsFd>(
        fd: Fd,
        offset: u64,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
    ) -> Result<Self> {
        unsafe {
            Self::map_raw(
                ptr::null_mut(),
                len,
                prot,
                flags,
                fd.as_fd().as_raw_fd(),
                offset,
            )
        }
    }

    /// Low-level `mmap(2)` / `mmap2(2)` wrapper with full control over all arguments.
    ///
    /// # Safety
    /// Caller must uphold all memory-safety invariants for `addr`, `prot`, `flags`,
    /// `fd`, and `offset` (in particular, never clobber live Rust memory with `MAP_FIXED`).
    #[inline]
    pub unsafe fn map_raw(
        addr: *mut c_void,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: RawFd,
        offset: u64,
    ) -> Result<Self> {
        #[cfg(target_pointer_width = "64")]
        let mapped = unsafe {
            sys::mmap(
                addr,
                len as abi::size_t,
                prot.bits(),
                flags.bits(),
                fd,
                offset as abi::off_t,
            )
        }?;

        #[cfg(target_pointer_width = "32")]
        let mapped = {
            if offset & 0xfff != 0 {
                return Err(Errno::EINVAL);
            }
            let pgoff = (offset >> 12) as abi::c_ulong;
            unsafe {
                sys::mmap2(
                    addr,
                    len as abi::size_t,
                    prot.bits(),
                    flags.bits(),
                    fd,
                    pgoff,
                )
            }?
        };

        let ptr = NonNull::new(mapped).ok_or(Errno::ENOMEM)?;
        Ok(Self { ptr, len })
    }

    /// Returns the base pointer of the mapping.
    #[inline(always)]
    pub const fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr().cast()
    }

    /// Returns a mutable base pointer to the mapping.
    #[inline(always)]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr().cast()
    }

    /// Returns a raw `*mut c_void` base pointer (useful for shared kernel rings like `io_uring`).
    #[inline(always)]
    pub const fn as_void_ptr(&self) -> *mut c_void {
        self.ptr.as_ptr()
    }

    /// Returns the mapped length in bytes.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Always `false` for valid mappings (`len > 0`).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrows the mapped memory as an immutable byte slice.
    ///
    /// # Safety
    /// The mapping must be readable (`PROT_READ`), initialized, and not concurrently
    /// mutated without synchronization (e.g., via shared file or kernel writes).
    /// Always safe on a [`MemoryMap::anonymous`] mapping whose protection still includes `PROT_READ`.
    #[inline(always)]
    pub unsafe fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    /// Borrows the mapped memory as a mutable byte slice.
    ///
    /// # Safety
    /// The mapping must be readable and writable (`PROT_READ | PROT_WRITE`) and
    /// not concurrently accessed by external processes or the kernel.
    #[inline(always)]
    pub unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.as_mut_ptr(), self.len) }
    }

    /// Changes page protection for this mapping (`mprotect(2)`).
    ///
    /// # Safety
    /// Removing read/write permissions while references exist or making writable
    /// memory executable must preserve Rust memory safety.
    #[inline]
    pub unsafe fn protect(&mut self, prot: ProtFlags) -> Result<()> {
        unsafe { sys::mprotect(self.ptr.as_ptr() as _, self.len as abi::size_t, prot.bits() as _) }
            .map(|_| ())
    }

    /// Supplies memory usage advice to the kernel (`madvise(2)`).
    ///
    /// # Safety
    /// Destructive advices such as `MADV_DONTNEED` or `MADV_FREE` can zero or
    /// discard page contents, violating references into this mapping if misused.
    #[inline]
    pub unsafe fn advise(&self, advice: MadviseAdvice) -> Result<()> {
        unsafe { sys::madvise(self.ptr.as_ptr() as _, self.len as abi::size_t, advice as c_int) }
            .map(|_| ())
    }

    /// Synchronizes a file-backed mapping with storage (`msync(2)`).
    #[inline]
    pub fn sync(&self, flags: MsyncFlags) -> Result<()> {
        unsafe { sys::msync(self.ptr.as_ptr() as _, self.len as abi::size_t, flags.bits()) }
            .map(|_| ())
    }
}

impl Drop for MemoryMap {
    #[inline]
    fn drop(&mut self) {
        let _ = unsafe { sys::munmap(self.ptr.as_ptr() as _, self.len as abi::size_t) };
    }
}

impl fmt::Debug for MemoryMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMap")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

/// Creates an anonymous in-memory file (`memfd_create(2)`).
#[inline]
pub fn memfd_create(name: &CStr, flags: MemfdFlags) -> Result<OwnedFd> {
    let fd = unsafe { sys::memfd_create(name.as_ptr(), flags.bits()) }? as RawFd;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
