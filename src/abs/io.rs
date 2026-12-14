//! Zero-cost, `#![no_std]` Linux I/O operations (`read`, `write`, vectored I/O,
//! `pipe2`, `dup3`, `splice`, `sendfile`, `copy_file_range`).

use core::marker::PhantomData;
use core::ptr;

use crate::bitflags::define_bitflags;
use crate::error::{Errno, Result};
use crate::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use crate::sys;
use crate::abi::{self, c_int, c_uint, c_void};

/// Retries a `Result<T, Errno>` expression automatically whenever the kernel returns `Errno::EINTR`.
#[macro_export]
macro_rules! retry_on_intr {
    ($expr:expr) => {
        loop {
            match $expr {
                ::core::result::Result::Err($crate::error::Errno::EINTR) => continue,
                other => break other,
            }
        }
    };
}

pub use crate::retry_on_intr;

/// Error returned by [`read_exact`] and [`write_all`] when a full transfer cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    /// Underlying file descriptor reached EOF (`read` or `write` returned `0`)
    /// after transferring `bytes` bytes.
    UnexpectedEof {
        /// Number of bytes transferred before EOF.
        bytes: usize,
    },
    /// Kernel returned an error after transferring `bytes` bytes.
    Errno {
        /// Kernel error code.
        errno: Errno,
        /// Number of bytes transferred before the error occurred.
        bytes: usize,
    },
}

impl core::fmt::Display for TransferError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEof { bytes } => {
                write!(f, "unexpected EOF after {bytes} bytes")
            }
            Self::Errno { errno, bytes } => {
                write!(f, "{errno} after {bytes} bytes")
            }
        }
    }
}

impl core::error::Error for TransferError {}

/// Immutable scatter/gather I/O buffer (`#[repr(transparent)]` over `abi::iovec`).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct IoSlice<'a> {
    raw: abi::iovec,
    _marker: PhantomData<&'a [u8]>,
}

impl<'a> IoSlice<'a> {
    /// Creates an [`IoSlice`] borrowing `buf`.
    #[inline(always)]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            raw: abi::iovec {
                iov_base: buf.as_ptr() as *mut c_void,
                iov_len: buf.len() as _,
            },
            _marker: PhantomData,
        }
    }

    /// Returns the borrowed slice.
    #[inline(always)]
    pub fn as_slice(&self) -> &'a [u8] {
        // SAFETY: Constructed from a valid `&'a [u8]`.
        unsafe { core::slice::from_raw_parts(self.raw.iov_base.cast(), self.raw.iov_len as usize) }
    }
}

/// Mutable scatter/gather I/O buffer (`#[repr(transparent)]` over `abi::iovec`).
#[repr(transparent)]
pub struct IoSliceMut<'a> {
    raw: abi::iovec,
    _marker: PhantomData<&'a mut [u8]>,
}

impl<'a> IoSliceMut<'a> {
    /// Creates an [`IoSliceMut`] mutably borrowing `buf`.
    #[inline(always)]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            raw: abi::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len() as _,
            },
            _marker: PhantomData,
        }
    }

    /// Returns the borrowed slice immutably.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.raw.iov_base.cast(), self.raw.iov_len as usize) }
    }

    /// Returns the borrowed slice mutably.
    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe {
            core::slice::from_raw_parts_mut(self.raw.iov_base.cast(), self.raw.iov_len as usize)
        }
    }
}

define_bitflags! {
    /// Flags for [`pipe_with`] (`pipe2(2)`).
    pub struct PipeFlags: c_int {
        /// Atomically set `FD_CLOEXEC` on both pipe descriptors.
        const CLOEXEC = abi::O_CLOEXEC as c_int;
        /// Set `O_NONBLOCK` on both pipe descriptors.
        const NONBLOCK = abi::O_NONBLOCK as c_int;
        /// Create a packet-mode pipe (`O_DIRECT`).
        const DIRECT = abi::O_DIRECT as c_int;
    }
}

define_bitflags! {
    /// Flags for [`splice`].
    pub struct SpliceFlags: c_uint {
        /// Attempt to move pages instead of copying (`SPLICE_F_MOVE`).
        const MOVE = abi::SPLICE_F_MOVE;
        /// Do not block on I/O (`SPLICE_F_NONBLOCK`).
        const NONBLOCK = abi::SPLICE_F_NONBLOCK;
        /// Hint that more data will follow (`SPLICE_F_MORE`).
        const MORE = abi::SPLICE_F_MORE;
        /// Unused for `splice`, used with `vmsplice` (`SPLICE_F_GIFT`).
        const GIFT = abi::SPLICE_F_GIFT;
    }
}

define_bitflags! {
    /// Flags for [`dup3`].
    pub struct DupFlags: c_int {
        /// Atomically set `FD_CLOEXEC` on the duplicated descriptor.
        const CLOEXEC = abi::O_CLOEXEC as c_int;
    }
}

/// Reads up to `buf.len()` bytes from `fd` (`read(2)`).
#[inline(always)]
pub fn read<Fd: AsFd>(fd: Fd, buf: &mut [u8]) -> Result<usize> {
    unsafe {
        sys::read(
            fd.as_fd().as_raw_fd() as _,
            buf.as_mut_ptr().cast(),
            buf.len() as abi::size_t,
        )
    }
    .map(|n| n as usize)
}

/// Writes up to `buf.len()` bytes to `fd` (`write(2)`).
#[inline(always)]
pub fn write<Fd: AsFd>(fd: Fd, buf: &[u8]) -> Result<usize> {
    unsafe {
        sys::write(
            fd.as_fd().as_raw_fd() as _,
            buf.as_ptr().cast(),
            buf.len() as abi::size_t,
        )
    }
    .map(|n| n as usize)
}

/// Reads the exact number of bytes required to fill `buf`, retrying on `EINTR`.
pub fn read_exact<Fd: AsFd>(fd: Fd, mut buf: &mut [u8]) -> core::result::Result<(), TransferError> {
    let raw = fd.as_fd();
    let mut total = 0usize;
    while !buf.is_empty() {
        match read(raw, buf) {
            Ok(0) => return Err(TransferError::UnexpectedEof { bytes: total }),
            Ok(n) => {
                total += n;
                buf = &mut buf[n..];
            }
            Err(Errno::EINTR) => continue,
            Err(errno) => return Err(TransferError::Errno { errno, bytes: total }),
        }
    }
    Ok(())
}

/// Writes all bytes in `buf`, retrying on `EINTR`.
pub fn write_all<Fd: AsFd>(fd: Fd, mut buf: &[u8]) -> core::result::Result<(), TransferError> {
    let raw = fd.as_fd();
    let mut total = 0usize;
    while !buf.is_empty() {
        match write(raw, buf) {
            Ok(0) => return Err(TransferError::UnexpectedEof { bytes: total }),
            Ok(n) => {
                total += n;
                buf = &buf[n..];
            }
            Err(Errno::EINTR) => continue,
            Err(errno) => return Err(TransferError::Errno { errno, bytes: total }),
        }
    }
    Ok(())
}

/// Reads from `fd` at an explicit byte `offset` without changing the file offset (`pread64(2)`).
#[inline(always)]
pub fn pread<Fd: AsFd>(fd: Fd, buf: &mut [u8], offset: u64) -> Result<usize> {
    unsafe {
        sys::pread64(
            fd.as_fd().as_raw_fd() as _,
            buf.as_mut_ptr().cast(),
            buf.len() as abi::size_t,
            offset as abi::loff_t,
        )
    }
    .map(|n| n as usize)
}

/// Writes to `fd` at an explicit byte `offset` without changing the file offset (`pwrite64(2)`).
#[inline(always)]
pub fn pwrite<Fd: AsFd>(fd: Fd, buf: &[u8], offset: u64) -> Result<usize> {
    unsafe {
        sys::pwrite64(
            fd.as_fd().as_raw_fd() as _,
            buf.as_ptr().cast(),
            buf.len() as abi::size_t,
            offset as abi::loff_t,
        )
    }
    .map(|n| n as usize)
}

/// Vectored read into multiple buffers (`readv(2)`).
#[inline(always)]
pub fn readv<Fd: AsFd>(fd: Fd, bufs: &mut [IoSliceMut<'_>]) -> Result<usize> {
    unsafe {
        sys::readv(
            fd.as_fd().as_raw_fd() as _,
            bufs.as_ptr().cast(),
            bufs.len() as _,
        )
    }
    .map(|n| n as usize)
}

/// Vectored write from multiple buffers (`writev(2)`).
#[inline(always)]
pub fn writev<Fd: AsFd>(fd: Fd, bufs: &[IoSlice<'_>]) -> Result<usize> {
    unsafe {
        sys::writev(
            fd.as_fd().as_raw_fd() as _,
            bufs.as_ptr().cast(),
            bufs.len() as _,
        )
    }
    .map(|n| n as usize)
}

/// Creates a unidirectional pipe with `O_CLOEXEC` set by default (`pipe2(2)`).
///
/// Returns `(read_end, write_end)`.
#[inline]
pub fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    pipe_with(PipeFlags::CLOEXEC)
}

/// Creates a pipe with explicit [`PipeFlags`] (`pipe2(2)`).
///
/// Returns `(read_end, write_end)`.
#[inline]
pub fn pipe_with(flags: PipeFlags) -> Result<(OwnedFd, OwnedFd)> {
    let mut fds: [RawFd; 2] = [-1, -1];
    unsafe { sys::pipe2(fds.as_mut_ptr(), flags.bits())? };
    // SAFETY: `pipe2` initialized both descriptors to freshly opened pipe ends.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Duplicates `old_fd` onto `new_fd` atomically (`dup3(2)`).
///
/// # Safety
/// `new_fd` must not refer to a descriptor owned by another live [`OwnedFd`]
/// unless you intentionally replace it in an otherwise synchronized context.
#[inline]
pub unsafe fn dup3<Fd: AsFd>(old_fd: Fd, new_fd: RawFd, flags: DupFlags) -> Result<BorrowedFd<'static>> {
    let res = unsafe { sys::dup3(old_fd.as_fd().as_raw_fd() as _, new_fd as _, flags.bits()) }? as RawFd;
    Ok(unsafe { BorrowedFd::borrow_raw(res) })
}

/// Zero-copy data transfer between a file descriptor and a pipe (`splice(2)`).
#[inline]
pub fn splice<In: AsFd, Out: AsFd>(
    fd_in: In,
    off_in: Option<&mut u64>,
    fd_out: Out,
    off_out: Option<&mut u64>,
    len: usize,
    flags: SpliceFlags,
) -> Result<usize> {
    let p_in = match off_in {
        Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
        None => ptr::null_mut(),
    };
    let p_out = match off_out {
        Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
        None => ptr::null_mut(),
    };
    unsafe {
        sys::splice(
            fd_in.as_fd().as_raw_fd(),
            p_in,
            fd_out.as_fd().as_raw_fd(),
            p_out,
            len as abi::size_t,
            flags.bits(),
        )
    }
    .map(|n| n as usize)
}

/// Zero-copy kernel transfer between two regular files (`copy_file_range(2)`).
#[inline]
pub fn copy_file_range<In: AsFd, Out: AsFd>(
    fd_in: In,
    off_in: Option<&mut u64>,
    fd_out: Out,
    off_out: Option<&mut u64>,
    len: usize,
) -> Result<usize> {
    let p_in = match off_in {
        Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
        None => ptr::null_mut(),
    };
    let p_out = match off_out {
        Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
        None => ptr::null_mut(),
    };
    unsafe {
        sys::copy_file_range(
            fd_in.as_fd().as_raw_fd(),
            p_in,
            fd_out.as_fd().as_raw_fd(),
            p_out,
            len as abi::size_t,
            0,
        )
    }
    .map(|n| n as usize)
}

/// Zero-copy transfer from an input file descriptor to an output descriptor (`sendfile(2)`).
#[inline]
pub fn sendfile<Out: AsFd, In: AsFd>(
    out_fd: Out,
    in_fd: In,
    offset: Option<&mut u64>,
    count: usize,
) -> Result<usize> {
    #[cfg(target_pointer_width = "64")]
    {
        let p_off = match offset {
            Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
            None => ptr::null_mut(),
        };
        unsafe {
            sys::sendfile(
                out_fd.as_fd().as_raw_fd(),
                in_fd.as_fd().as_raw_fd(),
                p_off,
                count as abi::size_t,
            )
        }
        .map(|n| n as usize)
    }
    #[cfg(target_pointer_width = "32")]
    {
        let p_off = match offset {
            Some(v) => (v as *mut u64).cast::<abi::loff_t>(),
            None => ptr::null_mut(),
        };
        unsafe {
            sys::sendfile64(
                out_fd.as_fd().as_raw_fd(),
                in_fd.as_fd().as_raw_fd(),
                p_off,
                count as abi::size_t,
            )
        }
        .map(|n| n as usize)
    }
}
