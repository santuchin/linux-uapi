//! Sound, zero-cost file descriptor ownership (`OwnedFd`, `BorrowedFd`, `AtFd`).
//!
//! Follows Rust's I/O safety model (RFC 3128) in pure `#![no_std]`:
//! - [`OwnedFd`] exclusively owns an open file descriptor and closes it on `Drop`.
//! - [`BorrowedFd<'a>`] borrows an open file descriptor for lifetime `'a`,
//!   preventing use-after-close and double-close in safe code.
//! - [`AtFd<'a>`] represents either a borrowed directory descriptor or [`AtFd::CWD`]
//!   (`AT_FDCWD`) for `*at` syscalls like `openat2`, `statx`, and `unlinkat`.

use core::fmt;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;

use crate::error::Result;
use crate::sys;
use crate::abi::{self, c_int};

/// Raw Linux file descriptor integer (`c_int`).
pub type RawFd = c_int;

/// Standard input (`fd = 0`) as a borrowed descriptor.
pub const STDIN: BorrowedFd<'static> = unsafe { BorrowedFd::borrow_raw(0) };

/// Standard output (`fd = 1`) as a borrowed descriptor.
pub const STDOUT: BorrowedFd<'static> = unsafe { BorrowedFd::borrow_raw(1) };

/// Standard error (`fd = 2`) as a borrowed descriptor.
pub const STDERR: BorrowedFd<'static> = unsafe { BorrowedFd::borrow_raw(2) };

/// An owned Linux file descriptor.
///
/// Automatically invokes `close(2)` when dropped. Use [`OwnedFd::close`] when
/// you need to observe I/O errors returned by `close(2)`.
#[repr(transparent)]
pub struct OwnedFd {
    fd: RawFd,
}

impl OwnedFd {
    /// Takes ownership of a raw open file descriptor.
    ///
    /// # Safety
    /// - `fd` must be a valid, currently open file descriptor (`>= 0`).
    /// - The caller must transfer sole ownership of `fd` so no other code
    ///   closes it while this [`OwnedFd`] is alive.
    #[inline(always)]
    pub const unsafe fn from_raw_fd(fd: RawFd) -> Self {
        Self { fd }
    }

    /// Consumes this [`OwnedFd`] and returns the raw descriptor **without** closing it.
    #[inline(always)]
    pub fn into_raw_fd(self) -> RawFd {
        let this = ManuallyDrop::new(self);
        this.fd
    }

    /// Returns the raw file descriptor number without transferring ownership.
    #[inline(always)]
    pub const fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Borrows this descriptor as a [`BorrowedFd`].
    #[inline(always)]
    pub const fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `self` owns `self.fd` for the lifetime of `&self`.
        unsafe { BorrowedFd::borrow_raw(self.fd) }
    }

    /// Duplicates this file descriptor with `O_CLOEXEC` set atomically
    /// (`fcntl(fd, F_DUPFD_CLOEXEC, 0)`).
    #[inline]
    pub fn try_clone(&self) -> Result<Self> {
        self.as_fd().try_clone_to_owned()
    }

    /// Explicitly closes this file descriptor and returns any kernel error.
    #[inline]
    pub fn close(self) -> Result<()> {
        let fd = self.into_raw_fd();
        unsafe { sys::close(fd as _) }.map(|_| ())
    }
}

impl Drop for OwnedFd {
    #[inline]
    fn drop(&mut self) {
        let _ = unsafe { sys::close(self.fd as _) };
    }
}

impl fmt::Debug for OwnedFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedFd").field(&self.fd).finish()
    }
}

/// A borrowed Linux file descriptor tied to lifetime `'fd`.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct BorrowedFd<'fd> {
    fd: RawFd,
    _marker: PhantomData<&'fd OwnedFd>,
}

impl<'fd> BorrowedFd<'fd> {
    /// Borrows a raw file descriptor for lifetime `'fd`.
    ///
    /// # Safety
    /// `fd` must remain a valid, open file descriptor for the entire lifetime `'fd`
    /// and must not be closed through this borrow.
    #[inline(always)]
    pub const unsafe fn borrow_raw(fd: RawFd) -> Self {
        Self {
            fd,
            _marker: PhantomData,
        }
    }

    /// Returns the underlying raw descriptor number.
    #[inline(always)]
    pub const fn as_raw_fd(self) -> RawFd {
        self.fd
    }

    /// Duplicates this descriptor into a new [`OwnedFd`] with `FD_CLOEXEC` set.
    #[inline]
    pub fn try_clone_to_owned(self) -> Result<OwnedFd> {
        let new_fd = unsafe { sys::fcntl(self.fd as _, abi::F_DUPFD_CLOEXEC as _, 0) }? as RawFd;
        // SAFETY: Kernel returned a freshly duplicated open descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
    }
}

impl fmt::Debug for BorrowedFd<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BorrowedFd").field(&self.fd).finish()
    }
}

/// Directory file descriptor argument for `*at` syscalls (`openat`, `openat2`,
/// `statx`, `unlinkat`, `mkdirat`, etc.).
///
/// Accepts either [`AtFd::CWD`] (`AT_FDCWD`) or any borrowed directory descriptor,
/// preventing `AT_FDCWD` (`-100`) from ever being misused as a regular `File` fd.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct AtFd<'fd> {
    raw: RawFd,
    _marker: PhantomData<BorrowedFd<'fd>>,
}

impl AtFd<'static> {
    /// Special sentinel representing the calling process's current working directory (`AT_FDCWD`).
    pub const CWD: Self = Self {
        raw: abi::AT_FDCWD,
        _marker: PhantomData,
    };
}

impl<'fd> AtFd<'fd> {
    /// Constructs an [`AtFd`] from a borrowed directory file descriptor.
    #[inline(always)]
    pub const fn from_fd(fd: BorrowedFd<'fd>) -> Self {
        Self {
            raw: fd.as_raw_fd(),
            _marker: PhantomData,
        }
    }

    /// Returns the raw integer value (`>= 0` or `AT_FDCWD`) for syscalls.
    #[inline(always)]
    pub const fn as_raw_fd(self) -> RawFd {
        self.raw
    }
}

impl<'fd> From<BorrowedFd<'fd>> for AtFd<'fd> {
    #[inline(always)]
    fn from(fd: BorrowedFd<'fd>) -> Self {
        Self::from_fd(fd)
    }
}

impl<'fd> From<&'fd OwnedFd> for AtFd<'fd> {
    #[inline(always)]
    fn from(fd: &'fd OwnedFd) -> Self {
        Self::from_fd(fd.as_fd())
    }
}

impl fmt::Debug for AtFd<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.raw == abi::AT_FDCWD {
            f.write_str("AtFd::CWD")
        } else {
            f.debug_tuple("AtFd").field(&self.raw).finish()
        }
    }
}

/// Trait for types that own or wrap a Linux file descriptor.
pub trait AsFd {
    /// Borrows the underlying file descriptor.
    fn as_fd(&self) -> BorrowedFd<'_>;
}

impl AsFd for OwnedFd {
    #[inline(always)]
    fn as_fd(&self) -> BorrowedFd<'_> {
        OwnedFd::as_fd(self)
    }
}

impl AsFd for BorrowedFd<'_> {
    #[inline(always)]
    fn as_fd(&self) -> BorrowedFd<'_> {
        *self
    }
}

impl<T: AsFd + ?Sized> AsFd for &T {
    #[inline(always)]
    fn as_fd(&self) -> BorrowedFd<'_> {
        (**self).as_fd()
    }
}

impl<T: AsFd + ?Sized> AsFd for &mut T {
    #[inline(always)]
    fn as_fd(&self) -> BorrowedFd<'_> {
        (**self).as_fd()
    }
}

/// Trait for extracting a raw descriptor integer without transferring ownership.
pub trait AsRawFd {
    /// Returns the raw descriptor number.
    fn as_raw_fd(&self) -> RawFd;
}

impl AsRawFd for OwnedFd {
    #[inline(always)]
    fn as_raw_fd(&self) -> RawFd {
        OwnedFd::as_raw_fd(self)
    }
}

impl AsRawFd for BorrowedFd<'_> {
    #[inline(always)]
    fn as_raw_fd(&self) -> RawFd {
        BorrowedFd::as_raw_fd(*self)
    }
}

/// Trait for consuming a handle and returning its raw descriptor without closing it.
pub trait IntoRawFd {
    /// Consumes `self` and returns the raw descriptor.
    fn into_raw_fd(self) -> RawFd;
}

impl IntoRawFd for OwnedFd {
    #[inline(always)]
    fn into_raw_fd(self) -> RawFd {
        OwnedFd::into_raw_fd(self)
    }
}

/// Implements [`AsFd`], [`AsRawFd`], and [`IntoRawFd`] for `#[repr(transparent)]`
/// wrapper types whose inner field `.0` is an [`OwnedFd`].
macro_rules! impl_fd_traits {
    ($($ty:ident),+ $(,)?) => {
        $(
            impl $crate::fd::AsFd for $ty {
                #[inline(always)]
                fn as_fd(&self) -> $crate::fd::BorrowedFd<'_> {
                    self.0.as_fd()
                }
            }
            impl $crate::fd::AsRawFd for $ty {
                #[inline(always)]
                fn as_raw_fd(&self) -> $crate::fd::RawFd {
                    self.0.as_raw_fd()
                }
            }
            impl $crate::fd::IntoRawFd for $ty {
                #[inline(always)]
                fn into_raw_fd(self) -> $crate::fd::RawFd {
                    self.0.into_raw_fd()
                }
            }
        )+
    };
}
pub(crate) use impl_fd_traits;

#[cfg(feature = "std")]
mod std_interop {
    use super::*;
    use std::os::fd::{AsRawFd as StdAsRawFd, FromRawFd as StdFromRawFd, IntoRawFd as StdIntoRawFd};

    impl From<OwnedFd> for std::os::fd::OwnedFd {
        #[inline]
        fn from(fd: OwnedFd) -> Self {
            unsafe { std::os::fd::OwnedFd::from_raw_fd(fd.into_raw_fd()) }
        }
    }

    impl From<std::os::fd::OwnedFd> for OwnedFd {
        #[inline]
        fn from(fd: std::os::fd::OwnedFd) -> Self {
            unsafe { OwnedFd::from_raw_fd(fd.into_raw_fd()) }
        }
    }

    impl<'a> From<BorrowedFd<'a>> for std::os::fd::BorrowedFd<'a> {
        #[inline]
        fn from(fd: BorrowedFd<'a>) -> Self {
            unsafe { std::os::fd::BorrowedFd::borrow_raw(fd.as_raw_fd()) }
        }
    }

    impl<'a> From<std::os::fd::BorrowedFd<'a>> for BorrowedFd<'a> {
        #[inline]
        fn from(fd: std::os::fd::BorrowedFd<'a>) -> Self {
            unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) }
        }
    }
}
