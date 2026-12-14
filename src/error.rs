//! Zero-cost Linux syscall result decoding (`RawResult`) and error type (`Errno`).
//!
//! Linux syscalls report errors by returning values in the range `-4095..=-1`
//! (`-MAX_ERRNO..=-1`), matching the kernel's `IS_ERR_VALUE` macro in
//! `include/linux/err.h`.

use core::fmt;
use core::num::NonZeroU16;

use crate::abi;

/// Maximum errno magnitude returned by the Linux kernel (`MAX_ERRNO` in `include/linux/err.h`).
pub const MAX_ERRNO: usize = 4095;

/// Convenience result alias using [`Errno`].
pub type Result<T> = core::result::Result<T, Errno>;

/// Raw register return value from a Linux syscall.
///
/// Stored as an unsigned register-sized integer (`usize`) so that
/// [`RawResult::is_err`] uses the exact same unsigned range check as Linux's
/// `IS_ERR_VALUE`: `raw >= (-4095isize as usize)`. This properly distinguishes
/// valid high-half addresses (such as `mmap` on 32-bit platforms) from errors.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct RawResult(usize);

impl RawResult {
    /// Threshold above which a raw syscall return value encodes `-errno`.
    const ERR_THRESHOLD: usize = usize::MAX - MAX_ERRNO + 1; // == (-4095isize as usize)

    /// Wraps a raw syscall register value.
    #[inline(always)]
    pub const fn from_raw(raw: usize) -> Self {
        Self(raw)
    }

    /// Returns the raw unsigned register value.
    #[inline(always)]
    pub const fn raw(self) -> usize {
        self.0
    }

    /// Returns the raw signed register value.
    #[inline(always)]
    pub const fn raw_isize(self) -> isize {
        self.0 as isize
    }

    /// Returns `true` if this syscall return encodes a kernel error (`-4095..=-1`).
    #[inline(always)]
    pub const fn is_err(self) -> bool {
        self.0 >= Self::ERR_THRESHOLD
    }

    /// Returns `true` if this syscall return indicates success.
    #[inline(always)]
    pub const fn is_ok(self) -> bool {
        !self.is_err()
    }

    /// Extracts the [`Errno`] if the syscall failed, or `None` if it succeeded.
    #[inline(always)]
    pub const fn err(self) -> Option<Errno> {
        if self.is_err() {
            let code = 0usize.wrapping_sub(self.0) as u16;
            // SAFETY: `self.0 >= usize::MAX - 4094` guarantees `1 <= code <= 4095`, hence non-zero.
            Some(unsafe { Errno::from_raw_unchecked(code) })
        } else {
            None
        }
    }

    /// Decodes into `Result<usize, Errno>`.
    #[inline(always)]
    pub const fn as_usize(self) -> Result<usize> {
        if self.is_err() {
            let code = 0usize.wrapping_sub(self.0) as u16;
            // SAFETY: `1 <= code <= 4095`, guaranteed non-zero.
            Err(unsafe { Errno::from_raw_unchecked(code) })
        } else {
            Ok(self.0)
        }
    }

    /// Decodes into `Result<isize, Errno>`.
    #[inline(always)]
    pub const fn as_isize(self) -> Result<isize> {
        match self.as_usize() {
            Ok(v) => Ok(v as isize),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<i32, Errno>` (for file descriptors, PIDs, flags, etc.).
    #[inline(always)]
    pub const fn as_i32(self) -> Result<i32> {
        match self.as_usize() {
            Ok(v) => Ok(v as i32),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<u32, Errno>`.
    #[inline(always)]
    pub const fn as_u32(self) -> Result<u32> {
        match self.as_usize() {
            Ok(v) => Ok(v as u32),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<abi::c_long, Errno>`, matching Linux's
    /// `asmlinkage long sys_*(...)` return convention.
    #[inline(always)]
    pub const fn as_c_long(self) -> Result<abi::c_long> {
        match self.as_usize() {
            Ok(v) => Ok(v as abi::c_long),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<i64, Errno>`.
    #[inline(always)]
    pub const fn as_i64(self) -> Result<i64> {
        match self.as_usize() {
            Ok(v) => Ok(v as i64),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<(), Errno>`, discarding a successful return value.
    #[inline(always)]
    pub const fn as_unit(self) -> Result<()> {
        match self.as_usize() {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Decodes into `Result<abi::MutablePointer<T>, Errno>` (for `mmap`, `mremap`, `shmat`, `brk`).
    #[inline(always)]
    pub const fn as_ptr<T>(self) -> Result<abi::MutablePointer<T>> {
        match self.as_usize() {
            Ok(v) => Ok(v as abi::MutablePointer<T>),
            Err(e) => Err(e),
        }
    }
}

impl fmt::Debug for RawResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_usize() {
            Ok(v) => write!(f, "RawResult::Ok({v} / {v:#x})"),
            Err(e) => write!(f, "RawResult::Err({e:?})"),
        }
    }
}

/// A non-zero Linux kernel error code (`1..=4095`).
///
/// Represented as a transparent [`NonZeroU16`] (2 bytes, niche-optimized so
/// `Option<Errno>` is also 2 bytes). Every constant matches the target
/// architecture's real Linux kernel `asm/errno.h`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Errno(NonZeroU16);

macro_rules! define_errnos {
    (
        $( $NAME:ident => $desc:literal, )*
        @aliases {
            $( $(#[$alias_meta:meta])* $ALIAS:ident = $expr:expr; )*
        }
    ) => {
        impl Errno {
            $(
                #[doc = $desc]
                pub const $NAME: Self = match NonZeroU16::new(abi::$NAME as u16) {
                    Some(v) => Self(v),
                    None => panic!("errno constant must be non-zero"),
                };
            )*
            $(
                $(#[$alias_meta])*
                pub const $ALIAS: Self = match NonZeroU16::new($expr as u16) {
                    Some(v) => Self(v),
                    None => panic!("errno constant must be non-zero"),
                };
            )*

            /// Returns the symbolic Linux constant name (e.g. `"ENOENT"`), or `"EUNKNOWN"`.
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$NAME => stringify!($NAME), )*
                    _ => "EUNKNOWN",
                }
            }

            /// Returns a concise human-readable description of the error.
            pub const fn description(self) -> &'static str {
                match self {
                    $( Self::$NAME => $desc, )*
                    _ => "Unknown Linux error",
                }
            }
        }
    };
}

define_errnos! {
    EPERM => "Operation not permitted",
    ENOENT => "No such file or directory",
    ESRCH => "No such process",
    EINTR => "Interrupted system call",
    EIO => "I/O error",
    ENXIO => "No such device or address",
    E2BIG => "Argument list too long",
    ENOEXEC => "Exec format error",
    EBADF => "Bad file descriptor",
    ECHILD => "No child processes",
    EAGAIN => "Resource temporarily unavailable",
    ENOMEM => "Out of memory",
    EACCES => "Permission denied",
    EFAULT => "Bad address",
    ENOTBLK => "Block device required",
    EBUSY => "Device or resource busy",
    EEXIST => "File exists",
    EXDEV => "Invalid cross-device link",
    ENODEV => "No such device",
    ENOTDIR => "Not a directory",
    EISDIR => "Is a directory",
    EINVAL => "Invalid argument",
    ENFILE => "Too many open files in system",
    EMFILE => "Too many open files",
    ENOTTY => "Inappropriate ioctl for device",
    ETXTBSY => "Text file busy",
    EFBIG => "File too large",
    ENOSPC => "No space left on device",
    ESPIPE => "Illegal seek",
    EROFS => "Read-only file system",
    EMLINK => "Too many links",
    EPIPE => "Broken pipe",
    EDOM => "Numerical argument out of domain",
    ERANGE => "Numerical result out of range",
    EDEADLK => "Resource deadlock avoided",
    ENAMETOOLONG => "File name too long",
    ENOLCK => "No locks available",
    ENOSYS => "Function not implemented",
    ENOTEMPTY => "Directory not empty",
    ELOOP => "Too many levels of symbolic links",
    ENOMSG => "No message of desired type",
    EIDRM => "Identifier removed",
    ECHRNG => "Channel number out of range",
    EL2NSYNC => "Level 2 not synchronized",
    EL3HLT => "Level 3 halted",
    EL3RST => "Level 3 reset",
    ELNRNG => "Link number out of range",
    EUNATCH => "Protocol driver not attached",
    ENOCSI => "No CSI structure available",
    EL2HLT => "Level 2 halted",
    EBADE => "Invalid exchange",
    EBADR => "Invalid request descriptor",
    EXFULL => "Exchange full",
    ENOANO => "No anode",
    EBADRQC => "Invalid request code",
    EBADSLT => "Invalid slot",
    EBFONT => "Bad font file format",
    ENOSTR => "Device not a stream",
    ENODATA => "No data available",
    ETIME => "Timer expired",
    ENOSR => "Out of streams resources",
    ENONET => "Machine is not on the network",
    ENOPKG => "Package not installed",
    EREMOTE => "Object is remote",
    ENOLINK => "Link has been severed",
    EADV => "Advertise error",
    ESRMNT => "Srmount error",
    ECOMM => "Communication error on send",
    EPROTO => "Protocol error",
    EMULTIHOP => "Multihop attempted",
    EDOTDOT => "RFS specific error",
    EBADMSG => "Bad message",
    EOVERFLOW => "Value too large for defined data type",
    ENOTUNIQ => "Name not unique on network",
    EBADFD => "File descriptor in bad state",
    EREMCHG => "Remote address changed",
    ELIBACC => "Can not access a needed shared library",
    ELIBBAD => "Accessing a corrupted shared library",
    ELIBSCN => "`.lib` section in `a.out` corrupted",
    ELIBMAX => "Attempting to link in too many shared libraries",
    ELIBEXEC => "Cannot exec a shared library directly",
    EILSEQ => "Invalid or incomplete multibyte or wide character",
    ERESTART => "Interrupted system call should be restarted",
    ESTRPIPE => "Streams pipe error",
    EUSERS => "Too many users",
    ENOTSOCK => "Socket operation on non-socket",
    EDESTADDRREQ => "Destination address required",
    EMSGSIZE => "Message too long",
    EPROTOTYPE => "Protocol wrong type for socket",
    ENOPROTOOPT => "Protocol not available",
    EPROTONOSUPPORT => "Protocol not supported",
    ESOCKTNOSUPPORT => "Socket type not supported",
    EOPNOTSUPP => "Operation not supported",
    EPFNOSUPPORT => "Protocol family not supported",
    EAFNOSUPPORT => "Address family not supported by protocol",
    EADDRINUSE => "Address already in use",
    EADDRNOTAVAIL => "Cannot assign requested address",
    ENETDOWN => "Network is down",
    ENETUNREACH => "Network is unreachable",
    ENETRESET => "Network dropped connection on reset",
    ECONNABORTED => "Software caused connection abort",
    ECONNRESET => "Connection reset by peer",
    ENOBUFS => "No buffer space available",
    EISCONN => "Transport endpoint is already connected",
    ENOTCONN => "Transport endpoint is not connected",
    ESHUTDOWN => "Cannot send after transport endpoint shutdown",
    ETOOMANYREFS => "Too many references: cannot splice",
    ETIMEDOUT => "Connection timed out",
    ECONNREFUSED => "Connection refused",
    EHOSTDOWN => "Host is down",
    EHOSTUNREACH => "No route to host",
    EALREADY => "Operation already in progress",
    EINPROGRESS => "Operation now in progress",
    ESTALE => "Stale file handle",
    EUCLEAN => "Structure needs cleaning",
    ENOTNAM => "Not a XENIX named type file",
    ENAVAIL => "No XENIX semaphores available",
    EISNAM => "Is a named type file",
    EREMOTEIO => "Remote I/O error",
    EDQUOT => "Disk quota exceeded",
    ENOMEDIUM => "No medium found",
    EMEDIUMTYPE => "Wrong medium type",
    ECANCELED => "Operation canceled",
    ENOKEY => "Required key not available",
    EKEYEXPIRED => "Key has expired",
    EKEYREVOKED => "Key has been revoked",
    EKEYREJECTED => "Key was rejected by service",
    EOWNERDEAD => "Owner died",
    ENOTRECOVERABLE => "State not recoverable",
    ERFKILL => "Operation not possible due to RF-kill",
    EHWPOISON => "Memory page has hardware error",
    @aliases {
        /// Operation would block (alias of [`Self::EAGAIN`] on Linux).
        EWOULDBLOCK = abi::EWOULDBLOCK;
        /// Resource deadlock (alias of `EDEADLK` on most archs, 58 on PowerPC).
        EDEADLOCK = abi::EDEADLOCK;
        /// Alias of [`Self::EOPNOTSUPP`] on Linux.
        ENOTSUP = abi::EOPNOTSUPP;
    }
}

impl Errno {
    /// Creates an [`Errno`] from a raw positive error number in `1..=4095`.
    #[inline(always)]
    pub const fn from_raw(code: u16) -> Option<Self> {
        if code >= 1 && code as usize <= MAX_ERRNO {
            // SAFETY: `code >= 1` is non-zero.
            Some(Self(unsafe { NonZeroU16::new_unchecked(code) }))
        } else {
            None
        }
    }

    /// Creates an [`Errno`] from a raw positive non-zero error code without bounds checks.
    ///
    /// # Safety
    /// `code` must be non-zero (and ideally `<= MAX_ERRNO`).
    #[inline(always)]
    pub const unsafe fn from_raw_unchecked(code: u16) -> Self {
        Self(unsafe { NonZeroU16::new_unchecked(code) })
    }

    /// Creates an [`Errno`] from a negative CQE/syscall return value (e.g. `cqe.res < 0`).
    #[inline(always)]
    pub const fn from_neg_i32(res: i32) -> Option<Self> {
        if res < 0 && res >= -(MAX_ERRNO as i32) {
            // SAFETY: `1 <= (-res) <= 4095`.
            Some(Self(unsafe { NonZeroU16::new_unchecked((-res) as u16) }))
        } else {
            None
        }
    }

    /// Returns the raw positive error code (`u16`).
    #[inline(always)]
    pub const fn raw(self) -> u16 {
        self.0.get()
    }

    /// Returns the raw positive error code as `i32`.
    #[inline(always)]
    pub const fn raw_i32(self) -> i32 {
        self.0.get() as i32
    }
}

impl fmt::Debug for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Errno::{}({})", self.name(), self.raw())
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (errno {}): {}", self.name(), self.raw(), self.description())
    }
}

impl core::error::Error for Errno {}

#[cfg(feature = "std")]
impl From<Errno> for std::io::Error {
    #[inline]
    fn from(err: Errno) -> Self {
        std::io::Error::from_raw_os_error(err.raw_i32())
    }
}
