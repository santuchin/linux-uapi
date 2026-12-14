//! Filesystem operations and [`File`] RAII handle (`openat`, `openat2`, `statx`,
//! `lseek`, `fsync`, `fdatasync`, `ftruncate`, `mkdirat`, `unlinkat`, `renameat2`,
//! `readlinkat`, `getcwd`).
//!
//! Uses modern `*at` syscalls everywhere so the entire module is 100% portable
//! across all Linux architectures (including `aarch64`, `riscv64`, `loongarch64`).

use core::ffi::CStr;
use core::mem::{MaybeUninit, size_of};

use crate::bitflags::define_bitflags;
use crate::error::Result;
use crate::fd::{AsFd, AsRawFd, AtFd, BorrowedFd, OwnedFd, RawFd, impl_fd_traits};
use crate::io::{self, IoSlice, IoSliceMut, TransferError};
use crate::sys;
use crate::abi::{self, c_int, c_uint};

define_bitflags! {
    /// Flags for `openat` / `openat2` (`O_*`).
    pub struct OpenFlags: c_int {
        /// Open for reading only (`O_RDONLY`).
        const RDONLY = abi::O_RDONLY as c_int;
        /// Open for writing only (`O_WRONLY`).
        const WRONLY = abi::O_WRONLY as c_int;
        /// Open for reading and writing (`O_RDWR`).
        const RDWR = abi::O_RDWR as c_int;
        /// Create file if it does not exist (`O_CREAT`).
        const CREAT = abi::O_CREAT as c_int;
        /// With `CREAT`, fail with `EEXIST` if file already exists (`O_EXCL`).
        const EXCL = abi::O_EXCL as c_int;
        /// Do not assign controlling terminal (`O_NOCTTY`).
        const NOCTTY = abi::O_NOCTTY as c_int;
        /// Truncate existing regular file to length 0 (`O_TRUNC`).
        const TRUNC = abi::O_TRUNC as c_int;
        /// Append all writes to end of file (`O_APPEND`).
        const APPEND = abi::O_APPEND as c_int;
        /// Non-blocking I/O mode (`O_NONBLOCK`).
        const NONBLOCK = abi::O_NONBLOCK as c_int;
        /// Synchronized I/O data integrity completion (`O_DSYNC`).
        const DSYNC = abi::O_DSYNC as c_int;
        /// Bypass page cache where supported (`O_DIRECT`).
        const DIRECT = abi::O_DIRECT as c_int;
        /// Fail with `ENOTDIR` if path is not a directory (`O_DIRECTORY`).
        const DIRECTORY = abi::O_DIRECTORY as c_int;
        /// Do not follow final symlink (`O_NOFOLLOW`).
        const NOFOLLOW = abi::O_NOFOLLOW as c_int;
        /// Set `FD_CLOEXEC` atomically (`O_CLOEXEC`).
        const CLOEXEC = abi::O_CLOEXEC as c_int;
        /// Synchronized I/O file integrity completion (`O_SYNC`).
        const SYNC = abi::O_SYNC as c_int;
        /// Obtain a path-only descriptor without opening the underlying object (`O_PATH`).
        const PATH = abi::O_PATH as c_int;
        /// Create an unnamed temporary file in the specified directory (`O_TMPFILE`).
        const TMPFILE = abi::O_TMPFILE as c_int;
    }
}

define_bitflags! {
    /// Unix file permission bits (`mode_t`).
    pub struct Mode: u32 {
        /// Owner read, write, execute (`0o700`).
        const IRWXU = 0o700;
        /// Owner read (`0o400`).
        const IRUSR = 0o400;
        /// Owner write (`0o200`).
        const IWUSR = 0o200;
        /// Owner execute (`0o100`).
        const IXUSR = 0o100;
        /// Group read, write, execute (`0o070`).
        const IRWXG = 0o070;
        /// Group read (`0o040`).
        const IRGRP = 0o040;
        /// Group write (`0o020`).
        const IWGRP = 0o020;
        /// Group execute (`0o010`).
        const IXGRP = 0o010;
        /// Others read, write, execute (`0o007`).
        const IRWXO = 0o007;
        /// Others read (`0o004`).
        const IROTH = 0o004;
        /// Others write (`0o002`).
        const IWOTH = 0o002;
        /// Others execute (`0o001`).
        const IXOTH = 0o001;
        /// Default regular file mode (`0o644`).
        const DEFAULT_FILE = 0o644;
        /// Default directory mode (`0o755`).
        const DEFAULT_DIR = 0o755;
    }
}

define_bitflags! {
    /// Path resolution restriction flags for `openat2(2)` (`RESOLVE_*`).
    pub struct ResolveFlags: u64 {
        /// Block mount-point crossings (`RESOLVE_NO_XDEV`).
        const NO_XDEV = abi::RESOLVE_NO_XDEV as u64;
        /// Block magic-link traversal such as `/proc/<pid>/fd/*` (`RESOLVE_NO_MAGICLINKS`).
        const NO_MAGICLINKS = abi::RESOLVE_NO_MAGICLINKS as u64;
        /// Block all symbolic link traversal (`RESOLVE_NO_SYMLINKS`).
        const NO_SYMLINKS = abi::RESOLVE_NO_SYMLINKS as u64;
        /// Constrain path resolution strictly beneath `dirfd` (`RESOLVE_BENEATH`).
        const BENEATH = abi::RESOLVE_BENEATH as u64;
        /// Treat `dirfd` as the root directory during lookup (`RESOLVE_IN_ROOT`).
        const IN_ROOT = abi::RESOLVE_IN_ROOT as u64;
        /// Only succeed if lookup can be satisfied purely from dcache (`RESOLVE_CACHED`).
        const CACHED = abi::RESOLVE_CACHED as u64;
    }
}

define_bitflags! {
    /// Flags for `*at` filesystem syscalls (`AT_*`).
    pub struct AtFlags: c_int {
        /// Do not follow symbolic links (`AT_SYMLINK_NOFOLLOW`).
        const SYMLINK_NOFOLLOW = abi::AT_SYMLINK_NOFOLLOW as c_int;
        /// Remove directory instead of unlinking file (`AT_REMOVEDIR`).
        const REMOVEDIR = abi::AT_REMOVEDIR as c_int;
        /// Follow symbolic links (`AT_SYMLINK_FOLLOW`).
        const SYMLINK_FOLLOW = abi::AT_SYMLINK_FOLLOW as c_int;
        /// Allow empty relative path to operate on `dirfd` itself (`AT_EMPTY_PATH`).
        const EMPTY_PATH = abi::AT_EMPTY_PATH as c_int;
    }
}

define_bitflags! {
    /// Field request mask for `statx(2)` (`STATX_*`).
    pub struct StatxMask: c_uint {
        const TYPE = abi::STATX_TYPE;
        const MODE = abi::STATX_MODE;
        const NLINK = abi::STATX_NLINK;
        const UID = abi::STATX_UID;
        const GID = abi::STATX_GID;
        const ATIME = abi::STATX_ATIME;
        const MTIME = abi::STATX_MTIME;
        const CTIME = abi::STATX_CTIME;
        const INO = abi::STATX_INO;
        const SIZE = abi::STATX_SIZE;
        const BLOCKS = abi::STATX_BLOCKS;
        const BASIC_STATS = abi::STATX_BASIC_STATS;
        const BTIME = abi::STATX_BTIME;
    }
}

define_bitflags! {
    /// Flags for [`rename_at2`] (`RENAME_*`).
    pub struct RenameFlags: c_uint {
        /// Do not overwrite existing destination (`RENAME_NOREPLACE`).
        const NOREPLACE = abi::RENAME_NOREPLACE;
        /// Atomically exchange source and destination (`RENAME_EXCHANGE`).
        const EXCHANGE = abi::RENAME_EXCHANGE;
        /// Create a whiteout object at source (`RENAME_WHITEOUT`).
        const WHITEOUT = abi::RENAME_WHITEOUT;
    }
}

/// Extensible options struct for `openat2(2)` (`#[repr(transparent)]` over `abi::open_how`).
#[derive(Debug, Clone, Copy, Default)]
#[repr(transparent)]
pub struct OpenHow(abi::open_how);

impl OpenHow {
    /// Creates an [`OpenHow`] with the given [`OpenFlags`].
    #[inline(always)]
    pub const fn new(flags: OpenFlags) -> Self {
        Self(abi::open_how {
            flags: flags.bits() as u64,
            mode: 0,
            resolve: 0,
        })
    }

    /// Sets file creation permission bits (only valid with `O_CREAT` or `O_TMPFILE`).
    #[inline(always)]
    pub const fn mode(mut self, mode: Mode) -> Self {
        self.0.mode = mode.bits() as u64;
        self
    }

    /// Sets path-resolution confinement flags (`RESOLVE_*`).
    #[inline(always)]
    pub const fn resolve(mut self, resolve: ResolveFlags) -> Self {
        self.0.resolve = resolve.bits();
        self
    }

    /// Returns a reference to the raw `abi::open_how`.
    #[inline(always)]
    pub const fn as_raw(&self) -> &abi::open_how {
        &self.0
    }
}

/// Seek position for [`File::seek`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekFrom {
    /// Byte offset from the start of the file (`SEEK_SET`).
    Start(u64),
    /// Signed byte offset from the current position (`SEEK_CUR`).
    Current(i64),
    /// Signed byte offset from the end of the file (`SEEK_END`).
    End(i64),
}

/// Zero-cost RAII handle to an open Linux file (`#[repr(transparent)]` over [`OwnedFd`]).
#[derive(Debug)]
#[repr(transparent)]
pub struct File(OwnedFd);

impl File {
    /// Wraps an existing [`OwnedFd`] as a [`File`].
    #[inline(always)]
    pub const fn from_owned_fd(fd: OwnedFd) -> Self {
        Self(fd)
    }

    /// Consumes this [`File`] and returns the inner [`OwnedFd`].
    #[inline(always)]
    pub fn into_owned_fd(self) -> OwnedFd {
        self.0
    }

    /// Opens a file relative to the current working directory (`openat(AT_FDCWD, ...)`).
    ///
    /// Automatically adds `O_CLOEXEC` unless you use [`File::open_at_raw`] directly.
    #[inline]
    pub fn open(path: &CStr, flags: OpenFlags, mode: Mode) -> Result<Self> {
        Self::open_at(AtFd::CWD, path, flags | OpenFlags::CLOEXEC, mode)
    }

    /// Opens a file relative to `dir` (`openat(2)`).
    #[inline]
    pub fn open_at(dir: AtFd<'_>, path: &CStr, flags: OpenFlags, mode: Mode) -> Result<Self> {
        let fd = unsafe {
            sys::openat(
                dir.as_raw_fd(),
                path.as_ptr(),
                flags.bits(),
                mode.bits() as abi::mode_t,
            )
        }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Opens a file using Linux's modern `openat2(2)` syscall with full `RESOLVE_*` confinement.
    #[inline]
    pub fn open_at2(dir: AtFd<'_>, path: &CStr, how: &OpenHow) -> Result<Self> {
        // Note: `openat2` takes `*mut open_how` in `syscalls.h`, though the kernel only reads it.
        let mut raw = how.0;
        let fd = unsafe {
            sys::openat2(
                dir.as_raw_fd(),
                path.as_ptr(),
                &mut raw,
                size_of::<abi::open_how>() as abi::size_t,
            )
        }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Reads up to `buf.len()` bytes (`read(2)`).
    #[inline(always)]
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        io::read(self, buf)
    }

    /// Writes up to `buf.len()` bytes (`write(2)`).
    #[inline(always)]
    pub fn write(&self, buf: &[u8]) -> Result<usize> {
        io::write(self, buf)
    }

    /// Reads exactly `buf.len()` bytes, retrying on `EINTR`.
    #[inline]
    pub fn read_exact(&self, buf: &mut [u8]) -> core::result::Result<(), TransferError> {
        io::read_exact(self, buf)
    }

    /// Writes all bytes in `buf`, retrying on `EINTR`.
    #[inline]
    pub fn write_all(&self, buf: &[u8]) -> core::result::Result<(), TransferError> {
        io::write_all(self, buf)
    }

    /// Reads at an explicit byte `offset` without moving the file cursor (`pread64(2)`).
    #[inline(always)]
    pub fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize> {
        io::pread(self, buf, offset)
    }

    /// Writes at an explicit byte `offset` without moving the file cursor (`pwrite64(2)`).
    #[inline(always)]
    pub fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize> {
        io::pwrite(self, buf, offset)
    }

    /// Vectored read (`readv(2)`).
    #[inline(always)]
    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> Result<usize> {
        io::readv(self, bufs)
    }

    /// Vectored write (`writev(2)`).
    #[inline(always)]
    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> Result<usize> {
        io::writev(self, bufs)
    }

    /// Repositions the file offset (`lseek(2)` on 64-bit, `_llseek(2)` on 32-bit).
    #[inline]
    pub fn seek(&self, pos: SeekFrom) -> Result<u64> {
        let (offset, whence): (i64, c_uint) = match pos {
            SeekFrom::Start(n) => (n as i64, abi::SEEK_SET),
            SeekFrom::Current(n) => (n, abi::SEEK_CUR),
            SeekFrom::End(n) => (n, abi::SEEK_END),
        };

        #[cfg(target_pointer_width = "64")]
        {
            let new_off = unsafe { sys::lseek(self.as_raw_fd() as _, offset as abi::off_t, whence) }?;
            Ok(new_off as u64)
        }
        #[cfg(target_pointer_width = "32")]
        {
            let mut result: abi::loff_t = 0;
            let hi = ((offset as u64) >> 32) as abi::c_ulong;
            let lo = (offset as u64 as u32) as abi::c_ulong;
            #[cfg(any(target_arch = "x86", target_arch = "arm"))]
            unsafe {
                sys::_llseek(self.as_raw_fd() as _, hi, lo, &mut result, whence)?;
            }
            #[cfg(target_arch = "riscv32")]
            unsafe {
                sys::llseek(self.as_raw_fd() as _, hi, lo, &mut result, whence)?;
            }
            Ok(result as u64)
        }
    }

    /// Flushes all modified data and metadata to storage (`fsync(2)`).
    #[inline]
    pub fn sync_all(&self) -> Result<()> {
        unsafe { sys::fsync(self.as_raw_fd() as _) }.map(|_| ())
    }

    /// Flushes modified file data to storage (`fdatasync(2)`).
    #[inline]
    pub fn sync_data(&self) -> Result<()> {
        unsafe { sys::fdatasync(self.as_raw_fd() as _) }.map(|_| ())
    }

    /// Resizes the file to `len` bytes (`ftruncate(2)` / `ftruncate64(2)`).
    #[inline]
    pub fn set_len(&self, len: u64) -> Result<()> {
        #[cfg(target_pointer_width = "64")]
        unsafe {
            sys::ftruncate(self.as_raw_fd() as _, len as _).map(|_| ())
        }
        #[cfg(target_pointer_width = "32")]
        unsafe {
            sys::ftruncate64(self.as_raw_fd() as _, len as abi::loff_t).map(|_| ())
        }
    }

    /// Queries extended metadata for this open file using `statx(2)` with `AT_EMPTY_PATH`.
    #[inline]
    pub fn metadata(&self) -> Result<abi::statx> {
        statx(
            AtFd::from_fd(self.as_fd()),
            c"",
            AtFlags::EMPTY_PATH,
            StatxMask::BASIC_STATS | StatxMask::BTIME,
        )
    }

    /// Borrows the underlying file descriptor without requiring `AsFd` in scope.
    #[inline(always)]
    pub const fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// Explicitly closes this file and returns any kernel error.
    #[inline]
    pub fn close(self) -> Result<()> {
        self.0.close()
    }
}

impl_fd_traits!(File);

/// Queries extended file metadata (`statx(2)` — portable across all architectures and Y2038-safe).
#[inline]
pub fn statx(dir: AtFd<'_>, path: &CStr, flags: AtFlags, mask: StatxMask) -> Result<abi::statx> {
    let mut stx = MaybeUninit::<abi::statx>::uninit();
    unsafe {
        sys::statx(
            dir.as_raw_fd(),
            path.as_ptr(),
            flags.bits() as _,
            mask.bits(),
            stx.as_mut_ptr(),
        )?;
    }
    Ok(unsafe { stx.assume_init() })
}

/// Creates a directory relative to `dir` (`mkdirat(2)`).
#[inline]
pub fn mkdir_at(dir: AtFd<'_>, path: &CStr, mode: Mode) -> Result<()> {
    unsafe { sys::mkdirat(dir.as_raw_fd(), path.as_ptr(), mode.bits() as abi::mode_t) }
        .map(|_| ())
}

/// Removes a file or (with [`AtFlags::REMOVEDIR`]) an empty directory (`unlinkat(2)`).
#[inline]
pub fn unlink_at(dir: AtFd<'_>, path: &CStr, flags: AtFlags) -> Result<()> {
    unsafe { sys::unlinkat(dir.as_raw_fd(), path.as_ptr(), flags.bits()) }.map(|_| ())
}

/// Renames a path with Linux `renameat2(2)` flags (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`).
#[inline]
pub fn rename_at2(
    old_dir: AtFd<'_>,
    old_path: &CStr,
    new_dir: AtFd<'_>,
    new_path: &CStr,
    flags: RenameFlags,
) -> Result<()> {
    unsafe {
        sys::renameat2(
            old_dir.as_raw_fd(),
            old_path.as_ptr(),
            new_dir.as_raw_fd(),
            new_path.as_ptr(),
            flags.bits(),
        )
    }
    .map(|_| ())
}

/// Creates a symbolic link (`symlinkat(2)`).
#[inline]
pub fn symlink_at(target: &CStr, new_dir: AtFd<'_>, link_path: &CStr) -> Result<()> {
    unsafe { sys::symlinkat(target.as_ptr(), new_dir.as_raw_fd(), link_path.as_ptr()) }
        .map(|_| ())
}

/// Creates a hard link (`linkat(2)`).
#[inline]
pub fn link_at(
    old_dir: AtFd<'_>,
    old_path: &CStr,
    new_dir: AtFd<'_>,
    new_path: &CStr,
    flags: AtFlags,
) -> Result<()> {
    unsafe {
        sys::linkat(
            old_dir.as_raw_fd(),
            old_path.as_ptr(),
            new_dir.as_raw_fd(),
            new_path.as_ptr(),
            flags.bits(),
        )
    }
    .map(|_| ())
}

/// Reads the target of a symbolic link into `buf` (`readlinkat(2)`).
///
/// Returns the subslice written (not NUL-terminated).
#[inline]
pub fn readlink_at<'a>(dir: AtFd<'_>, path: &CStr, buf: &'a mut [u8]) -> Result<&'a [u8]> {
    let n = unsafe {
        sys::readlinkat(
            dir.as_raw_fd(),
            path.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len() as _,
        )
    }? as usize;
    Ok(&buf[..n])
}

/// Writes the current working directory (NUL-terminated) into `buf` (`getcwd(2)`).
///
/// Returns the resulting `&CStr` borrowing from `buf`.
#[inline]
pub fn getcwd(buf: &mut [u8]) -> Result<&CStr> {
    let n = unsafe { sys::getcwd(buf.as_mut_ptr().cast(), buf.len() as _) }? as usize;
    // SAFETY: Kernel writes a NUL-terminated path of length `n` (including NUL).
    Ok(CStr::from_bytes_with_nul(&buf[..n]).expect("kernel getcwd is NUL-terminated"))
}

/// Changes the current working directory (`chdir(2)`).
#[inline]
pub fn chdir(path: &CStr) -> Result<()> {
    unsafe { sys::chdir(path.as_ptr()) }.map(|_| ())
}

/// Changes the current working directory to an open directory descriptor (`fchdir(2)`).
#[inline]
pub fn fchdir<Fd: AsFd>(dir: Fd) -> Result<()> {
    unsafe { sys::fchdir(dir.as_fd().as_raw_fd() as _) }.map(|_| ())
}

#[cfg(feature = "alloc")]
mod alloc_helpers {
    extern crate alloc;
    use alloc::ffi::CString;
    use alloc::vec;

    use super::*;
    use crate::error::Errno;

    /// Returns the current working directory as an owned [`CString`].
    pub fn getcwd_alloc() -> Result<CString> {
        let mut cap = 256usize;
        loop {
            let mut buf = vec![0u8; cap];
            match unsafe { sys::getcwd(buf.as_mut_ptr().cast(), buf.len() as _) } {
                Ok(n) => {
                    buf.truncate(n as usize);
                    return Ok(CString::from_vec_with_nul(buf).expect("kernel NUL-terminated"));
                }
                Err(Errno::ERANGE) => cap *= 2,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(feature = "alloc")]
pub use alloc_helpers::getcwd_alloc;

#[cfg(feature = "std")]
mod std_impls {
    use super::*;

    impl std::io::Read for File {
        #[inline]
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            File::read(self, buf).map_err(Into::into)
        }
    }

    impl std::io::Write for File {
        #[inline]
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            File::write(self, buf).map_err(Into::into)
        }

        #[inline]
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
