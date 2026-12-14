//! Submission Queue Entry ([`Sqe`]) builders for `io_uring`.

use core::mem::size_of;

use crate::abi::{self, c_char, c_int, c_uint, c_void};
use crate::bitflags::define_bitflags;
use crate::fd::RawFd;

define_bitflags! {
    /// Per-SQE flags (`IOSQE_*`).
    pub struct SqeFlags: u8 {
        /// Use fixed registered file index (`IOSQE_FIXED_FILE`).
        const FIXED_FILE = 1 << abi::IOSQE_FIXED_FILE_BIT;
        /// Issue after all prior SQEs complete (`IOSQE_IO_DRAIN`).
        const IO_DRAIN = 1 << abi::IOSQE_IO_DRAIN_BIT;
        /// Link this SQE to the next SQE in the ring (`IOSQE_IO_LINK`).
        const IO_LINK = 1 << abi::IOSQE_IO_LINK_BIT;
        /// Hard-link this SQE to the next SQE even on error (`IOSQE_IO_HARDLINK`).
        const IO_HARDLINK = 1 << abi::IOSQE_IO_HARDLINK_BIT;
        /// Always offload execution to async worker (`IOSQE_ASYNC`).
        const ASYNC = 1 << abi::IOSQE_ASYNC_BIT;
        /// Select buffer from registered buffer group (`IOSQE_BUFFER_SELECT`).
        const BUFFER_SELECT = 1 << abi::IOSQE_BUFFER_SELECT_BIT;
        /// Skip posting a CQE on success (`IOSQE_CQE_SKIP_SUCCESS`).
        const CQE_SKIP_SUCCESS = 1 << abi::IOSQE_CQE_SKIP_SUCCESS_BIT;
    }
}

/// A 64-byte `io_uring` Submission Queue Entry (`#[repr(transparent)]` over `abi::io_uring_sqe`).
#[repr(transparent)]
pub struct Sqe(pub(crate) abi::io_uring_sqe);

impl Clone for Sqe {
    #[inline(always)]
    fn clone(&self) -> Self {
        // SAFETY: `abi::io_uring_sqe` is a 64-byte plain-old-data C struct.
        Self(unsafe { core::ptr::read(&self.0) })
    }
}

impl Default for Sqe {
    #[inline(always)]
    fn default() -> Self {
        Self(abi::io_uring_sqe::default())
    }
}

impl Sqe {
    /// Returns an empty zero-initialized SQE.
    #[inline(always)]
    pub fn zeroed() -> Self {
        Self::default()
    }

    /// Exposes the underlying raw `abi::io_uring_sqe` for full custom control.
    #[inline(always)]
    pub fn as_raw_mut(&mut self) -> &mut abi::io_uring_sqe {
        &mut self.0
    }

    /// Sets the opaque `user_data` tag echoed back in the matching [`Cqe`](super::Cqe).
    #[inline(always)]
    pub fn user_data(mut self, data: u64) -> Self {
        self.0.user_data = data;
        self
    }

    /// Sets per-SQE flags (`IOSQE_*`).
    #[inline(always)]
    pub fn flags(mut self, flags: SqeFlags) -> Self {
        self.0.flags = flags.bits();
        self
    }

    /// Sets `ioprio`.
    #[inline(always)]
    pub fn ioprio(mut self, prio: u16) -> Self {
        self.0.ioprio = prio;
        self
    }

    /// `IORING_OP_NOP` — no-op useful for testing ring round-trips and waking consumers.
    #[inline]
    pub fn nop() -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_NOP as u8;
        s
    }

    /// `IORING_OP_READ` — read `len` bytes from `fd` into `buf` at `offset`
    /// (`u64::MAX` / `-1` uses the current file position).
    #[inline]
    pub fn read(fd: RawFd, buf: *mut u8, len: u32, offset: u64) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_READ as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.off = offset;
        s.0.__bindgen_anon_2.addr = buf as usize as u64;
        s.0.len = len;
        s
    }

    /// `IORING_OP_WRITE` — write `len` bytes from `buf` to `fd` at `offset`
    /// (`u64::MAX` / `-1` uses the current file position).
    #[inline]
    pub fn write(fd: RawFd, buf: *const u8, len: u32, offset: u64) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_WRITE as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.off = offset;
        s.0.__bindgen_anon_2.addr = buf as usize as u64;
        s.0.len = len;
        s
    }

    /// `IORING_OP_FSYNC` — synchronize file data (and metadata if `datasync == false`).
    #[inline]
    pub fn fsync(fd: RawFd, datasync: bool) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_FSYNC as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_3.fsync_flags = if datasync { abi::IORING_FSYNC_DATASYNC } else { 0 };
        s
    }

    /// `IORING_OP_OPENAT` — open path relative to `dir_fd`.
    #[inline]
    pub fn open_at(dir_fd: RawFd, path: *const c_char, flags: c_int, mode: abi::mode_t) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_OPENAT as u8;
        s.0.fd = dir_fd;
        s.0.__bindgen_anon_2.addr = path as usize as u64;
        s.0.len = mode as u32;
        s.0.__bindgen_anon_3.open_flags = flags as u32;
        s
    }

    /// `IORING_OP_OPENAT2` — open path relative to `dir_fd` using `struct open_how`.
    #[inline]
    pub fn open_at2(dir_fd: RawFd, path: *const c_char, how: *const abi::open_how) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_OPENAT2 as u8;
        s.0.fd = dir_fd;
        s.0.__bindgen_anon_1.off = how as usize as u64;
        s.0.__bindgen_anon_2.addr = path as usize as u64;
        s.0.len = size_of::<abi::open_how>() as u32;
        s
    }

    /// `IORING_OP_CLOSE` — close a file descriptor asynchronously.
    #[inline]
    pub fn close(fd: RawFd) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_CLOSE as u8;
        s.0.fd = fd;
        s
    }

    /// `IORING_OP_ACCEPT` — accept a socket connection (`accept4` semantics).
    #[inline]
    pub fn accept(
        fd: RawFd,
        addr: *mut abi::sockaddr,
        addrlen: *mut abi::socklen_t,
        flags: c_int,
    ) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_ACCEPT as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.addr2 = addrlen as usize as u64;
        s.0.__bindgen_anon_2.addr = addr as usize as u64;
        s.0.__bindgen_anon_3.accept_flags = flags as u32;
        s
    }

    /// `IORING_OP_CONNECT` — connect a socket.
    #[inline]
    pub fn connect(fd: RawFd, addr: *const abi::sockaddr, addrlen: abi::socklen_t) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_CONNECT as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.off = addrlen as u64;
        s.0.__bindgen_anon_2.addr = addr as usize as u64;
        s
    }

    /// `IORING_OP_SEND` — send data on a connected socket.
    #[inline]
    pub fn send(fd: RawFd, buf: *const u8, len: u32, msg_flags: c_int) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_SEND as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_2.addr = buf as usize as u64;
        s.0.len = len;
        s.0.__bindgen_anon_3.msg_flags = msg_flags as u32;
        s
    }

    /// `IORING_OP_RECV` — receive data on a connected socket.
    #[inline]
    pub fn recv(fd: RawFd, buf: *mut u8, len: u32, msg_flags: c_int) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_RECV as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_2.addr = buf as usize as u64;
        s.0.len = len;
        s.0.__bindgen_anon_3.msg_flags = msg_flags as u32;
        s
    }

    /// `IORING_OP_POLL_ADD` — poll `fd` for `poll_mask` events (`POLLIN`, `POLLOUT`, ...).
    #[inline]
    pub fn poll_add(fd: RawFd, poll_mask: u32) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_POLL_ADD as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_3.poll32_events = poll_mask;
        s
    }

    /// `IORING_OP_TIMEOUT` — wait for `ts` or `count` completions.
    #[inline]
    pub fn timeout(ts: *const abi::__kernel_timespec, count: u64, flags: c_uint) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_TIMEOUT as u8;
        s.0.fd = -1;
        s.0.__bindgen_anon_1.off = count;
        s.0.__bindgen_anon_2.addr = ts as usize as u64;
        s.0.len = 1;
        s.0.__bindgen_anon_3.timeout_flags = flags;
        s
    }

    /// `IORING_OP_STATX` — asynchronous `statx(2)`.
    #[inline]
    pub fn statx(
        dir_fd: RawFd,
        path: *const c_char,
        flags: c_int,
        mask: c_uint,
        statxbuf: *mut abi::statx,
    ) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_STATX as u8;
        s.0.fd = dir_fd;
        s.0.__bindgen_anon_1.off = statxbuf as usize as u64;
        s.0.__bindgen_anon_2.addr = path as usize as u64;
        s.0.len = mask;
        s.0.__bindgen_anon_3.statx_flags = flags as u32;
        s
    }

    /// `IORING_OP_READV` — vectored read (`iovec` array).
    #[inline]
    pub fn readv(fd: RawFd, iovecs: *const abi::iovec, nr_vecs: u32, offset: u64) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_READV as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.off = offset;
        s.0.__bindgen_anon_2.addr = iovecs as usize as u64;
        s.0.len = nr_vecs;
        s
    }

    /// `IORING_OP_WRITEV` — vectored write (`iovec` array).
    #[inline]
    pub fn writev(fd: RawFd, iovecs: *const abi::iovec, nr_vecs: u32, offset: u64) -> Self {
        let mut s = Self::zeroed();
        s.0.opcode = abi::IORING_OP_WRITEV as u8;
        s.0.fd = fd;
        s.0.__bindgen_anon_1.off = offset;
        s.0.__bindgen_anon_2.addr = iovecs as usize as u64;
        s.0.len = nr_vecs;
        s
    }

    /// Helper to cast any pointer to a `u64` address for custom SQEs.
    #[inline(always)]
    pub fn ptr_to_u64<T>(p: *const T) -> u64 {
        p as *const c_void as usize as u64
    }
}
