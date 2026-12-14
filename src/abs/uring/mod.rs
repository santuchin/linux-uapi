//! First-class, `#![no_std]`, zero-heap, properly atomic Linux `io_uring` support.
//!
//! Features:
//! - Automatic `IORING_FEAT_SINGLE_MMAP` optimization (single `mmap` for SQ+CQ when supported).
//! - Sound `AtomicU32` (`Acquire` / `Release`) ring head/tail synchronization — zero data races.
//! - Zero external runtime coupling (works standalone for synchronous batching or as the
//!   engine underneath any custom `async` executor).
//! - Both low-level batching (`push` / `submit` / `pop_cqe`) and 100%-safe scoped one-shot
//!   helpers (`nop`, `read`, `write`, `fsync`).

mod cq;
mod sq;

pub use cq::Cqe;
pub use sq::{Sqe, SqeFlags};

use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::abi::{self, c_uint};
use crate::bitflags::define_bitflags;
use crate::error::{Errno, Result};
use crate::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use crate::mem::{MapFlags, MemoryMap, ProtFlags};
use crate::sys;

define_bitflags! {
    /// Setup flags for [`IoUring::with_flags`] (`IORING_SETUP_*`).
    pub struct SetupFlags: u32 {
        const IOPOLL = abi::IORING_SETUP_IOPOLL;
        const SQPOLL = abi::IORING_SETUP_SQPOLL;
        const SQ_AFF = abi::IORING_SETUP_SQ_AFF;
        const CQSIZE = abi::IORING_SETUP_CQSIZE;
        const CLAMP = abi::IORING_SETUP_CLAMP;
        const ATTACH_WQ = abi::IORING_SETUP_ATTACH_WQ;
        const R_DISABLED = abi::IORING_SETUP_R_DISABLED;
        const SUBMIT_ALL = abi::IORING_SETUP_SUBMIT_ALL;
        const COOP_TASKRUN = abi::IORING_SETUP_COOP_TASKRUN;
        const SINGLE_ISSUER = abi::IORING_SETUP_SINGLE_ISSUER;
        const DEFER_TASKRUN = abi::IORING_SETUP_DEFER_TASKRUN;
    }
}

define_bitflags! {
    /// Flags for [`IoUring::enter`] (`IORING_ENTER_*`).
    pub struct EnterFlags: u32 {
        const GETEVENTS = abi::IORING_ENTER_GETEVENTS;
        const SQ_WAKEUP = abi::IORING_ENTER_SQ_WAKEUP;
        const SQ_WAIT = abi::IORING_ENTER_SQ_WAIT;
        const EXT_ARG = abi::IORING_ENTER_EXT_ARG;
    }
}

/// Error returned when the Submission Queue ring is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFull;

impl core::fmt::Display for QueueFull {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("io_uring submission queue is full")
    }
}

impl core::error::Error for QueueFull {}

/// Zero-heap, RAII Linux `io_uring` instance owning the ring descriptor and all
/// kernel-shared ring mappings.
pub struct IoUring {
    fd: OwnedFd,
    params: abi::io_uring_params,

    // Ring memory mappings (kept alive for the entire lifetime of `IoUring`)
    _sq_ring_map: MemoryMap,
    _cq_ring_map: Option<MemoryMap>,
    _sqes_map: MemoryMap,

    // Submission Queue pointers into `_sq_ring_map` & `_sqes_map`
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_ring_mask: u32,
    sq_ring_entries: u32,
    sq_flags: *const AtomicU32,
    sq_dropped: *const AtomicU32,
    sq_array: *mut u32,
    sqes: *mut abi::io_uring_sqe,
    sq_local_tail: u32,
    sq_flushed_tail: u32,

    // Completion Queue pointers into `_cq_ring_map` (or `_sq_ring_map` if SINGLE_MMAP)
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_ring_mask: u32,
    cq_ring_entries: u32,
    cq_overflow: *const AtomicU32,
    cqes: *const abi::io_uring_cqe,

    // Tracks un-reaped SQEs so scoped synchronous helpers never race with in-flight async ops.
    in_flight: u64,
    sync_token: u64,
}

// SAFETY: `IoUring` exclusively owns its ring fd and mappings; ring operations take `&mut self`.
unsafe impl Send for IoUring {}

impl IoUring {
    /// Creates a new `io_uring` with `entries` submission queue slots (rounded up by
    /// the kernel to a power of two).
    #[inline]
    pub fn new(entries: u32) -> Result<Self> {
        Self::with_flags(entries, SetupFlags::EMPTY)
    }

    /// Creates a new `io_uring` with explicit [`SetupFlags`].
    pub fn with_flags(entries: u32, flags: SetupFlags) -> Result<Self> {
        let mut params = abi::io_uring_params::default();
        params.flags = flags.bits();
        Self::with_params(entries, params)
    }

    /// Creates a new `io_uring` with a customized `abi::io_uring_params`.
    pub fn with_params(entries: u32, mut params: abi::io_uring_params) -> Result<Self> {
        const UNSUPPORTED_FLAGS: u32 = abi::IORING_SETUP_CQE32
            | abi::IORING_SETUP_SQE128
            | abi::IORING_SETUP_NO_MMAP
            | abi::IORING_SETUP_REGISTERED_FD_ONLY;
        if (params.flags & UNSUPPORTED_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }

        let raw_fd = unsafe { sys::io_uring_setup(entries, &mut params) }? as RawFd;
        // SAFETY: Kernel returned a valid open io_uring fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let sq_ring_size = (params.sq_off.array as usize)
            .checked_add((params.sq_entries as usize) * size_of::<u32>())
            .ok_or(Errno::ENOMEM)?;
        let cq_ring_size = (params.cq_off.cqes as usize)
            .checked_add((params.cq_entries as usize) * size_of::<abi::io_uring_cqe>())
            .ok_or(Errno::ENOMEM)?;
        let sqes_size = (params.sq_entries as usize)
            .checked_mul(size_of::<abi::io_uring_sqe>())
            .ok_or(Errno::ENOMEM)?;

        let prot = ProtFlags::READ | ProtFlags::WRITE;
        let map_flags = MapFlags::SHARED | MapFlags::POPULATE;

        let single_mmap = (params.features & abi::IORING_FEAT_SINGLE_MMAP) != 0;
        let (sq_ring_map, cq_ring_map) = if single_mmap {
            let combined = sq_ring_size.max(cq_ring_size);
            let ring = unsafe {
                MemoryMap::map_file(
                    fd.as_fd(),
                    abi::IORING_OFF_SQ_RING as u64,
                    combined,
                    prot,
                    map_flags,
                )?
            };
            (ring, None)
        } else {
            let sq = unsafe {
                MemoryMap::map_file(
                    fd.as_fd(),
                    abi::IORING_OFF_SQ_RING as u64,
                    sq_ring_size,
                    prot,
                    map_flags,
                )?
            };
            let cq = unsafe {
                MemoryMap::map_file(
                    fd.as_fd(),
                    abi::IORING_OFF_CQ_RING as u64,
                    cq_ring_size,
                    prot,
                    map_flags,
                )?
            };
            (sq, Some(cq))
        };

        let sqes_map = unsafe {
            MemoryMap::map_file(
                fd.as_fd(),
                abi::IORING_OFF_SQES as u64,
                sqes_size,
                prot,
                map_flags,
            )?
        };

        let sq_base = sq_ring_map.as_void_ptr().cast::<u8>();
        let cq_base = match &cq_ring_map {
            Some(m) => m.as_void_ptr().cast::<u8>(),
            None => sq_base,
        };

        // SAFETY: Offsets were returned by the kernel in `params.{sq_off, cq_off}`
        // and fall strictly within the mapped ring sizes above.
        unsafe {
            let sq_head = sq_base.add(params.sq_off.head as usize).cast::<AtomicU32>();
            let sq_tail = sq_base.add(params.sq_off.tail as usize).cast::<AtomicU32>();
            let sq_ring_mask = *sq_base.add(params.sq_off.ring_mask as usize).cast::<u32>();
            let sq_ring_entries = *sq_base.add(params.sq_off.ring_entries as usize).cast::<u32>();
            let sq_flags = sq_base.add(params.sq_off.flags as usize).cast::<AtomicU32>();
            let sq_dropped = sq_base.add(params.sq_off.dropped as usize).cast::<AtomicU32>();
            let sq_array = sq_base.add(params.sq_off.array as usize).cast::<u32>();
            let sqes = sqes_map.as_void_ptr().cast::<abi::io_uring_sqe>();
            let init_tail = (*sq_tail).load(Ordering::Relaxed);

            let cq_head = cq_base.add(params.cq_off.head as usize).cast::<AtomicU32>();
            let cq_tail = cq_base.add(params.cq_off.tail as usize).cast::<AtomicU32>();
            let cq_ring_mask = *cq_base.add(params.cq_off.ring_mask as usize).cast::<u32>();
            let cq_ring_entries = *cq_base.add(params.cq_off.ring_entries as usize).cast::<u32>();
            let cq_overflow = cq_base.add(params.cq_off.overflow as usize).cast::<AtomicU32>();
            let cqes = cq_base.add(params.cq_off.cqes as usize).cast::<abi::io_uring_cqe>();

            Ok(Self {
                fd,
                params,
                _sq_ring_map: sq_ring_map,
                _cq_ring_map: cq_ring_map,
                _sqes_map: sqes_map,
                sq_head,
                sq_tail,
                sq_ring_mask,
                sq_ring_entries,
                sq_flags,
                sq_dropped,
                sq_array,
                sqes,
                sq_local_tail: init_tail,
                sq_flushed_tail: init_tail,
                cq_head,
                cq_tail,
                cq_ring_mask,
                cq_ring_entries,
                cq_overflow,
                cqes,
                in_flight: 0,
                sync_token: 0x5359_4e43_0000_0001,
            })
        }
    }

    /// Returns the kernel-populated `abi::io_uring_params`.
    #[inline(always)]
    pub const fn params(&self) -> &abi::io_uring_params {
        &self.params
    }

    /// Returns the total capacity of the Submission Queue.
    #[inline(always)]
    pub const fn sq_capacity(&self) -> u32 {
        self.sq_ring_entries
    }

    /// Returns the total capacity of the Completion Queue.
    #[inline(always)]
    pub const fn cq_capacity(&self) -> u32 {
        self.cq_ring_entries
    }

    /// Returns the number of SQEs pushed locally that have not yet been flushed to the kernel.
    #[inline(always)]
    pub const fn sq_pending(&self) -> u32 {
        self.sq_local_tail.wrapping_sub(self.sq_flushed_tail)
    }

    /// Returns the number of pushed SQEs whose final completion CQE has not yet been reaped.
    #[inline(always)]
    pub const fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Returns the current number of dropped SQEs reported by the kernel.
    #[inline]
    pub fn sq_dropped(&self) -> u32 {
        unsafe { (*self.sq_dropped).load(Ordering::Relaxed) }
    }

    /// Returns the current CQ overflow count reported by the kernel.
    #[inline]
    pub fn cq_overflow(&self) -> u32 {
        unsafe { (*self.cq_overflow).load(Ordering::Relaxed) }
    }

    /// Returns the number of CQEs currently ready to be reaped without a syscall.
    #[inline]
    pub fn cq_ready(&self) -> u32 {
        let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
        let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
        tail.wrapping_sub(head)
    }

    /// Pushes an arbitrary [`Sqe`] into the Submission Queue ring (does not invoke `io_uring_enter`).
    ///
    /// # Safety
    /// - Any pointers or file descriptors embedded in `sqe` (such as read/write buffers or
    ///   path strings) MUST remain valid, pinned in memory, and free of aliasing violations
    ///   until the matching [`Cqe`] is reaped from the Completion Queue (or the ring is closed).
    /// - If `sqe` uses `IOSQE_CQE_SKIP_SUCCESS` or multishot flags (producing 0 or more than 1
    ///   CQE), callers must ensure those operations have terminated and the ring is drained
    ///   before calling scoped synchronous helpers ([`nop`], [`read`], [`write`], [`fsync`]).
    #[inline]
    pub unsafe fn push(&mut self, sqe: Sqe) -> core::result::Result<(), QueueFull> {
        let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        let tail = self.sq_local_tail;
        if tail.wrapping_sub(head) >= self.sq_ring_entries {
            return Err(QueueFull);
        }

        let idx = (tail & self.sq_ring_mask) as usize;
        unsafe {
            ptr::write(self.sqes.add(idx), sqe.0);
            ptr::write(self.sq_array.add(idx), idx as u32);
        }
        self.sq_local_tail = tail.wrapping_add(1);
        self.in_flight = self.in_flight.saturating_add(1);
        Ok(())
    }

    /// Safe convenience to push an `IORING_OP_NOP` entry (touches no user pointers).
    #[inline]
    pub fn push_nop(&mut self, user_data: u64) -> core::result::Result<(), QueueFull> {
        // SAFETY: `IORING_OP_NOP` references no memory pointers or file descriptors.
        unsafe { self.push(Sqe::nop().user_data(user_data)) }
    }

    /// Publishes locally pushed SQEs to the kernel using a `Release` store on `sq_tail`.
    #[inline]
    pub fn sync_sq(&mut self) -> u32 {
        let pending = self.sq_local_tail.wrapping_sub(self.sq_flushed_tail);
        if pending > 0 {
            unsafe { (*self.sq_tail).store(self.sq_local_tail, Ordering::Release) };
            self.sq_flushed_tail = self.sq_local_tail;
        }
        pending
    }

    /// Low-level wrapper over `io_uring_enter(2)`.
    #[inline]
    pub fn enter(&mut self, to_submit: u32, min_complete: u32, flags: EnterFlags) -> Result<usize> {
        unsafe {
            sys::io_uring_enter(
                self.fd.as_raw_fd() as c_uint,
                to_submit,
                min_complete,
                flags.bits(),
                ptr::null(),
                0,
            )
        }
        .map(|n| n as usize)
    }

    /// Flushes all pending SQEs and submits them to the kernel without waiting for completions.
    #[inline]
    pub fn submit(&mut self) -> Result<usize> {
        self.submit_and_wait(0)
    }

    /// Flushes pending SQEs, submits them to the kernel, and waits until at least
    /// `min_complete` completions are available in the CQ.
    #[inline]
    pub fn submit_and_wait(&mut self, min_complete: u32) -> Result<usize> {
        let to_submit = self.sync_sq();
        let mut flags = EnterFlags::EMPTY;
        if min_complete > 0 {
            flags |= EnterFlags::GETEVENTS;
        }
        if (self.params.flags & abi::IORING_SETUP_SQPOLL) != 0 {
            let sq_flags = unsafe { (*self.sq_flags).load(Ordering::Acquire) };
            if (sq_flags & abi::IORING_SQ_NEED_WAKEUP) != 0 {
                flags |= EnterFlags::SQ_WAKEUP;
            }
        }
        if to_submit == 0 && min_complete == 0 && !flags.contains(EnterFlags::SQ_WAKEUP) {
            return Ok(0);
        }
        self.enter(to_submit, min_complete, flags)
    }

    /// Pops the next completed [`Cqe`] from the Completion Queue, if available.
    #[inline]
    pub fn pop_cqe(&mut self) -> Option<Cqe> {
        let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
        let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
        if head == tail {
            return None;
        }
        let idx = (head & self.cq_ring_mask) as usize;
        let cqe = Cqe::from_raw(unsafe { &*self.cqes.add(idx) });
        unsafe { (*self.cq_head).store(head.wrapping_add(1), Ordering::Release) };
        if !cqe.has_more() {
            self.in_flight = self.in_flight.saturating_sub(1);
        }
        Some(cqe)
    }

    /// Submits a single [`Sqe`], blocks until its matching [`Cqe`] completes, and returns it.
    ///
    /// Returns `Err(Errno::EBUSY)` without touching the ring if there are any pending SQEs,
    /// in-flight operations, or un-reaped CQEs, ensuring unrelated operations are preserved
    /// and scoped borrows never return early on a mismatched CQE.
    ///
    /// # Safety
    /// Any pointers inside `sqe` must remain valid until this function returns.
    unsafe fn submit_one_and_wait(&mut self, sqe: Sqe) -> Result<Cqe> {
        if self.sq_pending() != 0 || self.in_flight != 0 || self.cq_ready() != 0 {
            return Err(Errno::EBUSY);
        }

        let token = self.sync_token;
        self.sync_token = self.sync_token.wrapping_add(1);
        let sqe = sqe.user_data(token);

        let old_tail = self.sq_local_tail;
        let sqpoll = (self.params.flags & abi::IORING_SETUP_SQPOLL) != 0;
        unsafe { self.push(sqe) }.map_err(|_| Errno::EBUSY)?;

        loop {
            match self.submit_and_wait(1) {
                Ok(_) => {
                    while let Some(cqe) = self.pop_cqe() {
                        if cqe.user_data() == token {
                            return Ok(cqe);
                        }
                    }
                }
                Err(Errno::EINTR | Errno::EAGAIN | Errno::EBUSY) => continue,
                Err(e) => {
                    let sq_head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
                    if !sqpoll && sq_head == old_tail {
                        // Kernel never consumed our SQE; safely roll back before returning.
                        unsafe {
                            (*self.sq_tail).store(old_tail, Ordering::Release);
                            let idx = (old_tail & self.sq_ring_mask) as usize;
                            ptr::write(self.sqes.add(idx), abi::io_uring_sqe::default());
                        }
                        self.sq_local_tail = old_tail;
                        self.sq_flushed_tail = old_tail;
                        self.in_flight = self.in_flight.saturating_sub(1);
                        return Err(e);
                    }
                    while let Some(cqe) = self.pop_cqe() {
                        if cqe.user_data() == token {
                            return Ok(cqe);
                        }
                    }
                    if matches!(e, Errno::EBADF | Errno::ENXIO) {
                        return Err(e);
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// **100% Safe** synchronous `IORING_OP_NOP` round-trip through the kernel ring.
    ///
    /// Returns `Err(Errno::EBUSY)` if the ring has pending SQEs, in-flight operations,
    /// or un-reaped CQEs (leaving unrelated operations untouched).
    #[inline]
    pub fn nop(&mut self) -> Result<()> {
        let cqe = unsafe { self.submit_one_and_wait(Sqe::nop()) }?;
        cqe.result().map(|_| ())
    }

    /// **100% Safe** scoped `IORING_OP_WRITE` — borrows `buf` exclusively until the kernel
    /// posts the matching completion CQE, guaranteeing zero use-after-free.
    ///
    /// Returns `Err(Errno::EBUSY)` if the ring has pending SQEs, in-flight operations,
    /// or un-reaped CQEs (leaving unrelated operations untouched).
    #[inline]
    pub fn write<Fd: AsFd>(&mut self, fd: Fd, buf: &[u8], offset: u64) -> Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let sqe = Sqe::write(fd.as_fd().as_raw_fd(), buf.as_ptr(), len, offset);
        // SAFETY: `buf` remains borrowed and immutable until `submit_one_and_wait` reaps the matching CQE.
        let cqe = unsafe { self.submit_one_and_wait(sqe) }?;
        cqe.result().map(|n| n as usize)
    }

    /// **100% Safe** scoped `IORING_OP_READ` — borrows `buf` exclusively until the kernel
    /// posts the matching completion CQE, guaranteeing zero use-after-free.
    ///
    /// Returns `Err(Errno::EBUSY)` if the ring has pending SQEs, in-flight operations,
    /// or un-reaped CQEs (leaving unrelated operations untouched).
    #[inline]
    pub fn read<Fd: AsFd>(&mut self, fd: Fd, buf: &mut [u8], offset: u64) -> Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let sqe = Sqe::read(fd.as_fd().as_raw_fd(), buf.as_mut_ptr(), len, offset);
        // SAFETY: `buf` remains exclusively borrowed until `submit_one_and_wait` reaps the matching CQE.
        let cqe = unsafe { self.submit_one_and_wait(sqe) }?;
        cqe.result().map(|n| n as usize)
    }

    /// **100% Safe** scoped `IORING_OP_FSYNC`.
    ///
    /// Returns `Err(Errno::EBUSY)` if the ring has pending SQEs, in-flight operations,
    /// or un-reaped CQEs (leaving unrelated operations untouched).
    #[inline]
    pub fn fsync<Fd: AsFd>(&mut self, fd: Fd, datasync: bool) -> Result<()> {
        let sqe = Sqe::fsync(fd.as_fd().as_raw_fd(), datasync);
        let cqe = unsafe { self.submit_one_and_wait(sqe) }?;
        cqe.result().map(|_| ())
    }
}

impl AsFd for IoUring {
    #[inline(always)]
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for IoUring {
    #[inline(always)]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}
