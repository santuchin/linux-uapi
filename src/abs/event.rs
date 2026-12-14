//! Linux event notification facilities: `Epoll`, `EventFd`, `TimerFd`, and `ppoll`.
//!
//! Uses modern portable syscalls (`epoll_create1`, `epoll_pwait`, `eventfd2`,
//! `timerfd_create`, `ppoll`) so everything works identically across all Linux architectures.

use core::mem::MaybeUninit;
use core::ptr;
use core::time::Duration;

use crate::bitflags::define_bitflags;
use crate::error::Result;
use crate::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd, impl_fd_traits};
use crate::io;
use crate::sys;
use crate::time::{ClockId, Timespec};
use crate::abi::{self, c_int, c_uint};

define_bitflags! {
    /// Epoll event flags (`EPOLL*`).
    pub struct EpollFlags: u32 {
        const IN = abi::EPOLLIN;
        const PRI = abi::EPOLLPRI;
        const OUT = abi::EPOLLOUT;
        const ERR = abi::EPOLLERR;
        const HUP = abi::EPOLLHUP;
        const RDHUP = abi::EPOLLRDHUP;
        const EXCLUSIVE = abi::EPOLLEXCLUSIVE;
        const WAKEUP = abi::EPOLLWAKEUP;
        const ONESHOT = abi::EPOLLONESHOT;
        const ET = abi::EPOLLET;
    }
}

/// Safe wrapper over `abi::epoll_event` (`#[repr(transparent)]`, handles `packed` layout on `x86_64`!).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct EpollEvent(abi::epoll_event);

impl EpollEvent {
    /// Creates an [`EpollEvent`] with the given interest `flags` and opaque user `token`.
    #[inline(always)]
    pub const fn new(flags: EpollFlags, token: u64) -> Self {
        Self(abi::epoll_event {
            events: flags.bits(),
            data: token,
        })
    }

    /// Returns the event flags.
    #[inline(always)]
    pub const fn flags(&self) -> EpollFlags {
        let ev = self.0.events;
        EpollFlags::from_bits_retain(ev)
    }

    /// Returns the opaque 64-bit user data token.
    #[inline(always)]
    pub const fn token(&self) -> u64 {
        self.0.data
    }
}

impl core::fmt::Debug for EpollEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpollEvent")
            .field("flags", &self.flags())
            .field("token", &self.token())
            .finish()
    }
}

/// RAII wrapper around a Linux `epoll` instance (`epoll_create1(EPOLL_CLOEXEC)`).
#[derive(Debug)]
#[repr(transparent)]
pub struct Epoll(OwnedFd);

impl Epoll {
    /// Creates a new `epoll` instance with `EPOLL_CLOEXEC` set.
    #[inline]
    pub fn new() -> Result<Self> {
        let fd = unsafe { sys::epoll_create1(abi::EPOLL_CLOEXEC as c_int) }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    #[inline]
    fn ctl(&self, op: c_int, target: BorrowedFd<'_>, event: *mut abi::epoll_event) -> Result<()> {
        unsafe { sys::epoll_ctl(self.as_raw_fd(), op, target.as_raw_fd(), event) }.map(|_| ())
    }

    /// Registers `target` with `event` (`EPOLL_CTL_ADD`).
    #[inline]
    pub fn add<Fd: AsFd>(&self, target: Fd, mut event: EpollEvent) -> Result<()> {
        self.ctl(abi::EPOLL_CTL_ADD as c_int, target.as_fd(), &mut event.0)
    }

    /// Modifies the registered event for `target` (`EPOLL_CTL_MOD`).
    #[inline]
    pub fn modify<Fd: AsFd>(&self, target: Fd, mut event: EpollEvent) -> Result<()> {
        self.ctl(abi::EPOLL_CTL_MOD as c_int, target.as_fd(), &mut event.0)
    }

    /// Removes `target` from this epoll instance (`EPOLL_CTL_DEL`).
    #[inline]
    pub fn delete<Fd: AsFd>(&self, target: Fd) -> Result<()> {
        self.ctl(abi::EPOLL_CTL_DEL as c_int, target.as_fd(), ptr::null_mut())
    }

    /// Waits for readiness events (`epoll_pwait(2)` — portable across all architectures).
    ///
    /// Pass `timeout_ms = -1` to block indefinitely, `0` for non-blocking poll, or `> 0` for milliseconds.
    #[inline]
    pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: c_int) -> Result<usize> {
        unsafe {
            sys::epoll_pwait(
                self.as_raw_fd(),
                events.as_mut_ptr().cast(),
                events.len() as c_int,
                timeout_ms,
                ptr::null(),
                0,
            )
        }
        .map(|n| n as usize)
    }
}

define_bitflags! {
    /// Flags for [`EventFd::new`] (`EFD_*`).
    pub struct EventFdFlags: c_int {
        const SEMAPHORE = abi::EFD_SEMAPHORE as c_int;
        const CLOEXEC = abi::EFD_CLOEXEC as c_int;
        const NONBLOCK = abi::EFD_NONBLOCK as c_int;
    }
}

/// RAII Linux `eventfd` counter (`eventfd2(2)`).
#[derive(Debug)]
#[repr(transparent)]
pub struct EventFd(OwnedFd);

impl EventFd {
    /// Creates an `eventfd` with initial counter `initval` and `flags` (always sets `EFD_CLOEXEC`).
    #[inline]
    pub fn new(initval: c_uint, flags: EventFdFlags) -> Result<Self> {
        let fd = unsafe { sys::eventfd2(initval, (flags | EventFdFlags::CLOEXEC).bits()) }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Adds `value` to the kernel counter (`write(2)` of a native-endian `u64`).
    #[inline]
    pub fn write(&self, value: u64) -> Result<()> {
        let bytes = value.to_ne_bytes();
        io::write(self, &bytes).map(|_| ())
    }

    /// Reads (and resets or decrements) the kernel counter (`read(2)` of a native-endian `u64`).
    #[inline]
    pub fn read(&self) -> Result<u64> {
        let mut bytes = [0u8; 8];
        io::read(self, &mut bytes)?;
        Ok(u64::from_ne_bytes(bytes))
    }
}

define_bitflags! {
    /// Flags for [`TimerFd::new`] (`TFD_*`).
    pub struct TimerFdFlags: c_int {
        const CLOEXEC = abi::TFD_CLOEXEC as c_int;
        const NONBLOCK = abi::TFD_NONBLOCK as c_int;
    }
}

/// RAII Linux kernel timer descriptor (`timerfd_create(2)`).
#[derive(Debug)]
#[repr(transparent)]
pub struct TimerFd(OwnedFd);

impl TimerFd {
    /// Creates a new `timerfd` driven by `clock` (always sets `TFD_CLOEXEC`).
    #[inline]
    pub fn new(clock: ClockId, flags: TimerFdFlags) -> Result<Self> {
        let fd = unsafe {
            sys::timerfd_create(clock.raw(), (flags | TimerFdFlags::CLOEXEC).bits())
        }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Arms or disarms the timer with a relative `initial` delay and optional repeating `interval`.
    #[inline]
    pub fn set_relative(&self, initial: Duration, interval: Duration) -> Result<()> {
        let spec = abi::__kernel_itimerspec {
            it_interval: Timespec::from_duration(interval).to_raw(),
            it_value: Timespec::from_duration(initial).to_raw(),
        };
        #[cfg(target_pointer_width = "64")]
        unsafe {
            sys::timerfd_settime(self.as_raw_fd(), 0, &spec, ptr::null_mut()).map(|_| ())
        }
        #[cfg(target_pointer_width = "32")]
        unsafe {
            sys::timerfd_settime64(self.as_raw_fd(), 0, &spec, ptr::null_mut()).map(|_| ())
        }
    }

    /// Reads the number of timer expirations that have occurred since the last read.
    #[inline]
    pub fn read_expirations(&self) -> Result<u64> {
        let mut bytes = [0u8; 8];
        io::read(self, &mut bytes)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    /// Queries the remaining time until next expiration and interval.
    #[inline]
    pub fn get_time(&self) -> Result<(Timespec, Timespec)> {
        let mut cur = MaybeUninit::<abi::__kernel_itimerspec>::uninit();
        #[cfg(target_pointer_width = "64")]
        unsafe {
            sys::timerfd_gettime(self.as_raw_fd(), cur.as_mut_ptr())?;
        }
        #[cfg(target_pointer_width = "32")]
        unsafe {
            sys::timerfd_gettime64(self.as_raw_fd(), cur.as_mut_ptr())?;
        }
        let cur = unsafe { cur.assume_init() };
        Ok((
            Timespec::from_raw(cur.it_value),
            Timespec::from_raw(cur.it_interval),
        ))
    }
}

impl_fd_traits!(Epoll, EventFd, TimerFd);
