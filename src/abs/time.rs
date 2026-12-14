//! High-resolution Linux clocks and sleeping (`clock_gettime`, `clock_getres`, `clock_nanosleep`).

use core::mem::MaybeUninit;
use core::time::Duration;

use crate::error::{Errno, Result};
use crate::sys;
use crate::abi::{self, c_int};

define_raw_type! {
    /// Linux POSIX clock identifier (`CLOCK_*`).
    pub struct ClockId(abi::clockid_t) {
        /// System-wide wall-clock time (`CLOCK_REALTIME`).
        REALTIME = abi::CLOCK_REALTIME,
        /// Monotonic clock since an unspecified epoch (`CLOCK_MONOTONIC`).
        MONOTONIC = abi::CLOCK_MONOTONIC,
        /// Per-process CPU-time clock (`CLOCK_PROCESS_CPUTIME_ID`).
        PROCESS_CPUTIME_ID = abi::CLOCK_PROCESS_CPUTIME_ID,
        /// Per-thread CPU-time clock (`CLOCK_THREAD_CPUTIME_ID`).
        THREAD_CPUTIME_ID = abi::CLOCK_THREAD_CPUTIME_ID,
        /// Raw hardware-based monotonic time without NTP adjustments (`CLOCK_MONOTONIC_RAW`).
        MONOTONIC_RAW = abi::CLOCK_MONOTONIC_RAW,
        /// Faster, less precise `CLOCK_REALTIME` (`CLOCK_REALTIME_COARSE`).
        REALTIME_COARSE = abi::CLOCK_REALTIME_COARSE,
        /// Faster, less precise `CLOCK_MONOTONIC` (`CLOCK_MONOTONIC_COARSE`).
        MONOTONIC_COARSE = abi::CLOCK_MONOTONIC_COARSE,
        /// Monotonic clock that also includes suspend time (`CLOCK_BOOTTIME`).
        BOOTTIME = abi::CLOCK_BOOTTIME,
        /// International Atomic Time (`CLOCK_TAI`).
        TAI = abi::CLOCK_TAI,
    }
}

/// 64-bit Y2038-safe Linux kernel timestamp (`struct __kernel_timespec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[repr(C)]
pub struct Timespec {
    /// Seconds.
    pub sec: i64,
    /// Nanoseconds (`0..1_000_000_000`).
    pub nsec: i64,
}

impl Timespec {
    /// Zero duration / epoch timestamp.
    pub const ZERO: Self = Self { sec: 0, nsec: 0 };

    /// Creates a [`Timespec`] from seconds and nanoseconds.
    #[inline(always)]
    pub const fn new(sec: i64, nsec: i64) -> Self {
        Self { sec, nsec }
    }

    /// Converts a [`Duration`] into a [`Timespec`].
    #[inline(always)]
    pub const fn from_duration(d: Duration) -> Self {
        Self {
            sec: d.as_secs() as i64,
            nsec: d.subsec_nanos() as i64,
        }
    }

    /// Converts a non-negative [`Timespec`] into a [`Duration`].
    #[inline(always)]
    pub const fn to_duration(self) -> Option<Duration> {
        if self.sec < 0 || self.nsec < 0 || self.nsec >= 1_000_000_000 {
            None
        } else {
            Some(Duration::new(self.sec as u64, self.nsec as u32))
        }
    }

    /// Converts into the raw kernel `abi::__kernel_timespec`.
    #[inline(always)]
    pub const fn to_raw(self) -> abi::__kernel_timespec {
        abi::__kernel_timespec {
            tv_sec: self.sec,
            tv_nsec: self.nsec,
        }
    }

    /// Constructs from a raw kernel `abi::__kernel_timespec`.
    #[inline(always)]
    pub const fn from_raw(raw: abi::__kernel_timespec) -> Self {
        Self {
            sec: raw.tv_sec,
            nsec: raw.tv_nsec,
        }
    }
}

/// Reads the current time from `clock`.
///
/// Uses Y2038-safe `clock_gettime` on 64-bit targets and `clock_gettime64` on 32-bit targets.
#[inline]
pub fn clock_gettime(clock: ClockId) -> Result<Timespec> {
    let mut ts = MaybeUninit::<abi::__kernel_timespec>::uninit();
    #[cfg(target_pointer_width = "64")]
    unsafe {
        sys::clock_gettime(clock.raw(), ts.as_mut_ptr())?;
    }
    #[cfg(target_pointer_width = "32")]
    unsafe {
        sys::clock_gettime64(clock.raw(), ts.as_mut_ptr())?;
    }
    Ok(Timespec::from_raw(unsafe { ts.assume_init() }))
}

/// Queries the resolution of `clock`.
#[inline]
pub fn clock_getres(clock: ClockId) -> Result<Timespec> {
    let mut ts = MaybeUninit::<abi::__kernel_timespec>::uninit();
    #[cfg(target_pointer_width = "64")]
    unsafe {
        sys::clock_getres(clock.raw(), ts.as_mut_ptr())?;
    }
    #[cfg(target_pointer_width = "32")]
    unsafe {
        sys::clock_getres_time64(clock.raw(), ts.as_mut_ptr())?;
    }
    Ok(Timespec::from_raw(unsafe { ts.assume_init() }))
}

/// Sleeps for `duration` using `CLOCK_MONOTONIC`, automatically resuming if interrupted by `EINTR`.
#[inline]
pub fn sleep(duration: Duration) -> Result<()> {
    let mut req = Timespec::from_duration(duration).to_raw();
    let mut rem = abi::__kernel_timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        #[cfg(target_pointer_width = "64")]
        let res = unsafe {
            sys::clock_nanosleep(ClockId::MONOTONIC.raw(), 0 as c_int, &req, &mut rem)
        };
        #[cfg(target_pointer_width = "32")]
        let res = unsafe {
            sys::clock_nanosleep_time64(ClockId::MONOTONIC.raw(), 0 as c_int, &req, &mut rem)
        };
        match res {
            Ok(_) => return Ok(()),
            Err(Errno::EINTR) => req = rem,
            Err(e) => return Err(e),
        }
    }
}
