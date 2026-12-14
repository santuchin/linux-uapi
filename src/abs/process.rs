//! Process, thread, credential, signal, and system information syscalls.

use core::ffi::CStr;
use core::mem::MaybeUninit;
use core::ptr;

use crate::bitflags::define_bitflags;
use crate::error::Result;
use crate::fd::{AsFd, OwnedFd, RawFd};
use crate::sys;
use crate::abi::{self, c_int, c_uint};

define_raw_type! {
    /// Linux Process / Thread ID (`pid_t`).
    #[derive(PartialOrd, Ord)]
    pub struct Pid(abi::pid_t)
}

define_raw_type! {
    /// Linux User ID (`uid_t`).
    #[derive(PartialOrd, Ord)]
    pub struct Uid(abi::uid_t)
}

define_raw_type! {
    /// Linux Group ID (`gid_t`).
    #[derive(PartialOrd, Ord)]
    pub struct Gid(abi::gid_t)
}

define_raw_type! {
    /// Linux signal number (`SIG*`).
    pub struct Signal(c_int) {
        HUP = abi::SIGHUP,
        INT = abi::SIGINT,
        QUIT = abi::SIGQUIT,
        ILL = abi::SIGILL,
        TRAP = abi::SIGTRAP,
        ABRT = abi::SIGABRT,
        BUS = abi::SIGBUS,
        FPE = abi::SIGFPE,
        KILL = abi::SIGKILL,
        USR1 = abi::SIGUSR1,
        SEGV = abi::SIGSEGV,
        USR2 = abi::SIGUSR2,
        PIPE = abi::SIGPIPE,
        ALRM = abi::SIGALRM,
        TERM = abi::SIGTERM,
        CHLD = abi::SIGCHLD,
        CONT = abi::SIGCONT,
        STOP = abi::SIGSTOP,
        TSTP = abi::SIGTSTP,
    }
}

define_bitflags! {
    /// Options for [`wait4`] / [`waitpid`] (`W*`).
    pub struct WaitOptions: c_int {
        /// Return immediately if no child has exited (`WNOHANG`).
        const NOHANG = abi::WNOHANG as c_int;
        /// Also return if a child has stopped (`WUNTRACED`).
        const UNTRACED = abi::WUNTRACED as c_int;
        /// Also return if a stopped child has been resumed (`WCONTINUED`).
        const CONTINUED = abi::WCONTINUED as c_int;
    }
}

define_raw_type! {
    /// Decoded child wait status from `wait4(2)`.
    pub struct WaitStatus(c_int)
}

impl WaitStatus {

    /// Returns `Some(exit_code)` if the child terminated normally via `exit`/`exit_group`.
    #[inline(always)]
    pub const fn exit_code(self) -> Option<u8> {
        if (self.0 & 0x7f) == 0 {
            Some(((self.0 >> 8) & 0xff) as u8)
        } else {
            None
        }
    }

    /// Returns `Some(signal)` if the child was terminated by a signal.
    #[inline(always)]
    pub const fn terminating_signal(self) -> Option<Signal> {
        let sig = self.0 & 0x7f;
        if sig != 0 && sig != 0x7f {
            Some(Signal(sig))
        } else {
            None
        }
    }
}

/// Result of [`fork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkResult {
    /// Returned in the parent process with the child's [`Pid`].
    Parent(Pid),
    /// Returned in the newly created child process.
    Child,
}

/// Returns the calling process's PID (`getpid(2)` — infallible on Linux).
#[inline(always)]
pub fn getpid() -> Pid {
    Pid(sys::getpid())
}

/// Returns the parent process's PID (`getppid(2)` — infallible on Linux).
#[inline(always)]
pub fn getppid() -> Pid {
    Pid(sys::getppid())
}

/// Returns the calling thread's kernel TID (`gettid(2)` — infallible on Linux).
#[inline(always)]
pub fn gettid() -> Pid {
    Pid(sys::gettid())
}

macro_rules! uid32_getter {
    ($(#[$meta:meta])* fn $name:ident() -> $Wrapper:ident via ($sys32:ident, $sys:ident)) => {
        $(#[$meta])*
        #[inline(always)]
        pub fn $name() -> $Wrapper {
            #[cfg(any(target_arch = "x86", target_arch = "arm"))]
            let raw = sys::$sys32();
            #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
            let raw = sys::$sys();
            $Wrapper(raw)
        }
    };
}

uid32_getter!(
    /// Returns the real user ID (`getuid(2)` / `getuid32(2)`).
    fn getuid() -> Uid via (getuid32, getuid)
);
uid32_getter!(
    /// Returns the effective user ID (`geteuid(2)` / `geteuid32(2)`).
    fn geteuid() -> Uid via (geteuid32, geteuid)
);
uid32_getter!(
    /// Returns the real group ID (`getgid(2)` / `getgid32(2)`).
    fn getgid() -> Gid via (getgid32, getgid)
);
uid32_getter!(
    /// Returns the effective group ID (`getegid(2)` / `getegid32(2)`).
    fn getegid() -> Gid via (getegid32, getegid)
);

/// Terminates the calling **thread** immediately (`exit(2)`).
#[inline(always)]
pub fn exit_thread(code: i32) -> ! {
    sys::exit(code)
}

/// Terminates all threads in the calling **process** immediately (`exit_group(2)`).
#[inline(always)]
pub fn exit_group(code: i32) -> ! {
    sys::exit_group(code)
}

/// Yields the processor (`sched_yield(2)`).
#[inline(always)]
pub fn sched_yield() {
    let _ = sys::sched_yield();
}

/// Sends `signal` to `pid` (`kill(2)`).
#[inline]
pub fn kill(pid: Pid, signal: Signal) -> Result<()> {
    unsafe { sys::kill(pid.raw(), signal.raw()) }.map(|_| ())
}

/// Sends `signal` to a specific thread `tid` in thread group `tgid` (`tgkill(2)`).
#[inline]
pub fn tgkill(tgid: Pid, tid: Pid, signal: Signal) -> Result<()> {
    unsafe { sys::tgkill(tgid.raw(), tid.raw(), signal.raw()) }.map(|_| ())
}

/// Opens a file descriptor referring to process `pid` (`pidfd_open(2)`).
#[inline]
pub fn pidfd_open(pid: Pid, nonblock: bool) -> Result<OwnedFd> {
    let flags: c_uint = if nonblock { abi::PIDFD_NONBLOCK } else { 0 };
    let fd = unsafe { sys::pidfd_open(pid.raw(), flags) }? as RawFd;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Sends `signal` to the process referenced by `pidfd` (`pidfd_send_signal(2)`).
#[inline]
pub fn pidfd_send_signal<Fd: AsFd>(pidfd: Fd, signal: Signal) -> Result<()> {
    unsafe { sys::pidfd_send_signal(pidfd.as_fd().as_raw_fd(), signal.raw(), ptr::null_mut(), 0) }
        .map(|_| ())
}

/// Forks the current process using portable `clone(SIGCHLD, 0, ...)` (works on all
/// Linux architectures, including `aarch64` and `riscv64` which lack legacy `fork`).
///
/// # Safety
/// Calling `fork` in a multi-threaded program is hazardous: only async-signal-safe
/// operations (raw syscalls / `execve` / `exit_group`) may be performed in the child
/// without risking deadlocks on locks held by other threads at the time of fork.
#[inline]
pub unsafe fn fork() -> Result<ForkResult> {
    let sigchld = abi::SIGCHLD as abi::c_ulong;
    #[cfg(target_arch = "s390x")]
    let pid = unsafe {
        sys::clone(ptr::null_mut(), sigchld, ptr::null_mut(), ptr::null_mut(), 0)
    }? as abi::pid_t;

    #[cfg(target_arch = "x86_64")]
    let pid = unsafe {
        sys::clone(sigchld, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), 0)
    }? as abi::pid_t;

    #[cfg(not(any(target_arch = "x86_64", target_arch = "s390x")))]
    let pid = unsafe {
        sys::clone(sigchld, ptr::null_mut(), ptr::null_mut(), 0, ptr::null_mut())
    }? as abi::pid_t;

    if pid == 0 {
        Ok(ForkResult::Child)
    } else {
        Ok(ForkResult::Parent(Pid(pid)))
    }
}

/// Waits for a child process state change (`wait4(2)`).
///
/// Returns `Ok(None)` if `WaitOptions::NOHANG` was specified and no child changed state.
#[inline]
pub fn waitpid(pid: Option<Pid>, options: WaitOptions) -> Result<Option<(Pid, WaitStatus)>> {
    let target = pid.map_or(-1, Pid::raw);
    let mut status: c_int = 0;
    let res = unsafe { sys::wait4(target, &mut status, options.bits(), ptr::null_mut()) }?
        as abi::pid_t;
    if res == 0 {
        Ok(None)
    } else {
        Ok(Some((Pid(res), WaitStatus::from_raw(status))))
    }
}

/// Kernel identification strings returned by [`uname`].
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct UtsName(abi::new_utsname);

impl UtsName {
    #[inline]
    fn field_cstr(buf: &[abi::c_char; 65]) -> &CStr {
        // SAFETY: Kernel always NUL-terminates every field in `struct new_utsname`.
        unsafe { CStr::from_ptr(buf.as_ptr()) }
    }

    pub fn sysname(&self) -> &CStr {
        Self::field_cstr(&self.0.sysname)
    }
    pub fn nodename(&self) -> &CStr {
        Self::field_cstr(&self.0.nodename)
    }
    pub fn release(&self) -> &CStr {
        Self::field_cstr(&self.0.release)
    }
    pub fn version(&self) -> &CStr {
        Self::field_cstr(&self.0.version)
    }
    pub fn machine(&self) -> &CStr {
        Self::field_cstr(&self.0.machine)
    }
    pub fn domainname(&self) -> &CStr {
        Self::field_cstr(&self.0.domainname)
    }
}

impl core::fmt::Debug for UtsName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UtsName")
            .field("sysname", &self.sysname())
            .field("nodename", &self.nodename())
            .field("release", &self.release())
            .field("version", &self.version())
            .field("machine", &self.machine())
            .finish()
    }
}

/// Queries kernel and machine identification (`uname(2)`).
#[inline]
pub fn uname() -> Result<UtsName> {
    let mut uts = MaybeUninit::<abi::new_utsname>::uninit();
    unsafe { sys::uname(uts.as_mut_ptr())? };
    Ok(UtsName(unsafe { uts.assume_init() }))
}

/// Queries overall system memory/load statistics (`sysinfo(2)`).
#[inline]
pub fn sysinfo() -> Result<abi::sysinfo> {
    let mut info = MaybeUninit::<abi::sysinfo>::uninit();
    unsafe { sys::sysinfo(info.as_mut_ptr())? };
    Ok(unsafe { info.assume_init() })
}
