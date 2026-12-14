//! Integration tests for Layer 0 (`raw`, `error`, `arch`) and Layer 2 (`sys`).

#![cfg(target_os = "linux")]

use core::mem::size_of;
use linux_uapi::error::{Errno, RawResult};
use linux_uapi::raw::{nr, syscall};
#[cfg(feature = "sys")]
use linux_uapi::sys;

#[test]
fn errno_size_and_niche_optimization() {
    assert_eq!(size_of::<Errno>(), 2);
    assert_eq!(size_of::<Option<Errno>>(), 2);
    assert_eq!(size_of::<RawResult>(), size_of::<usize>());
}

#[test]
fn raw_result_kernel_error_boundaries() {
    assert_eq!(RawResult::from_raw(0).as_usize(), Ok(0));
    assert_eq!(RawResult::from_raw(42).as_usize(), Ok(42));
    // -1 => EPERM (1)
    assert_eq!(RawResult::from_raw((-1isize) as usize).as_usize(), Err(Errno::EPERM));
    // -9 => EBADF (9)
    assert_eq!(RawResult::from_raw((-9isize) as usize).as_usize(), Err(Errno::EBADF));
    // -4095 => max kernel errno (4095)
    assert_eq!(
        RawResult::from_raw((-4095isize) as usize).as_usize(),
        Err(Errno::from_raw(4095).unwrap())
    );
    // -4096 => valid high-half pointer (NOT an error!)
    let hi_ptr = (-4096isize) as usize;
    assert_eq!(RawResult::from_raw(hi_ptr).as_usize(), Ok(hi_ptr));
    assert_eq!(RawResult::from_raw(hi_ptr).as_ptr::<u8>(), Ok(hi_ptr as *mut u8));
}

#[test]
fn layer0_raw_syscall_getpid_and_error() {
    assert!(nr::COUNT > 300);
    let pid = unsafe { syscall!(nr::getpid) }.as_usize().unwrap();
    assert!(pid > 0);
    assert_eq!(nr::name(nr::getpid), Some("getpid"));
    assert_eq!(nr::name(nr::write), Some("write"));

    // Closing an invalid fd must return EBADF
    let err = unsafe { syscall!(nr::close, -1isize) }.as_unit().unwrap_err();
    assert_eq!(err, Errno::EBADF);
    assert_eq!(err.name(), "EBADF");
}

#[test]
fn abi_unified_type_sources() {
    use core::mem::size_of;
    use linux_uapi::abi;

    let _p: abi::Pointer<abi::c_void> = core::ptr::null();
    let _mp: abi::MutablePointer<abi::c_char> = core::ptr::null_mut();
    assert_eq!(size_of::<abi::primitives::c_long>(), size_of::<usize>());
    assert_eq!(size_of::<abi::size_t>(), size_of::<usize>());
    assert!(size_of::<abi::kernel::stat>() > 0);
    assert!(abi::LINUX_VERSION.starts_with('v'));
}

#[cfg(feature = "sys")]
#[test]
fn layer2_safe_pure_syscalls_and_pipe_read_write_close() {
    // Pure syscalls in Layer 2 require NO `unsafe` block!
    let pid = sys::getpid();
    let tid = sys::gettid();
    assert!(pid > 0);
    assert!(tid > 0);
    assert!(sys::getppid() >= 0);
    sys::sched_yield().unwrap();

    let mut fds = [-1i32; 2];
    unsafe { sys::pipe2(fds.as_mut_ptr(), linux_uapi::abi::O_CLOEXEC as _) }.unwrap();

    let payload = b"linux-uapi layer 2 direct syscall!";
    let written = unsafe {
        sys::write(
            fds[1] as _,
            payload.as_ptr().cast(),
            payload.len() as linux_uapi::abi::size_t,
        )
    }
    .unwrap();
    assert_eq!(written as usize, payload.len());

    let mut buf = [0u8; 64];
    let read = unsafe {
        sys::read(
            fds[0] as _,
            buf.as_mut_ptr().cast(),
            buf.len() as linux_uapi::abi::size_t,
        )
    }
    .unwrap();
    assert_eq!(read as usize, payload.len());
    assert_eq!(&buf[..read as usize], payload);

    unsafe { sys::close(fds[0] as _) }.unwrap();
    unsafe { sys::close(fds[1] as _) }.unwrap();
}
