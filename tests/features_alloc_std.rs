//! Integration tests for optional `alloc` and `std` feature flags.

#![cfg(target_os = "linux")]

#[cfg(all(feature = "abs", feature = "alloc"))]
#[test]
fn alloc_getcwd() {
    let cwd = linux_uapi::fs::getcwd_alloc().unwrap();
    assert!(!cwd.as_bytes().is_empty());
    assert_eq!(cwd.as_bytes()[0], b'/');
}

#[cfg(feature = "std")]
#[test]
fn std_errno_conversion() {
    let io_err: std::io::Error = linux_uapi::Errno::ENOENT.into();
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);
}

#[cfg(all(feature = "abs", feature = "std"))]
#[test]
fn std_error_and_io_interop() {
    use std::io::{Read, Write};

    let io_err: std::io::Error = linux_uapi::Errno::ENOENT.into();
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);

    let fd = linux_uapi::mem::memfd_create(c"std-interop", linux_uapi::mem::MemfdFlags::CLOEXEC)
        .unwrap();
    // Round-trip OwnedFd <-> std::os::fd::OwnedFd
    let std_fd: std::os::fd::OwnedFd = fd.into();
    let back_fd: linux_uapi::OwnedFd = std_fd.into();

    let mut file = linux_uapi::fs::File::from_owned_fd(back_fd);
    Write::write_all(&mut file, b"std trait ok").unwrap();
    file.seek(linux_uapi::fs::SeekFrom::Start(0)).unwrap();

    let mut buf = [0u8; 12];
    Read::read_exact(&mut file, &mut buf).unwrap();
    assert_eq!(&buf, b"std trait ok");
}
