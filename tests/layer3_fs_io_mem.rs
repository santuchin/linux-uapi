//! Integration tests for Layer 3 filesystem (`fs`), I/O (`io`), and memory (`mem`) APIs.

#![cfg(all(target_os = "linux", feature = "abs"))]

use core::ffi::CStr;
use linux_uapi::error::Errno;
use linux_uapi::fd::AtFd;
use linux_uapi::fs::{
    self, AtFlags, File, Mode, OpenFlags, OpenHow, RenameFlags, ResolveFlags, SeekFrom, StatxMask,
};
use linux_uapi::io::{self, IoSlice, IoSliceMut, SpliceFlags};
use linux_uapi::mem::{MadviseAdvice, MapFlags, MemfdFlags, MemoryMap, ProtFlags};
use linux_uapi::process;

#[test]
fn memfd_file_io_seek_vectored_and_statx() {
    let fd = linux_uapi::mem::memfd_create(c"uapi-test", MemfdFlags::CLOEXEC).unwrap();
    let file = File::from_owned_fd(fd);

    // Vectored write
    let bufs = [IoSlice::new(b"hello "), IoSlice::new(b"linux-uapi!")];
    let n = file.write_vectored(&bufs).unwrap();
    assert_eq!(n, 17);

    // Seek + read_exact
    assert_eq!(file.seek(SeekFrom::Start(0)).unwrap(), 0);
    let mut out = [0u8; 17];
    file.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"hello linux-uapi!");

    // pwrite + pread at offset without moving cursor
    assert_eq!(file.write_at(b"RUST!", 6).unwrap(), 5);
    let mut part = [0u8; 5];
    assert_eq!(file.read_at(&mut part, 6).unwrap(), 5);
    assert_eq!(&part, b"RUST!");

    // Vectored read
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut a = [0u8; 6];
    let mut b = [0u8; 11];
    let mut rbufs = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)];
    assert_eq!(file.read_vectored(&mut rbufs).unwrap(), 17);
    assert_eq!(&a, b"hello ");
    assert_eq!(&b, b"RUST!-uapi!");

    // statx metadata
    let meta = file.metadata().unwrap();
    assert_eq!(meta.stx_size, 17);

    // truncate
    file.set_len(5).unwrap();
    assert_eq!(file.metadata().unwrap().stx_size, 5);
}

#[test]
fn openat2_confinement_and_directory_ops() {
    let pid = process::getpid().raw();
    let dir_name = std::ffi::CString::new(format!("/tmp/linux-uapi-test-{pid}")).unwrap();
    let _ = fs::unlink_at(AtFd::CWD, &dir_name, AtFlags::REMOVEDIR);
    fs::mkdir_at(AtFd::CWD, &dir_name, Mode::DEFAULT_DIR).unwrap();

    let dir = File::open(&dir_name, OpenFlags::RDONLY | OpenFlags::DIRECTORY, Mode::EMPTY).unwrap();

    // Create file inside dir via `openat2` with RESOLVE_BENEATH
    let how_create = OpenHow::new(OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::CLOEXEC)
        .mode(Mode::DEFAULT_FILE)
        .resolve(ResolveFlags::BENEATH);
    let f = File::open_at2(AtFd::from_fd(dir.as_fd()), c"hello.txt", &how_create).unwrap();
    f.write_all(b"confined!").unwrap();
    f.sync_data().unwrap();
    f.close().unwrap();

    // Attempting to escape dir via `../` with RESOLVE_BENEATH MUST fail with EXDEV!
    let how_escape = OpenHow::new(OpenFlags::RDONLY | OpenFlags::CLOEXEC)
        .resolve(ResolveFlags::BENEATH);
    let escape_err =
        File::open_at2(AtFd::from_fd(dir.as_fd()), c"../etc/hostname", &how_escape).unwrap_err();
    assert_eq!(escape_err, Errno::EXDEV);

    // Symlink + readlinkat
    fs::symlink_at(c"hello.txt", AtFd::from_fd(dir.as_fd()), c"link.txt").unwrap();
    let mut link_buf = [0u8; 64];
    let target = fs::readlink_at(AtFd::from_fd(dir.as_fd()), c"link.txt", &mut link_buf).unwrap();
    assert_eq!(target, b"hello.txt");

    // Rename with RENAME_NOREPLACE
    fs::rename_at2(
        AtFd::from_fd(dir.as_fd()),
        c"hello.txt",
        AtFd::from_fd(dir.as_fd()),
        c"renamed.txt",
        RenameFlags::NOREPLACE,
    )
    .unwrap();

    let stx = fs::statx(
        AtFd::from_fd(dir.as_fd()),
        c"renamed.txt",
        AtFlags::EMPTY,
        StatxMask::SIZE,
    )
    .unwrap();
    assert_eq!(stx.stx_size, 9);

    // Cleanup
    fs::unlink_at(AtFd::from_fd(dir.as_fd()), c"link.txt", AtFlags::EMPTY).unwrap();
    fs::unlink_at(AtFd::from_fd(dir.as_fd()), c"renamed.txt", AtFlags::EMPTY).unwrap();
    drop(dir);
    fs::unlink_at(AtFd::CWD, &dir_name, AtFlags::REMOVEDIR).unwrap();

    // getcwd
    let mut cwd_buf = [0u8; 4096];
    let cwd: &CStr = fs::getcwd(&mut cwd_buf).unwrap();
    assert!(!cwd.to_bytes().is_empty());
    assert_eq!(cwd.to_bytes()[0], b'/');
}

#[test]
fn pipe_splice_and_copy_file_range() {
    let (pr, pw) = io::pipe().unwrap();
    let src = File::from_owned_fd(linux_uapi::mem::memfd_create(c"src", MemfdFlags::CLOEXEC).unwrap());
    let dst = File::from_owned_fd(linux_uapi::mem::memfd_create(c"dst", MemfdFlags::CLOEXEC).unwrap());

    let data = b"zero-copy kernel splice & copy_file_range!";
    src.write_all(data).unwrap();

    // splice: src (offset 0) -> pipe write end
    let mut off_in = 0u64;
    let spliced = io::splice(&src, Some(&mut off_in), &pw, None, data.len(), SpliceFlags::EMPTY).unwrap();
    assert_eq!(spliced, data.len());
    assert_eq!(off_in, data.len() as u64);

    let mut read_buf = [0u8; 64];
    let n = io::read(&pr, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], data);

    // copy_file_range: src -> dst
    let mut cfr_in = 0u64;
    let mut cfr_out = 0u64;
    let copied = io::copy_file_range(&src, Some(&mut cfr_in), &dst, Some(&mut cfr_out), data.len()).unwrap();
    assert_eq!(copied, data.len());

    let mut verify = [0u8; 64];
    let r = dst.read_at(&mut verify[..data.len()], 0).unwrap();
    assert_eq!(&verify[..r], data);
}

#[test]
fn anonymous_and_file_memory_maps() {
    let mut anon = MemoryMap::anonymous(8192).unwrap();
    assert_eq!(anon.len(), 8192);
    unsafe {
        let slice = anon.as_mut_slice();
        assert!(slice.iter().all(|&b| b == 0));
        slice[0] = 0xAB;
        slice[8191] = 0xCD;
        assert_eq!(anon.as_slice()[0], 0xAB);
        assert_eq!(anon.as_slice()[8191], 0xCD);
        anon.advise(MadviseAdvice::Sequential).unwrap();
        anon.protect(ProtFlags::READ).unwrap();
        assert_eq!(anon.as_slice()[0], 0xAB);
    }

    // File-backed mapping via memfd
    let fd = linux_uapi::mem::memfd_create(c"mmap-fd", MemfdFlags::CLOEXEC).unwrap();
    let file = File::from_owned_fd(fd);
    file.set_len(4096).unwrap();
    file.write_at(b"MMAP_OK", 0).unwrap();

    let map = unsafe {
        MemoryMap::map_file(
            &file,
            0,
            4096,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::SHARED,
        )
        .unwrap()
    };
    unsafe {
        assert_eq!(&map.as_slice()[..7], b"MMAP_OK");
    }
}
