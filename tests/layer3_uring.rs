//! Integration tests for Layer 3 `io_uring` (`uring` module) against the real Linux kernel.

#![cfg(all(target_os = "linux", feature = "abs"))]

use linux_uapi::abi;
use linux_uapi::error::Errno;
use linux_uapi::fd::AsRawFd;
use linux_uapi::fs::File;
use linux_uapi::mem::{MemfdFlags, memfd_create};
use linux_uapi::uring::{IoUring, Sqe, SqeFlags};

#[test]
fn io_uring_nop_and_batch_submission() {
    let mut ring = IoUring::new(16).unwrap();
    assert!(ring.sq_capacity() >= 16);
    assert!(ring.cq_capacity() >= 16);

    // Safe one-shot NOP
    ring.nop().unwrap();

    // Batch 8 NOPs with distinct user_data tags
    for i in 1u64..=8 {
        ring.push_nop(0x1000 + i).unwrap();
    }
    assert_eq!(ring.sq_pending(), 8);

    let submitted = ring.submit_and_wait(8).unwrap();
    assert_eq!(submitted, 8);
    assert_eq!(ring.cq_ready(), 8);

    let mut seen = 0u32;
    while let Some(cqe) = ring.pop_cqe() {
        assert_eq!(cqe.result(), Ok(0));
        let tag = cqe.user_data();
        assert!((0x1001..=0x1008).contains(&tag));
        seen |= 1 << (tag - 0x1001);
    }
    assert_eq!(seen, 0xff);
    assert_eq!(ring.cq_ready(), 0);
}

#[test]
fn io_uring_scoped_write_read_and_linked_ops() {
    let mut ring = IoUring::new(16).unwrap();
    let file = File::from_owned_fd(memfd_create(c"uring-test", MemfdFlags::CLOEXEC).unwrap());

    // 100% safe scoped write & read
    let payload = b"hello from atomic zero-heap io_uring!";
    let written = ring.write(&file, payload, 0).unwrap();
    assert_eq!(written, payload.len());

    let mut read_buf = [0u8; 64];
    let read = ring.read(&file, &mut read_buf[..payload.len()], 0).unwrap();
    assert_eq!(read, payload.len());
    assert_eq!(&read_buf[..read], payload);

    // Linked SQE chain: write at offset 64 -> read back at offset 64 in a single io_uring_enter!
    let msg2 = b"linked-sqe-ok";
    let mut out2 = [0u8; 13];
    unsafe {
        ring.push(
            Sqe::write(file.as_raw_fd(), msg2.as_ptr(), msg2.len() as u32, 64)
                .user_data(1)
                .flags(SqeFlags::IO_LINK),
        )
        .unwrap();
        ring.push(
            Sqe::read(file.as_raw_fd(), out2.as_mut_ptr(), out2.len() as u32, 64).user_data(2),
        )
        .unwrap();
    }
    ring.submit_and_wait(2).unwrap();

    let c1 = ring.pop_cqe().expect("first CQE");
    let c2 = ring.pop_cqe().expect("second CQE");
    assert_eq!(c1.user_data(), 1);
    assert_eq!(c1.result(), Ok(msg2.len() as u32));
    assert_eq!(c2.user_data(), 2);
    assert_eq!(c2.result(), Ok(out2.len() as u32));
    assert_eq!(&out2, msg2);

    ring.fsync(&file, true).unwrap();
}

#[test]
fn io_uring_scoped_helpers_reject_non_idle_ring_and_preserve_cqes() {
    let mut bad_params = abi::io_uring_params::default();
    bad_params.flags = abi::IORING_SETUP_CQE32;
    assert_eq!(IoUring::with_params(8, bad_params).err(), Some(Errno::EINVAL));

    let mut ring = IoUring::new(16).unwrap();
    let file = File::from_owned_fd(memfd_create(c"uring-soundness", MemfdFlags::CLOEXEC).unwrap());
    let mut buf = [0u8; 16];

    // Push a NOP and leave it locally pending in SQ.
    ring.push_nop(0xDEAD).unwrap();
    assert_eq!(ring.sq_pending(), 1);
    assert_eq!(ring.in_flight(), 1);
    assert_eq!(ring.read(&file, &mut buf, 0), Err(Errno::EBUSY));
    assert_eq!(ring.write(&file, b"abc", 0), Err(Errno::EBUSY));
    assert_eq!(ring.nop(), Err(Errno::EBUSY));
    assert_eq!(ring.fsync(&file, false), Err(Errno::EBUSY));
    assert_eq!(ring.sq_pending(), 1);

    // Submit and wait, leaving the CQE un-reaped in CQ.
    ring.submit_and_wait(1).unwrap();
    assert_eq!(ring.cq_ready(), 1);
    assert_eq!(ring.read(&file, &mut buf, 0), Err(Errno::EBUSY));
    assert_eq!(ring.write(&file, b"abc", 0), Err(Errno::EBUSY));
    assert_eq!(ring.nop(), Err(Errno::EBUSY));
    assert_eq!(ring.fsync(&file, false), Err(Errno::EBUSY));
    assert_eq!(ring.cq_ready(), 1);

    // Reap the unrelated CQE — it must still be intact.
    let cqe = ring.pop_cqe().expect("unrelated CQE preserved");
    assert_eq!(cqe.user_data(), 0xDEAD);
    assert_eq!(cqe.result(), Ok(0));
    assert_eq!(ring.in_flight(), 0);

    // Now that the ring is idle, scoped synchronous helpers succeed.
    assert_eq!(ring.write(&file, b"ok-after-drain", 0), Ok(14));
    assert_eq!(ring.read(&file, &mut buf[..14], 0), Ok(14));
    assert_eq!(&buf[..14], b"ok-after-drain");
}
