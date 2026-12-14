//! Integration tests for Layer 3 networking (`net`), events (`event`), processes (`process`),
//! clocks (`time`), and CSPRNG (`random`).

#![cfg(all(target_os = "linux", feature = "abs"))]

use core::time::Duration;
use linux_uapi::event::{Epoll, EpollEvent, EpollFlags, EventFd, EventFdFlags, TimerFd, TimerFdFlags};
use linux_uapi::net::{
    Domain, MsgFlags, Protocol, ShutdownHow, Socket, SocketAddrUnix, SocketAddrV4, SocketAddrV6,
    SocketFlags, SocketType, opt,
};
use linux_uapi::{process, random, time};

#[test]
fn tcp_ipv4_loopback_and_sockopts() {
    let listener = Socket::new(
        Domain::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::TCP,
    )
    .unwrap();

    listener.set_option::<opt::ReuseAddr>(true).unwrap();
    assert_eq!(listener.get_option::<opt::ReuseAddr>().unwrap(), true);
    listener.set_option::<opt::ReusePort>(true).unwrap();
    assert_eq!(listener.get_option::<opt::ReusePort>().unwrap(), true);

    listener
        .bind(&SocketAddrV4::new(SocketAddrV4::LOCALHOST, 0))
        .unwrap();
    let bound: SocketAddrV4 = listener.local_addr().unwrap();
    assert_eq!(bound.ip(), SocketAddrV4::LOCALHOST);
    assert_ne!(bound.port(), 0);

    listener.listen(16).unwrap();

    let client = Socket::new(
        Domain::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::TCP,
    )
    .unwrap();
    client.set_option::<opt::TcpNoDelay>(true).unwrap();
    assert_eq!(client.get_option::<opt::TcpNoDelay>().unwrap(), true);
    client.connect(&bound).unwrap();

    let (server_conn, peer): (Socket, SocketAddrV4) =
        listener.accept_with_addr(SocketFlags::CLOEXEC).unwrap();
    assert_eq!(peer.ip(), SocketAddrV4::LOCALHOST);

    let msg = b"hello tcp ipv4";
    assert_eq!(client.send(msg, MsgFlags::NOSIGNAL).unwrap(), msg.len());

    let mut buf = [0u8; 32];
    let n = server_conn.recv(&mut buf, MsgFlags::EMPTY).unwrap();
    assert_eq!(&buf[..n], msg);

    server_conn.shutdown(ShutdownHow::Both).unwrap();
}

#[test]
fn tcp_ipv6_loopback_and_unix_abstract_socket() {
    // IPv6 loopback
    let s6 = Socket::new(
        Domain::INET6,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::TCP,
    )
    .unwrap();
    s6.set_option::<opt::Ipv6V6Only>(true).unwrap();
    assert_eq!(s6.get_option::<opt::Ipv6V6Only>().unwrap(), true);
    s6.bind(&SocketAddrV6::new(SocketAddrV6::LOCALHOST, 0, 0, 0))
        .unwrap();
    let bound6: SocketAddrV6 = s6.local_addr().unwrap();
    assert_eq!(bound6.ip(), SocketAddrV6::LOCALHOST);
    assert_ne!(bound6.port(), 0);

    // Unix abstract namespace socket
    let pid = process::getpid().raw();
    let abs_name = format!("linux-uapi-abstract-{pid}");
    let abs_addr = SocketAddrUnix::from_abstract(abs_name.as_bytes()).unwrap();

    let srv = Socket::new(
        Domain::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::DEFAULT,
    )
    .unwrap();
    srv.bind(&abs_addr).unwrap();
    srv.listen(4).unwrap();

    let cli = Socket::new(
        Domain::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::DEFAULT,
    )
    .unwrap();
    cli.connect(&abs_addr).unwrap();

    let accepted = srv.accept(SocketFlags::CLOEXEC).unwrap();
    cli.send(b"unix-ok", MsgFlags::EMPTY).unwrap();
    let mut buf = [0u8; 16];
    let n = accepted.recv(&mut buf, MsgFlags::EMPTY).unwrap();
    assert_eq!(&buf[..n], b"unix-ok");

    // Socket pair
    let (a, b) = Socket::pair(
        Domain::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Protocol::DEFAULT,
    )
    .unwrap();
    a.send(b"ping", MsgFlags::EMPTY).unwrap();
    let n = b.recv(&mut buf, MsgFlags::EMPTY).unwrap();
    assert_eq!(&buf[..n], b"ping");
}

#[test]
fn epoll_with_eventfd_and_timerfd() {
    let ep = Epoll::new().unwrap();
    let evfd = EventFd::new(0, EventFdFlags::NONBLOCK).unwrap();
    let tfd = TimerFd::new(time::ClockId::MONOTONIC, TimerFdFlags::NONBLOCK).unwrap();

    ep.add(&evfd, EpollEvent::new(EpollFlags::IN, 0x1111))
        .unwrap();
    ep.add(&tfd, EpollEvent::new(EpollFlags::IN, 0x2222))
        .unwrap();

    // Trigger eventfd immediately
    evfd.write(7).unwrap();
    let mut events = [EpollEvent::new(EpollFlags::EMPTY, 0); 4];
    let n = ep.wait(&mut events, 100).unwrap();
    assert_eq!(n, 1);
    assert_eq!(events[0].token(), 0x1111);
    assert!(events[0].flags().contains(EpollFlags::IN));
    assert_eq!(evfd.read().unwrap(), 7);

    // Arm timerfd for 15ms and wait via epoll
    tfd.set_relative(Duration::from_millis(15), Duration::ZERO)
        .unwrap();
    let n = ep.wait(&mut events, 1000).unwrap();
    assert_eq!(n, 1);
    assert_eq!(events[0].token(), 0x2222);
    assert!(tfd.read_expirations().unwrap() >= 1);
}

#[test]
fn process_time_and_random() {
    let pid = process::getpid();
    let tid = process::gettid();
    assert!(pid.raw() > 0);
    assert!(tid.raw() > 0);
    let _ppid = process::getppid();
    let _uid = process::getuid();
    let _euid = process::geteuid();
    let _gid = process::getgid();
    let _egid = process::getegid();

    let pidfd = process::pidfd_open(pid, true).unwrap();
    drop(pidfd);

    let uts = process::uname().unwrap();
    assert_eq!(uts.sysname(), c"Linux");

    let info = process::sysinfo().unwrap();
    assert!(info.totalram > 0);

    let t1 = time::clock_gettime(time::ClockId::MONOTONIC).unwrap();
    time::sleep(Duration::from_millis(5)).unwrap();
    let t2 = time::clock_gettime(time::ClockId::MONOTONIC).unwrap();
    assert!(t2 >= t1);

    let res = time::clock_getres(time::ClockId::MONOTONIC).unwrap();
    assert!(res.nsec > 0 || res.sec > 0);

    let mut rand_buf = [0u8; 32];
    random::fill_random(&mut rand_buf).unwrap();
    assert!(rand_buf.iter().any(|&b| b != 0));
}

#[test]
fn fork_exit_group_and_waitpid() {
    match unsafe { process::fork() }.unwrap() {
        process::ForkResult::Child => {
            // Child performs only raw async-signal-safe `exit_group` syscall.
            process::exit_group(42);
        }
        process::ForkResult::Parent(child_pid) => {
            let (waited_pid, status) =
                process::waitpid(Some(child_pid), process::WaitOptions::EMPTY)
                    .unwrap()
                    .expect("blocking waitpid returned child");
            assert_eq!(waited_pid, child_pid);
            assert_eq!(status.exit_code(), Some(42));
            assert_eq!(status.terminating_signal(), None);
        }
    }
}
