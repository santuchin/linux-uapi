//! HTTP/1.1 server powered directly by `linux-uapi` and `io_uring`.
//!
//! Zero external runtime dependencies (no `tokio`, no `libc`, no `hyper`).
//!
//! Usage:
//!   cargo run --example http_uring -- 8080
//!   cargo run --example http_uring --release -- 0

use std::io::Write;
use std::ptr;

use linux_uapi::net::{
    Domain, MsgFlags, Protocol, Socket, SocketAddrV4, SocketFlags, SocketType, opt,
};
use linux_uapi::uring::{IoUring, Sqe};
use linux_uapi::{AsRawFd, Errno, RawFd, process};

const MAX_CONNS: usize = 128;
const BUF_SIZE: usize = 4096;

const TAG_ACCEPT: u64 = u64::MAX;
const TAG_DROP_FD: u64 = u64::MAX - 1;

const OP_RECV: u64 = 1;
const OP_SEND: u64 = 2;
const OP_CLOSE: u64 = 3;

#[inline]
const fn encode_tag(op: u64, slot: usize) -> u64 {
    (op << 32) | (slot as u64)
}

#[inline]
const fn decode_tag(tag: u64) -> (u64, usize) {
    (tag >> 32, (tag & 0xffff_ffff) as usize)
}

struct Conn {
    fd: Option<RawFd>,
    read_buf: Box<[u8; BUF_SIZE]>,
    read_len: usize,
    write_buf: Box<[u8; BUF_SIZE]>,
    write_len: usize,
    write_off: usize,
    keep_alive: bool,
}

impl Conn {
    fn new() -> Self {
        Self {
            fd: None,
            read_buf: Box::new([0u8; BUF_SIZE]),
            read_len: 0,
            write_buf: Box::new([0u8; BUF_SIZE]),
            write_len: 0,
            write_off: 0,
            keep_alive: false,
        }
    }
}

#[inline]
fn push_sqe(ring: &mut IoUring, sqe: Sqe) -> linux_uapi::Result<()> {
    if unsafe { ring.push(sqe.clone()) }.is_err() {
        ring.submit()?;
        unsafe { ring.push(sqe) }.map_err(|_| Errno::EBUSY)?;
    }
    Ok(())
}

fn arm_accept(ring: &mut IoUring, listener_fd: RawFd) -> linux_uapi::Result<()> {
    let sqe = Sqe::accept(
        listener_fd,
        ptr::null_mut(),
        ptr::null_mut(),
        SocketFlags::CLOEXEC.bits(),
    )
    .user_data(TAG_ACCEPT);
    push_sqe(ring, sqe)
}

fn arm_recv(ring: &mut IoUring, slot_idx: usize, conn: &mut Conn) -> linux_uapi::Result<()> {
    let fd = conn.fd.expect("recv on closed slot");
    let remaining = BUF_SIZE - conn.read_len;
    let ptr = unsafe { conn.read_buf.as_mut_ptr().add(conn.read_len) };
    let sqe = Sqe::recv(fd, ptr, remaining as u32, 0).user_data(encode_tag(OP_RECV, slot_idx));
    push_sqe(ring, sqe)
}

fn arm_send(ring: &mut IoUring, slot_idx: usize, conn: &Conn) -> linux_uapi::Result<()> {
    let fd = conn.fd.expect("send on closed slot");
    let remaining = conn.write_len - conn.write_off;
    let ptr = unsafe { conn.write_buf.as_ptr().add(conn.write_off) };
    let sqe = Sqe::send(fd, ptr, remaining as u32, MsgFlags::NOSIGNAL.bits())
        .user_data(encode_tag(OP_SEND, slot_idx));
    push_sqe(ring, sqe)
}

fn arm_close(ring: &mut IoUring, slot_idx: usize, conn: &Conn) -> linux_uapi::Result<()> {
    let fd = conn.fd.expect("close on empty slot");
    let sqe = Sqe::close(fd).user_data(encode_tag(OP_CLOSE, slot_idx));
    push_sqe(ring, sqe)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn write_response(
    conn: &mut Conn,
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) {
    conn.keep_alive = keep_alive;
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\nServer: linux-uapi/io_uring\r\n\r\n",
        body.len()
    );
    let hbytes = header.as_bytes();
    let total = hbytes.len() + body.len();
    assert!(total <= BUF_SIZE, "response exceeds write buffer");
    conn.write_buf[..hbytes.len()].copy_from_slice(hbytes);
    conn.write_buf[hbytes.len()..total].copy_from_slice(body);
    conn.write_len = total;
    conn.write_off = 0;
}

fn handle_http_request(conn: &mut Conn, header_end: usize, pid: i32, release: &str) {
    let raw = &conn.read_buf[..header_end];
    let Ok(text) = core::str::from_utf8(raw) else {
        write_response(conn, "400 Bad Request", "text/plain", b"Bad Request\n", false);
        return;
    };

    let mut lines = text.split("\r\n");
    let Some(req_line) = lines.next() else {
        write_response(conn, "400 Bad Request", "text/plain", b"Bad Request\n", false);
        return;
    };

    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        write_response(conn, "400 Bad Request", "text/plain", b"Bad Request\n", false);
        return;
    };
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        write_response(conn, "400 Bad Request", "text/plain", b"Bad Request\n", false);
        return;
    }

    let mut keep_alive = version == "HTTP/1.1";
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("connection") {
                let v = val.trim();
                if v.eq_ignore_ascii_case("close") {
                    keep_alive = false;
                } else if v.eq_ignore_ascii_case("keep-alive") {
                    keep_alive = true;
                }
            }
        }
    }

    if method != "GET" {
        write_response(
            conn,
            "405 Method Not Allowed",
            "text/plain",
            b"Method Not Allowed\n",
            keep_alive,
        );
        return;
    }

    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/" => {
            let body = format!(
                "<!doctype html><html><body><h1>linux-uapi + io_uring</h1>\
                 <p>PID: {pid} | Kernel: {release}</p></body></html>"
            );
            write_response(
                conn,
                "200 OK",
                "text/html; charset=utf-8",
                body.as_bytes(),
                keep_alive,
            );
        }
        "/health" => {
            write_response(
                conn,
                "200 OK",
                "application/json",
                br#"{"status":"ok","engine":"linux-uapi/io_uring"}"#,
                keep_alive,
            );
        }
        _ => {
            write_response(conn, "404 Not Found", "text/plain", b"Not Found\n", keep_alive);
        }
    }
}

fn main() -> linux_uapi::Result<()> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);

    let pid = process::getpid().raw();
    let uts = process::uname()?;
    let release = uts.release().to_str().unwrap_or("unknown").to_owned();

    let listener = Socket::new(
        Domain::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Protocol::TCP,
    )?;
    listener.set_option::<opt::ReuseAddr>(true)?;
    listener.set_option::<opt::ReusePort>(true)?;
    listener.bind(&SocketAddrV4::new(SocketAddrV4::LOCALHOST, port))?;
    listener.listen(512)?;

    let bound: SocketAddrV4 = listener.local_addr()?;
    println!("LISTENING 127.0.0.1:{}", bound.port());
    let _ = std::io::stdout().flush();

    let listener_fd = listener.as_raw_fd();
    let mut ring = IoUring::new(256)?;
    let mut conns: Vec<Conn> = (0..MAX_CONNS).map(|_| Conn::new()).collect();

    arm_accept(&mut ring, listener_fd)?;

    loop {
        match ring.submit_and_wait(1) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e),
        }

        while let Some(cqe) = ring.pop_cqe() {
            let tag = cqe.user_data();

            if tag == TAG_DROP_FD {
                continue;
            }

            if tag == TAG_ACCEPT {
                arm_accept(&mut ring, listener_fd)?;
                if let Ok(client_fd) = cqe.result() {
                    let fd = client_fd as RawFd;
                    if let Some((slot_idx, conn)) =
                        conns.iter_mut().enumerate().find(|(_, c)| c.fd.is_none())
                    {
                        conn.fd = Some(fd);
                        conn.read_len = 0;
                        conn.write_len = 0;
                        conn.write_off = 0;
                        conn.keep_alive = false;
                        arm_recv(&mut ring, slot_idx, conn)?;
                    } else {
                        push_sqe(&mut ring, Sqe::close(fd).user_data(TAG_DROP_FD))?;
                    }
                }
                continue;
            }

            let (op, slot_idx) = decode_tag(tag);
            let conn = &mut conns[slot_idx];

            match op {
                OP_RECV => match cqe.result() {
                    Ok(0) | Err(_) => {
                        arm_close(&mut ring, slot_idx, conn)?;
                    }
                    Ok(n) => {
                        conn.read_len += n as usize;
                        if let Some(hdr_end) = find_header_end(&conn.read_buf[..conn.read_len]) {
                            handle_http_request(conn, hdr_end, pid, &release);
                            arm_send(&mut ring, slot_idx, conn)?;
                        } else if conn.read_len >= BUF_SIZE {
                            write_response(
                                conn,
                                "431 Request Header Fields Too Large",
                                "text/plain",
                                b"Header Too Large\n",
                                false,
                            );
                            arm_send(&mut ring, slot_idx, conn)?;
                        } else {
                            arm_recv(&mut ring, slot_idx, conn)?;
                        }
                    }
                },
                OP_SEND => match cqe.result() {
                    Ok(0) | Err(_) => {
                        arm_close(&mut ring, slot_idx, conn)?;
                    }
                    Ok(n) => {
                        conn.write_off += n as usize;
                        if conn.write_off < conn.write_len {
                            arm_send(&mut ring, slot_idx, conn)?;
                        } else if conn.keep_alive {
                            conn.read_len = 0;
                            arm_recv(&mut ring, slot_idx, conn)?;
                        } else {
                            arm_close(&mut ring, slot_idx, conn)?;
                        }
                    }
                },
                OP_CLOSE => {
                    conn.fd = None;
                    conn.read_len = 0;
                    conn.write_len = 0;
                    conn.write_off = 0;
                }
                _ => {}
            }
        }
    }
}
