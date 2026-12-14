//! Type-safe, `#![no_std]` Linux networking (`Socket`, typed `SockAddr`s, typed `SockOpt`s).
//!
//! Eliminates raw `bind<T>` / `accept<T>` / `getsockopt<T>` soundness traps by
//! sealing address types behind [`SockAddr`] and socket options behind [`SockOpt`].

use core::ffi::CStr;
use core::mem::{MaybeUninit, size_of};
use core::ptr;

use crate::bitflags::define_bitflags;
use crate::error::{Errno, Result};
use crate::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd, impl_fd_traits};
use crate::sys;
use crate::abi::{self, c_int, c_uint};

define_raw_type! {
    /// Address family (`AF_*`).
    pub struct Domain(c_int) {
        UNIX = abi::AF_UNIX,
        INET = abi::AF_INET,
        INET6 = abi::AF_INET6,
        NETLINK = abi::AF_NETLINK,
        PACKET = abi::AF_PACKET,
        VSOCK = abi::AF_VSOCK,
    }
}

define_raw_type! {
    /// Socket communication semantics (`SOCK_*`).
    pub struct SocketType(c_int) {
        STREAM = abi::SOCK_STREAM,
        DGRAM = abi::SOCK_DGRAM,
        RAW = abi::SOCK_RAW,
        RDM = abi::SOCK_RDM,
        SEQPACKET = abi::SOCK_SEQPACKET,
    }
}

define_bitflags! {
    /// Socket creation / `accept4` flags (`SOCK_NONBLOCK`, `SOCK_CLOEXEC`).
    pub struct SocketFlags: c_int {
        const NONBLOCK = abi::SOCK_NONBLOCK as c_int;
        const CLOEXEC = abi::SOCK_CLOEXEC as c_int;
    }
}

define_bitflags! {
    /// Send/receive message flags (`MSG_*`).
    pub struct MsgFlags: c_int {
        const OOB = abi::MSG_OOB as c_int;
        const PEEK = abi::MSG_PEEK as c_int;
        const DONTROUTE = abi::MSG_DONTROUTE as c_int;
        const TRUNC = abi::MSG_TRUNC as c_int;
        const DONTWAIT = abi::MSG_DONTWAIT as c_int;
        const EOR = abi::MSG_EOR as c_int;
        const WAITALL = abi::MSG_WAITALL as c_int;
        const NOSIGNAL = abi::MSG_NOSIGNAL as c_int;
        const MORE = abi::MSG_MORE as c_int;
        const CMSG_CLOEXEC = abi::MSG_CMSG_CLOEXEC as c_int;
    }
}

define_raw_type! {
    /// Socket protocol number (`IPPROTO_*` or `0` for default).
    #[derive(Default)]
    pub struct Protocol(c_int) {
        DEFAULT = 0,
        TCP = abi::IPPROTO_TCP,
        UDP = abi::IPPROTO_UDP,
        ICMP = abi::IPPROTO_ICMP,
        ICMPV6 = abi::IPPROTO_ICMPV6,
    }
}

/// Shutdown direction (`SHUT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum ShutdownHow {
    Read = abi::SHUT_RD as i32,
    Write = abi::SHUT_WR as i32,
    Both = abi::SHUT_RDWR as i32,
}

/// Trait implemented by sound, kernel-ABI socket addresses.
///
/// # Safety
/// Implementors must guarantee that `as_sockaddr_ptr()` points to at least
/// `sockaddr_len()` initialized bytes laid out according to Linux's `struct sockaddr_*` ABI.
pub unsafe trait SockAddr: Sized {
    /// Returns a pointer to the raw `struct sockaddr`.
    fn as_sockaddr_ptr(&self) -> *const abi::sockaddr;
    /// Returns the exact ABI byte length to pass to `bind`/`connect`/`sendto`.
    fn sockaddr_len(&self) -> abi::socklen_t;
    /// Decodes from a kernel-filled `sockaddr_storage` and returned length.
    fn from_storage(storage: &abi::__kernel_sockaddr_storage, len: abi::socklen_t) -> Option<Self>;
}

/// IPv4 socket address (`struct sockaddr_in`).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct SocketAddrV4(abi::sockaddr_in);

impl SocketAddrV4 {
    /// `127.0.0.1`
    pub const LOCALHOST: [u8; 4] = [127, 0, 0, 1];
    /// `0.0.0.0`
    pub const UNSPECIFIED: [u8; 4] = [0, 0, 0, 0];

    /// Constructs an IPv4 socket address from IPv4 octets and host-endian `port`.
    #[inline(always)]
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self(abi::sockaddr_in {
            sin_family: abi::AF_INET as abi::__kernel_sa_family_t,
            sin_port: port.to_be(),
            sin_addr: abi::in_addr {
                s_addr: u32::from_ne_bytes(ip),
            },
            __pad: [0; 8],
        })
    }

    /// Returns the IPv4 octets.
    #[inline(always)]
    pub const fn ip(&self) -> [u8; 4] {
        self.0.sin_addr.s_addr.to_ne_bytes()
    }

    /// Returns the port in host byte order.
    #[inline(always)]
    pub const fn port(&self) -> u16 {
        u16::from_be(self.0.sin_port)
    }
}

impl core::fmt::Debug for SocketAddrV4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d] = self.ip();
        write!(f, "{a}.{b}.{c}.{d}:{}", self.port())
    }
}

impl PartialEq for SocketAddrV4 {
    fn eq(&self, other: &Self) -> bool {
        self.ip() == other.ip() && self.port() == other.port()
    }
}
impl Eq for SocketAddrV4 {}

unsafe impl SockAddr for SocketAddrV4 {
    #[inline(always)]
    fn as_sockaddr_ptr(&self) -> *const abi::sockaddr {
        (&self.0 as *const abi::sockaddr_in).cast()
    }

    #[inline(always)]
    fn sockaddr_len(&self) -> abi::socklen_t {
        size_of::<abi::sockaddr_in>() as abi::socklen_t
    }

    fn from_storage(storage: &abi::__kernel_sockaddr_storage, len: abi::socklen_t) -> Option<Self> {
        if (len as usize) < size_of::<abi::sockaddr_in>() {
            return None;
        }
        // SAFETY: `len >= size_of::<sockaddr_in>()` and `storage` is aligned to `sockaddr_storage`.
        let raw = unsafe { ptr::read((storage as *const abi::__kernel_sockaddr_storage).cast::<abi::sockaddr_in>()) };
        if raw.sin_family as u32 != abi::AF_INET {
            return None;
        }
        Some(Self(raw))
    }
}

/// IPv6 socket address (`struct sockaddr_in6`).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct SocketAddrV6(abi::sockaddr_in6);

impl SocketAddrV6 {
    /// `::1`
    pub const LOCALHOST: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    /// `::`
    pub const UNSPECIFIED: [u8; 16] = [0; 16];

    /// Constructs an IPv6 socket address from 16 octets and host-endian `port`.
    #[inline(always)]
    pub const fn new(ip: [u8; 16], port: u16, flowinfo: u32, scope_id: u32) -> Self {
        Self(abi::sockaddr_in6 {
            sin6_family: abi::AF_INET6 as abi::__kernel_sa_family_t,
            sin6_port: port.to_be(),
            sin6_flowinfo: flowinfo.to_be(),
            sin6_addr: abi::in6_addr {
                in6_u: abi::in6_addr__bindgen_ty_1 { u6_addr8: ip },
            },
            sin6_scope_id: scope_id,
        })
    }

    /// Returns the 16 IPv6 octets.
    #[inline(always)]
    pub const fn ip(&self) -> [u8; 16] {
        // SAFETY: Reading `u6_addr8` bytes from `in6_addr` union is always valid.
        unsafe { self.0.sin6_addr.in6_u.u6_addr8 }
    }

    /// Returns the port in host byte order.
    #[inline(always)]
    pub const fn port(&self) -> u16 {
        u16::from_be(self.0.sin6_port)
    }
}

impl core::fmt::Debug for SocketAddrV6 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SocketAddrV6")
            .field("ip", &self.ip())
            .field("port", &self.port())
            .finish()
    }
}

impl PartialEq for SocketAddrV6 {
    fn eq(&self, other: &Self) -> bool {
        self.ip() == other.ip()
            && self.port() == other.port()
            && self.0.sin6_scope_id == other.0.sin6_scope_id
    }
}
impl Eq for SocketAddrV6 {}

unsafe impl SockAddr for SocketAddrV6 {
    #[inline(always)]
    fn as_sockaddr_ptr(&self) -> *const abi::sockaddr {
        (&self.0 as *const abi::sockaddr_in6).cast()
    }

    #[inline(always)]
    fn sockaddr_len(&self) -> abi::socklen_t {
        size_of::<abi::sockaddr_in6>() as abi::socklen_t
    }

    fn from_storage(storage: &abi::__kernel_sockaddr_storage, len: abi::socklen_t) -> Option<Self> {
        if (len as usize) < size_of::<abi::sockaddr_in6>() {
            return None;
        }
        let raw = unsafe { ptr::read((storage as *const abi::__kernel_sockaddr_storage).cast::<abi::sockaddr_in6>()) };
        if raw.sin6_family as u32 != abi::AF_INET6 {
            return None;
        }
        Some(Self(raw))
    }
}

/// Unix domain socket address (`struct sockaddr_un`), supporting both filesystem
/// paths and Linux abstract namespace names.
#[derive(Clone, Copy)]
pub struct SocketAddrUnix {
    raw: abi::sockaddr_un,
    len: abi::socklen_t,
}

impl SocketAddrUnix {
    /// Creates a filesystem-path Unix socket address (`sun_path`).
    pub fn from_pathname(path: &CStr) -> Result<Self> {
        let bytes = path.to_bytes_with_nul();
        if bytes.len() > 108 {
            return Err(Errno::ENAMETOOLONG);
        }
        let mut raw = abi::sockaddr_un {
            sun_family: abi::AF_UNIX as abi::__kernel_sa_family_t,
            sun_path: [0; 108],
        };
        for (dst, &src) in raw.sun_path.iter_mut().zip(bytes.iter()) {
            *dst = src as abi::c_char;
        }
        let len = (core::mem::offset_of!(abi::sockaddr_un, sun_path) + bytes.len()) as abi::socklen_t;
        Ok(Self { raw, len })
    }

    /// Creates a Linux abstract-namespace Unix socket address (leading `\0` byte).
    pub fn from_abstract(name: &[u8]) -> Result<Self> {
        if name.is_empty() || name.len() > 107 {
            return Err(Errno::EINVAL);
        }
        let mut raw = abi::sockaddr_un {
            sun_family: abi::AF_UNIX as abi::__kernel_sa_family_t,
            sun_path: [0; 108],
        };
        raw.sun_path[0] = 0;
        for (dst, &src) in raw.sun_path[1..].iter_mut().zip(name.iter()) {
            *dst = src as abi::c_char;
        }
        let len = (core::mem::offset_of!(abi::sockaddr_un, sun_path) + 1 + name.len()) as abi::socklen_t;
        Ok(Self { raw, len })
    }
}

impl core::fmt::Debug for SocketAddrUnix {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SocketAddrUnix")
            .field("len", &self.len)
            .finish()
    }
}

unsafe impl SockAddr for SocketAddrUnix {
    #[inline(always)]
    fn as_sockaddr_ptr(&self) -> *const abi::sockaddr {
        (&self.raw as *const abi::sockaddr_un).cast()
    }

    #[inline(always)]
    fn sockaddr_len(&self) -> abi::socklen_t {
        self.len
    }

    fn from_storage(storage: &abi::__kernel_sockaddr_storage, len: abi::socklen_t) -> Option<Self> {
        let min = core::mem::offset_of!(abi::sockaddr_un, sun_path);
        if (len as usize) < min || (len as usize) > size_of::<abi::sockaddr_un>() {
            return None;
        }
        let mut raw = abi::sockaddr_un {
            sun_family: 0,
            sun_path: [0; 108],
        };
        unsafe {
            ptr::copy_nonoverlapping(
                (storage as *const abi::__kernel_sockaddr_storage).cast::<u8>(),
                (&mut raw as *mut abi::sockaddr_un).cast::<u8>(),
                len as usize,
            );
        }
        if raw.sun_family as u32 != abi::AF_UNIX {
            return None;
        }
        Some(Self { raw, len })
    }
}

/// Type-safe socket option descriptor.
///
/// # Safety
/// `Raw` must match the exact kernel ABI type for `(LEVEL, NAME)`.
pub unsafe trait SockOpt {
    const LEVEL: c_int;
    const NAME: c_int;
    type Raw: Copy;
    type Value;

    fn into_raw(val: Self::Value) -> Self::Raw;
    fn from_raw(raw: Self::Raw) -> Self::Value;
}

macro_rules! define_sockopts {
    (
        @one $(#[$meta:meta])* $Name:ident : bool = ($level:expr, $opt:expr)
    ) => {
        $(#[$meta])*
        pub struct $Name;
        unsafe impl SockOpt for $Name {
            const LEVEL: c_int = $level as c_int;
            const NAME: c_int = $opt as c_int;
            type Raw = c_int;
            type Value = bool;
            #[inline(always)]
            fn into_raw(val: bool) -> c_int {
                if val { 1 } else { 0 }
            }
            #[inline(always)]
            fn from_raw(raw: c_int) -> bool {
                raw != 0
            }
        }
    };
    (
        @one $(#[$meta:meta])* $Name:ident : c_int = ($level:expr, $opt:expr)
    ) => {
        $(#[$meta])*
        pub struct $Name;
        unsafe impl SockOpt for $Name {
            const LEVEL: c_int = $level as c_int;
            const NAME: c_int = $opt as c_int;
            type Raw = c_int;
            type Value = c_int;
            #[inline(always)]
            fn into_raw(val: c_int) -> c_int {
                val
            }
            #[inline(always)]
            fn from_raw(raw: c_int) -> c_int {
                raw
            }
        }
    };
    (
        $(
            $(#[$meta:meta])*
            $Name:ident : $val_ty:ident = ($level:expr, $opt:expr);
        )*
    ) => {
        $(
            define_sockopts!(@one $(#[$meta])* $Name : $val_ty = ($level, $opt));
        )*
    };
}

/// Common type-safe Linux socket options.
pub mod opt {
    use super::*;

    define_sockopts! {
        /// `SO_REUSEADDR`
        ReuseAddr: bool = (abi::SOL_SOCKET, abi::SO_REUSEADDR);
        /// `SO_REUSEPORT`
        ReusePort: bool = (abi::SOL_SOCKET, abi::SO_REUSEPORT);
        /// `SO_KEEPALIVE`
        KeepAlive: bool = (abi::SOL_SOCKET, abi::SO_KEEPALIVE);
        /// `IPV6_V6ONLY`
        Ipv6V6Only: bool = (abi::IPPROTO_IPV6, abi::IPV6_V6ONLY);
        /// `TCP_NODELAY`
        TcpNoDelay: bool = (abi::IPPROTO_TCP, abi::TCP_NODELAY);
        /// `SO_SNDBUF`
        SendBufSize: c_int = (abi::SOL_SOCKET, abi::SO_SNDBUF);
        /// `SO_RCVBUF`
        RecvBufSize: c_int = (abi::SOL_SOCKET, abi::SO_RCVBUF);
        /// `SO_ERROR` (read-only error status)
        SocketError: c_int = (abi::SOL_SOCKET, abi::SO_ERROR);
    }
}

#[inline]
fn with_sockaddr_storage<A: SockAddr, R>(
    f: impl FnOnce(*mut abi::sockaddr, &mut c_int) -> Result<R>,
) -> Result<(R, A)> {
    let mut storage = MaybeUninit::<abi::__kernel_sockaddr_storage>::zeroed();
    let mut len = size_of::<abi::__kernel_sockaddr_storage>() as c_int;
    let res = f(storage.as_mut_ptr().cast(), &mut len)?;
    let storage = unsafe { storage.assume_init() };
    let addr = A::from_storage(&storage, len as abi::socklen_t).ok_or(Errno::EAFNOSUPPORT)?;
    Ok((res, addr))
}

/// Zero-cost RAII Linux socket (`#[repr(transparent)]` over [`OwnedFd`]).
#[derive(Debug)]
#[repr(transparent)]
pub struct Socket(OwnedFd);

impl Socket {
    /// Creates a new socket (`socket(2)`).
    #[inline]
    pub fn new(
        domain: Domain,
        kind: SocketType,
        flags: SocketFlags,
        protocol: Protocol,
    ) -> Result<Self> {
        let fd = unsafe {
            sys::socket(
                domain.raw(),
                kind.raw() | flags.bits(),
                protocol.raw(),
            )
        }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Creates a connected pair of unnamed sockets (`socketpair(2)`).
    #[inline]
    pub fn pair(
        domain: Domain,
        kind: SocketType,
        flags: SocketFlags,
        protocol: Protocol,
    ) -> Result<(Self, Self)> {
        let mut fds: [RawFd; 2] = [-1, -1];
        unsafe {
            sys::socketpair(
                domain.raw(),
                kind.raw() | flags.bits(),
                protocol.raw(),
                fds.as_mut_ptr(),
            )?;
        }
        Ok(unsafe {
            (
                Self(OwnedFd::from_raw_fd(fds[0])),
                Self(OwnedFd::from_raw_fd(fds[1])),
            )
        })
    }

    /// Wraps an existing [`OwnedFd`] as a [`Socket`].
    #[inline(always)]
    pub const fn from_owned_fd(fd: OwnedFd) -> Self {
        Self(fd)
    }

    /// Consumes this [`Socket`] and returns its inner [`OwnedFd`].
    #[inline(always)]
    pub fn into_owned_fd(self) -> OwnedFd {
        self.0
    }

    /// Binds this socket to a typed address (`bind(2)`).
    #[inline]
    pub fn bind<A: SockAddr>(&self, addr: &A) -> Result<()> {
        unsafe { sys::bind(self.as_raw_fd(), addr.as_sockaddr_ptr().cast_mut(), addr.sockaddr_len() as _) }
            .map(|_| ())
    }

    /// Marks this socket as listening for incoming connections (`listen(2)`).
    #[inline]
    pub fn listen(&self, backlog: c_int) -> Result<()> {
        unsafe { sys::listen(self.as_raw_fd(), backlog) }.map(|_| ())
    }

    /// Accepts a connection with atomic flags (`accept4(2)`), discarding peer address.
    #[inline]
    pub fn accept(&self, flags: SocketFlags) -> Result<Self> {
        let fd = unsafe {
            sys::accept4(
                self.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                flags.bits(),
            )
        }? as RawFd;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Accepts a connection with atomic flags and decodes the peer's typed address (`accept4(2)`).
    #[inline]
    pub fn accept_with_addr<A: SockAddr>(&self, flags: SocketFlags) -> Result<(Self, A)> {
        let (fd, addr) = with_sockaddr_storage(|ptr, len| {
            Ok(unsafe { sys::accept4(self.as_raw_fd(), ptr, len, flags.bits()) }? as RawFd)
        })?;
        Ok((Self(unsafe { OwnedFd::from_raw_fd(fd) }), addr))
    }

    /// Connects this socket to a remote typed address (`connect(2)`).
    #[inline]
    pub fn connect<A: SockAddr>(&self, addr: &A) -> Result<()> {
        unsafe {
            sys::connect(
                self.as_raw_fd(),
                addr.as_sockaddr_ptr().cast_mut(),
                addr.sockaddr_len() as _,
            )
        }
        .map(|_| ())
    }

    /// Sends bytes on a connected socket (`sendto(2)` with NULL destination).
    #[inline]
    pub fn send(&self, data: &[u8], flags: MsgFlags) -> Result<usize> {
        unsafe {
            sys::sendto(
                self.as_raw_fd(),
                data.as_ptr().cast_mut().cast(),
                data.len() as abi::size_t,
                flags.bits() as c_uint,
                ptr::null_mut(),
                0,
            )
        }
        .map(|n| n as usize)
    }

    /// Sends a datagram to a specific destination address (`sendto(2)`).
    #[inline]
    pub fn send_to<A: SockAddr>(&self, data: &[u8], flags: MsgFlags, addr: &A) -> Result<usize> {
        unsafe {
            sys::sendto(
                self.as_raw_fd(),
                data.as_ptr().cast_mut().cast(),
                data.len() as abi::size_t,
                flags.bits() as c_uint,
                addr.as_sockaddr_ptr().cast_mut(),
                addr.sockaddr_len() as _,
            )
        }
        .map(|n| n as usize)
    }

    /// Receives bytes from a connected socket (`recvfrom(2)` with NULL source).
    #[inline]
    pub fn recv(&self, buf: &mut [u8], flags: MsgFlags) -> Result<usize> {
        unsafe {
            sys::recvfrom(
                self.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len() as abi::size_t,
                flags.bits() as c_uint,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        }
        .map(|n| n as usize)
    }

    /// Receives a datagram and decodes the sender's typed address (`recvfrom(2)`).
    #[inline]
    pub fn recv_from<A: SockAddr>(&self, buf: &mut [u8], flags: MsgFlags) -> Result<(usize, A)> {
        with_sockaddr_storage(|ptr, len| {
            Ok(unsafe {
                sys::recvfrom(
                    self.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len() as abi::size_t,
                    flags.bits() as c_uint,
                    ptr,
                    len,
                )
            }? as usize)
        })
    }

    /// Shuts down part or all of a full-duplex connection (`shutdown(2)`).
    #[inline]
    pub fn shutdown(&self, how: ShutdownHow) -> Result<()> {
        unsafe { sys::shutdown(self.as_raw_fd(), how as c_int) }.map(|_| ())
    }

    /// Sets a type-safe socket option (`setsockopt(2)`).
    #[inline]
    pub fn set_option<O: SockOpt>(&self, value: O::Value) -> Result<()> {
        let raw = O::into_raw(value);
        unsafe {
            sys::setsockopt(
                self.as_raw_fd(),
                O::LEVEL,
                O::NAME,
                (&raw as *const O::Raw).cast_mut().cast(),
                size_of::<O::Raw>() as c_int,
            )
        }
        .map(|_| ())
    }

    /// Gets a type-safe socket option (`getsockopt(2)`), validating the returned length.
    #[inline]
    pub fn get_option<O: SockOpt>(&self) -> Result<O::Value> {
        let mut raw = MaybeUninit::<O::Raw>::uninit();
        let mut len = size_of::<O::Raw>() as c_int;
        unsafe {
            sys::getsockopt(
                self.as_raw_fd(),
                O::LEVEL,
                O::NAME,
                raw.as_mut_ptr().cast(),
                &mut len,
            )?;
        }
        if (len as usize) != size_of::<O::Raw>() {
            return Err(Errno::EINVAL);
        }
        Ok(O::from_raw(unsafe { raw.assume_init() }))
    }

    /// Queries the local address bound to this socket (`getsockname(2)`).
    #[inline]
    pub fn local_addr<A: SockAddr>(&self) -> Result<A> {
        let (_, addr) = with_sockaddr_storage(|ptr, len| {
            unsafe { sys::getsockname(self.as_raw_fd(), ptr, len) }.map(|_| ())
        })?;
        Ok(addr)
    }

    /// Queries the remote peer address of a connected socket (`getpeername(2)`).
    #[inline]
    pub fn peer_addr<A: SockAddr>(&self) -> Result<A> {
        let (_, addr) = with_sockaddr_storage(|ptr, len| {
            unsafe { sys::getpeername(self.as_raw_fd(), ptr, len) }.map(|_| ())
        })?;
        Ok(addr)
    }

    /// Borrows the underlying file descriptor without requiring `AsFd` in scope.
    #[inline(always)]
    pub const fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// Explicitly closes this socket and returns any kernel error.
    #[inline]
    pub fn close(self) -> Result<()> {
        self.0.close()
    }
}

impl_fd_traits!(Socket);
