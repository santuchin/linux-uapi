//! Kernel CSPRNG (`getrandom(2)`).

use crate::abi::{self, c_uint};
use crate::bitflags::define_bitflags;
use crate::error::Result;
use crate::sys;

define_bitflags! {
    /// Flags for [`getrandom`].
    pub struct GetRandomFlags: c_uint {
        /// Return `EAGAIN` instead of blocking if the entropy pool is not yet initialized.
        const NONBLOCK = abi::GRND_NONBLOCK;
        /// Use `/dev/random` source instead of the urandom pool.
        const RANDOM = abi::GRND_RANDOM;
        /// Return non-cryptographic random bytes if the pool is not yet initialized.
        const INSECURE = abi::GRND_INSECURE;
    }
}

/// Fills `buf` with random bytes directly from the Linux kernel CSPRNG (`getrandom(2)`).
///
/// Returns the number of bytes written to `buf`.
#[inline]
pub fn getrandom(buf: &mut [u8], flags: GetRandomFlags) -> Result<usize> {
    unsafe {
        sys::getrandom(
            buf.as_mut_ptr().cast(),
            buf.len() as abi::size_t,
            flags.bits(),
        )
    }
    .map(|n| n as usize)
}

/// Fills the entire `buf` with cryptographically secure random bytes, retrying on
/// `EINTR` and short reads.
#[inline]
pub fn fill_random(mut buf: &mut [u8]) -> Result<()> {
    while !buf.is_empty() {
        match getrandom(buf, GetRandomFlags::EMPTY) {
            Ok(n) => buf = &mut buf[n..],
            Err(crate::error::Errno::EINTR) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
