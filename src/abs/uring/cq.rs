//! Completion Queue Entry ([`Cqe`]) decoding for `io_uring`.

use crate::error::{Errno, Result};
use crate::abi;

/// A completed `io_uring` operation reaped from the Completion Queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

impl Cqe {
    #[inline(always)]
    pub(crate) const fn from_raw(raw: &abi::io_uring_cqe) -> Self {
        Self {
            user_data: raw.user_data,
            res: raw.res,
            flags: raw.flags,
        }
    }

    /// Returns the opaque `user_data` tag submitted in the matching [`Sqe`](super::Sqe).
    #[inline(always)]
    pub const fn user_data(self) -> u64 {
        self.user_data
    }

    /// Returns the raw signed kernel result (`>= 0` on success, `-errno` on failure).
    #[inline(always)]
    pub const fn raw_result(self) -> i32 {
        self.res
    }

    /// Decodes the kernel result into `Result<u32, Errno>`.
    #[inline(always)]
    pub const fn result(self) -> Result<u32> {
        if let Some(err) = Errno::from_neg_i32(self.res) {
            Err(err)
        } else {
            Ok(self.res as u32)
        }
    }

    /// Returns raw CQE flags (`IORING_CQE_F_*`).
    #[inline(always)]
    pub const fn flags(self) -> u32 {
        self.flags
    }

    /// Returns `true` if `IORING_CQE_F_MORE` is set (multishot operation will post more CQEs).
    #[inline(always)]
    pub const fn has_more(self) -> bool {
        (self.flags & abi::IORING_CQE_F_MORE) != 0
    }
}
