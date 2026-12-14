//! Layer 3: Safe, zero-cost, Rust-idiomatic abstractions over Linux system calls.

/// Defines a `#[repr(transparent)]` wrapper around a raw Linux kernel integer type
/// with `from_raw`/`raw` accessors and optional named `abi::*` constants.
macro_rules! define_raw_type {
    (
        $(#[$meta:meta])*
        $vis:vis struct $Name:ident($Repr:ty) $( {
            $(
                $(#[$cmeta:meta])*
                $CONST:ident = $val:expr
            ),* $(,)?
        } )?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(transparent)]
        $vis struct $Name($Repr);

        impl $Name {
            $(
                $(
                    $(#[$cmeta])*
                    pub const $CONST: Self = Self($val as $Repr);
                )*
            )?

            /// Wraps a raw kernel value.
            #[inline(always)]
            pub const fn from_raw(raw: $Repr) -> Self {
                Self(raw)
            }

            /// Returns the underlying raw kernel value.
            #[inline(always)]
            pub const fn raw(self) -> $Repr {
                self.0
            }
        }
    };
}

pub mod event;
pub mod fd;
pub mod fs;
pub mod io;
pub mod mem;
pub mod net;
pub mod process;
pub mod random;
pub mod time;
pub mod uring;
