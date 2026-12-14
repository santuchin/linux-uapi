//! Zero-cost, `const`-friendly bitflags with zero external dependencies.

/// Defines a `#[repr(transparent)]` bitflags struct with `const` operations,
/// bitwise operator implementations, and readable `Debug` output.
#[macro_export]
macro_rules! define_bitflags {
    (
        $(#[$meta:meta])*
        $vis:vis struct $Name:ident : $Repr:ty {
            $(
                $(#[$flag_meta:meta])*
                const $FLAG:ident = $value:expr;
            )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        #[repr(transparent)]
        $vis struct $Name($Repr);

        #[allow(dead_code)]
        impl $Name {
            /// Empty flag set (all bits cleared).
            pub const EMPTY: Self = Self(0);

            $(
                $(#[$flag_meta])*
                pub const $FLAG: Self = Self($value as $Repr);
            )*

            /// Creates flags from raw bits, preserving unknown bits for forward
            /// compatibility with newer Linux kernels.
            #[inline(always)]
            pub const fn from_bits_retain(bits: $Repr) -> Self {
                Self(bits)
            }

            /// Returns the underlying raw bit representation.
            #[inline(always)]
            pub const fn bits(self) -> $Repr {
                self.0
            }

            /// Returns `true` if no flags are set.
            #[inline(always)]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Returns `true` if all flags in `other` are set in `self`.
            #[inline(always)]
            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns `true` if any flag in `other` is set in `self`.
            #[inline(always)]
            pub const fn intersects(self, other: Self) -> bool {
                (self.0 & other.0) != 0
            }

            /// Bitwise OR (`self | other`), usable in `const` contexts.
            #[inline(always)]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// Bitwise AND (`self & other`), usable in `const` contexts.
            #[inline(always)]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }

            /// Flags in `self` that are not in `other` (`self & !other`).
            #[inline(always)]
            pub const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Inserts all flags in `other` into `self`.
            #[inline(always)]
            pub fn insert(&mut self, other: Self) {
                self.0 |= other.0;
            }

            /// Removes all flags in `other` from `self`.
            #[inline(always)]
            pub fn remove(&mut self, other: Self) {
                self.0 &= !other.0;
            }
        }

        impl ::core::ops::BitOr for $Name {
            type Output = Self;
            #[inline(always)]
            fn bitor(self, rhs: Self) -> Self {
                Self(self.0 | rhs.0)
            }
        }

        impl ::core::ops::BitOrAssign for $Name {
            #[inline(always)]
            fn bitor_assign(&mut self, rhs: Self) {
                self.0 |= rhs.0;
            }
        }

        impl ::core::ops::BitAnd for $Name {
            type Output = Self;
            #[inline(always)]
            fn bitand(self, rhs: Self) -> Self {
                Self(self.0 & rhs.0)
            }
        }

        impl ::core::ops::BitAndAssign for $Name {
            #[inline(always)]
            fn bitand_assign(&mut self, rhs: Self) {
                self.0 &= rhs.0;
            }
        }

        impl ::core::ops::BitXor for $Name {
            type Output = Self;
            #[inline(always)]
            fn bitxor(self, rhs: Self) -> Self {
                Self(self.0 ^ rhs.0)
            }
        }

        impl ::core::ops::BitXorAssign for $Name {
            #[inline(always)]
            fn bitxor_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl ::core::ops::Not for $Name {
            type Output = Self;
            #[inline(always)]
            fn not(self) -> Self {
                Self(!self.0)
            }
        }

        impl ::core::fmt::Debug for $Name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, concat!(stringify!($Name), "("))?;
                let mut first = true;
                let mut remaining = self.0;
                $(
                    let bit = ($value as $Repr);
                    if bit != 0 && (self.0 & bit) == bit {
                        if !first {
                            write!(f, " | ")?;
                        }
                        write!(f, stringify!($FLAG))?;
                        remaining &= !bit;
                        first = false;
                    }
                )*
                if remaining != 0 {
                    if !first {
                        write!(f, " | ")?;
                    }
                    write!(f, "{:#x}", remaining)?;
                } else if first {
                    write!(f, "EMPTY")?;
                }
                write!(f, ")")
            }
        }
    };
}

pub use crate::define_bitflags;
