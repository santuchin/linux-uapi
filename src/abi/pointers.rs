//! Pointer type aliases for the Linux ABI.

/// Const pointer to `T` in the target Linux ABI (`*const T`).
pub type Pointer<T> = *const T;

/// Mutable pointer to `T` in the target Linux ABI (`*mut T`).
pub type MutablePointer<T> = *mut T;
