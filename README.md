# `linux-uapi`

Zero-cost, `#![no_std]`, zero-`libc` Linux User-Space API bindings generated **directly from the official Linux kernel source tree** (`torvalds/linux` `v7.3`).

## Design Philosophy

`linux-uapi` exposes **every layer** of the Linux syscall interface with `#[inline(always)]` zero-cost abstractions — from raw inline assembly all the way to sound, ergonomic Rust APIs — with **zero runtime dependencies** and **zero `libc`**:

| Layer | Module | What it provides |
|---|---|---|
| **Layer 0** | `raw`, `error`, `arch` | Declarative `define_syscall!` compile-time-zipping any `0..=N` ABI input registers into a single `syscall!(nr, args...)` macro, kernel-generated syscall numbers (`raw::nr`), `RawResult`, niche-optimized 2-byte `Errno(NonZeroU16)` |
| **Layer 1** | `abi` | Single-source ABI module unifying `abi::pointers` (`Pointer<T>`, `MutablePointer<T>`), `abi::primitives` (re-exporting `core::ffi::c_*`), and `abi::kernel` (structs, unions, `size_t`/`ssize_t`, and constants from `make headers_install`, zero `libc`) |
| **Layer 2** | `sys` | Complete typed wrappers covering **100%** of every syscall on `target_arch` using exact `abi` types (`abi::size_t`, `abi::Pointer`, `abi::MutablePointer`, `abi::c_long`), with provably pure syscalls (`getpid`, `gettid`, `getuid`, `sched_yield`, `pause`, `sync`, `umask`, `exit`, ...) exposed as **safe** `pub fn` |
| **Layer 3** | `abs` (`fd`, `io`, `fs`, `mem`, `net`, `event`, `process`, `time`, `random`, `uring`) | Sound `#![no_std]` RAII wrappers (`OwnedFd`/`BorrowedFd`/`AtFd`, `File`, `MemoryMap`, `Socket`, `Epoll`, `EventFd`, `TimerFd`, atomic `IoUring`) |

## Supported Architectures

Every architecture supported by Rust's stable `core::arch::asm!` on Linux:

| Rust `target_arch` | Linux `ARCH` | Instruction | Syscalls (Linux `v7.3`) | Layer 2 Coverage |
|---|---|---|---|---|
| `x86_64` | `x86` (64-bit) | `syscall` | 386 | 100% (386/386) |
| `aarch64` | `arm64` | `svc #0` | 328 | 100% (328/328) |
| `riscv64` | `riscv` (64-bit) | `ecall` | 329 | 100% (329/329) |
| `loongarch64` | `loongarch` | `syscall 0` | 325 | 100% (325/325) |
| `s390x` | `s390` | `svc 0` | 391 | 100% (391/391) |
| `x86` | `x86` (32-bit) | `int 0x80` | 462 | 100% (462/462) |
| `arm` | `arm` (EABI) | `svc #0` | 426 | 100% (426/426) |
| `riscv32` | `riscv` (32-bit) | `ecall` | 319 | 100% (319/319) |

Architecture-independent kernel syscalls (grouped semantically by Linux kernel entry-point ABI family in `include/linux/syscalls.h`) are declared **once** via `define_syscalls!` in `src/sys/generated.rs`; only genuinely architecture-specific syscalls (e.g. `arch_prctl`, `modify_ldt`, `riscv_hwprobe`, `s390_*`, per-arch `clone` ordering) and 32-bit split-register wrappers live in `src/arch/<arch>/sys.rs`.

## Usage Across All 4 Layers

```rust
use linux_uapi::{abi, raw, sys};
use linux_uapi::fd::STDOUT;
use linux_uapi::fs::{File, Mode, OpenFlags, OpenHow, ResolveFlags};
use linux_uapi::uring::IoUring;

// Layer 0 — Raw inline-assembly syscall
let msg = b"hello from layer 0\n";
let _ = unsafe { raw::syscall!(raw::nr::write, 1, msg.as_ptr(), msg.len()) }.as_usize()?;

// Layer 2 — Direct typed syscall wrapper (exact kernel ABI: `abi::Pointer`, `abi::size_t`, `abi::c_long`; pure syscalls are safe!)
let pid = sys::getpid();
let _ = unsafe { sys::write(1, msg.as_ptr().cast(), msg.len() as abi::size_t) }?;

// Layer 3 — Idiomatic, sound, #![no_std] Rust API
linux_uapi::io::write(STDOUT, b"hello from layer 3\n")?;

let how = OpenHow::new(OpenFlags::RDONLY | OpenFlags::CLOEXEC)
    .resolve(ResolveFlags::BENEATH);
let file = File::open_at2(linux_uapi::AtFd::CWD, c"Cargo.toml", &how)?;
let meta = file.metadata()?;

// First-class zero-heap, atomic io_uring (no async runtime coupling)
let mut ring = IoUring::new(16)?;
ring.nop()?;
```

## Cargo Features

- **`default = ["sys", "abs"]`:** all 4 layers in pure `#![no_std]` with zero heap allocation and zero dependencies.
- **`--no-default-features`:** Layer 0 (`raw`, `error`, `arch`) and Layer 1 (`abi`) only — zero Layer 2/3 code compiled.
- **`sys`:** enables Layer 2 complete typed syscalls (`sys::*`).
- **`abs`** (implies `sys`): enables Layer 3 safe, zero-cost RAII abstractions (`abs::*` + root re-exports).
- **`alloc`:** optional heap convenience helpers (`fs::getcwd_alloc`).
- **`std`:** `From<Errno> for std::io::Error`, `std::io::{Read, Write}` for `File`, and `std::os::fd` interop.

```toml
# Everything (Layers 0–3, #![no_std]):
linux-uapi = "0.2"

# Only Layer 0 + Layer 1 (raw syscall! + abi):
linux-uapi = { version = "0.2", default-features = false }

# Layers 0–2 (raw + abi + sys::* without Layer 3 abstractions):
linux-uapi = { version = "0.2", default-features = false, features = ["sys"] }
```

## HTTP/1.1 `io_uring` Server Example

A complete single-threaded HTTP/1.1 server with keep-alive, connection pooling, and zero runtime dependencies (`examples/http_uring.rs`):

```bash
cargo run --example http_uring --release -- 8080
```

## Regenerating Bindings from Linux Kernel Sources (`xtask`)

All generated `.rs` modules are pre-generated from Linux `v7.3` and checked into the repository so downstream users compile with **zero build-dependencies** (no `clang`, no `bindgen`, no kernel headers required). `cargo xtask` automatically resolves the latest stable mainline tag (`v<major>.<minor>`) from `torvalds/linux` (you can override it with `LINUX_TAG=vX.Y` or point `LINUX_SRC=/path/to/linux` to a local kernel checkout):

```bash
# Full pipeline: `make headers_install` -> nr.rs -> uapi.rs -> sys -> GCC ABI layout test
cargo xtask all

# Or individual stages:
cargo xtask headers
cargo xtask nr
cargo xtask abi
cargo xtask sys
cargo xtask verify-abi
```

You can also point `LINUX_SRC=/path/to/linux` to a local Linux kernel checkout.

## License

`0BSD` — see [LICENSE](LICENSE).
