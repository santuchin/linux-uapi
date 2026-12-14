//! Architecture definitions mapping Rust targets to Linux kernel architectures,
//! Clang target triples, and kernel header preprocessor flags.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchSpec {
    /// Rust `target_arch` name (and directory name under `src/arch/`).
    pub rust_arch: &'static str,
    /// Linux kernel `ARCH=` value for `make headers_install`.
    pub linux_arch: &'static str,
    /// Clang target triple passed to `bindgen` and preprocessor.
    pub clang_triple: &'static str,
    /// Pointer width in bits (32 or 64).
    pub bits: u8,
    /// Whether this target is big-endian.
    pub big_endian: bool,
    /// Extra `-D...` flags needed when preprocessing kernel UAPI headers standalone (`-nostdinc`).
    pub extra_defines: &'static [&'static str],
    /// Header file relative to `<hdr>/include/` that defines `__NR_*` for this exact ABI.
    pub unistd_header: &'static str,
    /// Rustup target triple used for `cargo check --target ...`.
    pub rustup_target: &'static str,
}

/// All Linux architectures supported by stable `core::arch::asm!` in Rust.
pub const ARCHES: &[ArchSpec] = &[
    ArchSpec {
        rust_arch: "x86_64",
        linux_arch: "x86",
        clang_triple: "x86_64-unknown-linux-gnu",
        bits: 64,
        big_endian: false,
        extra_defines: &["__x86_64__", "__LP64__"],
        unistd_header: "asm/unistd_64.h",
        rustup_target: "x86_64-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "aarch64",
        linux_arch: "arm64",
        clang_triple: "aarch64-unknown-linux-gnu",
        bits: 64,
        big_endian: false,
        extra_defines: &["__aarch64__", "__LP64__"],
        unistd_header: "asm/unistd.h",
        rustup_target: "aarch64-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "riscv64",
        linux_arch: "riscv",
        clang_triple: "riscv64-unknown-linux-gnu",
        bits: 64,
        big_endian: false,
        extra_defines: &["__riscv", "__riscv_xlen=64", "__LP64__"],
        unistd_header: "asm/unistd.h",
        rustup_target: "riscv64gc-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "loongarch64",
        linux_arch: "loongarch",
        clang_triple: "loongarch64-unknown-linux-gnu",
        bits: 64,
        big_endian: false,
        extra_defines: &["__loongarch__", "__loongarch_grlen=64", "__LP64__"],
        unistd_header: "asm/unistd.h",
        rustup_target: "loongarch64-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "s390x",
        linux_arch: "s390",
        clang_triple: "s390x-unknown-linux-gnu",
        bits: 64,
        big_endian: true,
        extra_defines: &["__s390x__", "__s390__", "__LP64__"],
        unistd_header: "asm/unistd_64.h",
        rustup_target: "s390x-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "x86",
        linux_arch: "x86",
        clang_triple: "i686-unknown-linux-gnu",
        bits: 32,
        big_endian: false,
        extra_defines: &["__i386__"],
        unistd_header: "asm/unistd_32.h",
        rustup_target: "i686-unknown-linux-gnu",
    },
    ArchSpec {
        rust_arch: "arm",
        linux_arch: "arm",
        clang_triple: "armv7-unknown-linux-gnueabihf",
        bits: 32,
        big_endian: false,
        extra_defines: &["__arm__", "__ARM_EABI__"],
        unistd_header: "asm/unistd.h",
        rustup_target: "armv7-unknown-linux-gnueabihf",
    },
    ArchSpec {
        rust_arch: "riscv32",
        linux_arch: "riscv",
        clang_triple: "riscv32-unknown-linux-gnu",
        bits: 32,
        big_endian: false,
        extra_defines: &["__riscv", "__riscv_xlen=32"],
        unistd_header: "asm/unistd.h",
        rustup_target: "riscv32gc-unknown-linux-gnu",
    },
];
