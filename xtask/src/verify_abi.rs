//! Verifies UAPI struct sizes and field offsets against real compilers (`gcc` on host
//! `x86_64` and `clang --target=<triple>` across all 8 Linux architectures) using
//! Linux `make headers_install` headers, and generates `tests/abi_layout.rs` with
//! compile-time `const` assertions for every architecture.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::arch_spec::{ARCHES, ArchSpec};
use crate::gen_abi::STANDALONE_UAPI_PRELUDE;
use crate::kernel::hdr_dir;

const CHECKED_SIZES: &[&str] = &[
    "stat",
    "statx",
    "open_how",
    "io_uring_params",
    "io_sqring_offsets",
    "io_cqring_offsets",
    "io_uring_sqe",
    "io_uring_cqe",
    "epoll_event",
    "iovec",
    "__kernel_timespec",
    "rusage",
    "new_utsname",
    "sysinfo",
    "pollfd",
    "clone_args",
    "signalfd_siginfo",
    "inotify_event",
    "sockaddr_in",
    "sockaddr_in6",
    "sockaddr_un",
];

const CHECKED_OFFSETS: &[(&str, &str)] = &[
    ("stat", "st_dev"),
    ("stat", "st_ino"),
    ("stat", "st_mode"),
    ("stat", "st_size"),
    ("statx", "stx_mask"),
    ("statx", "stx_size"),
    ("statx", "stx_mode"),
    ("statx", "stx_ino"),
    ("open_how", "flags"),
    ("open_how", "mode"),
    ("open_how", "resolve"),
    ("io_uring_params", "sq_entries"),
    ("io_uring_params", "cq_entries"),
    ("io_uring_params", "features"),
    ("io_uring_params", "sq_off"),
    ("io_uring_params", "cq_off"),
    ("io_sqring_offsets", "head"),
    ("io_sqring_offsets", "tail"),
    ("io_sqring_offsets", "array"),
    ("io_cqring_offsets", "head"),
    ("io_cqring_offsets", "tail"),
    ("io_cqring_offsets", "cqes"),
    ("io_uring_sqe", "opcode"),
    ("io_uring_sqe", "flags"),
    ("io_uring_sqe", "fd"),
    ("io_uring_sqe", "user_data"),
    ("io_uring_cqe", "user_data"),
    ("io_uring_cqe", "res"),
    ("io_uring_cqe", "flags"),
    ("epoll_event", "events"),
    ("epoll_event", "data"),
    ("iovec", "iov_base"),
    ("iovec", "iov_len"),
    ("__kernel_timespec", "tv_sec"),
    ("__kernel_timespec", "tv_nsec"),
    ("rusage", "ru_utime"),
    ("rusage", "ru_maxrss"),
    ("new_utsname", "sysname"),
    ("new_utsname", "release"),
    ("new_utsname", "machine"),
    ("sysinfo", "uptime"),
    ("sysinfo", "totalram"),
    ("sysinfo", "procs"),
    ("pollfd", "fd"),
    ("pollfd", "events"),
    ("pollfd", "revents"),
    ("clone_args", "flags"),
    ("clone_args", "stack"),
    ("clone_args", "stack_size"),
    ("sockaddr_in", "sin_family"),
    ("sockaddr_in", "sin_port"),
    ("sockaddr_in", "sin_addr"),
    ("sockaddr_in6", "sin6_family"),
    ("sockaddr_in6", "sin6_port"),
    ("sockaddr_in6", "sin6_addr"),
    ("sockaddr_un", "sun_family"),
    ("sockaddr_un", "sun_path"),
];

const UAPI_STRUCT_HEADERS: &str = r#"
#include <asm/stat.h>
#include <linux/stat.h>
#include <linux/openat2.h>
#include <linux/io_uring.h>
#include <linux/eventpoll.h>
#include <linux/uio.h>
#include <linux/time_types.h>
#include <linux/time.h>
#include <linux/resource.h>
#include <linux/utsname.h>
#include <linux/sysinfo.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/signalfd.h>
#include <linux/inotify.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/un.h>
#include <linux/fs.h>
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
struct LayoutMeasurements {
    sizes: BTreeMap<&'static str, usize>,
    offsets: BTreeMap<(&'static str, &'static str), usize>,
}

fn run_host_gcc_probe(linux_tag: &str) -> LayoutMeasurements {
    let include_dir = hdr_dir(linux_tag, "x86").join("include");
    let tmp_dir = std::env::temp_dir().join("linux-uapi-abi-check");
    let _ = fs::create_dir_all(&tmp_dir);

    let probe_c = tmp_dir.join("probe.c");
    let probe_bin = tmp_dir.join("probe");

    let mut c_src = String::from(
        "#include <stdio.h>\n#include <stddef.h>\n#include <stdint.h>\n#include <linux/types.h>\n#include <asm/posix_types.h>\n",
    );
    c_src.push_str(UAPI_STRUCT_HEADERS);
    c_src.push_str(
        r#"
#define CHECK_SIZE(ty) printf("SIZE %s %zu\n", #ty, sizeof(struct ty))
#define CHECK_OFF(ty, field) printf("OFF %s %s %zu\n", #ty, #field, offsetof(struct ty, field))

int main(void) {
"#,
    );
    for &ty in CHECKED_SIZES {
        c_src.push_str(&format!("    CHECK_SIZE({ty});\n"));
    }
    for &(ty, field) in CHECKED_OFFSETS {
        c_src.push_str(&format!("    CHECK_OFF({ty}, {field});\n"));
    }
    c_src.push_str("    return 0;\n}\n");

    fs::write(&probe_c, c_src).expect("write probe.c");

    let cc = Command::new("gcc")
        .args([
            "-Wall",
            "-Wextra",
            "-isystem",
            include_dir.to_str().unwrap(),
            probe_c.to_str().unwrap(),
            "-o",
            probe_bin.to_str().unwrap(),
        ])
        .output()
        .expect("run gcc");

    assert!(
        cc.status.success(),
        "gcc ABI probe failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let run = Command::new(&probe_bin).output().expect("run ABI probe");
    assert!(run.status.success(), "ABI probe binary failed");
    let stdout = String::from_utf8(run.stdout).expect("utf8");

    let mut sizes = BTreeMap::new();
    let mut offsets = BTreeMap::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["SIZE", ty, sz] => {
                if let Some(&k) = CHECKED_SIZES.iter().find(|&&s| s == *ty) {
                    sizes.insert(k, sz.parse::<usize>().expect("parse size"));
                }
            }
            ["OFF", ty, field, off] => {
                if let Some(&(k_ty, k_field)) = CHECKED_OFFSETS
                    .iter()
                    .find(|&&(t, f)| t == *ty && f == *field)
                {
                    offsets.insert((k_ty, k_field), off.parse::<usize>().expect("parse offset"));
                }
            }
            _ => {}
        }
    }

    assert_eq!(sizes.len(), CHECKED_SIZES.len(), "missing gcc size entries");
    assert_eq!(offsets.len(), CHECKED_OFFSETS.len(), "missing gcc offset entries");
    LayoutMeasurements { sizes, offsets }
}

fn run_clang_ir_probe(arch: &ArchSpec, linux_tag: &str) -> LayoutMeasurements {
    let include_dir = hdr_dir(linux_tag, arch.linux_arch).join("include");
    let tmp_dir = std::env::temp_dir().join(format!("linux-uapi-abi-check-{}", arch.rust_arch));
    let _ = fs::create_dir_all(&tmp_dir);
    let probe_c = tmp_dir.join("probe_ir.c");

    let mut c_src = String::from(STANDALONE_UAPI_PRELUDE);
    c_src.push_str(UAPI_STRUCT_HEADERS);
    c_src.push('\n');

    for &ty in CHECKED_SIZES {
        c_src.push_str(&format!(
            "const unsigned long __ABI_SIZE_{ty} = sizeof(struct {ty});\n"
        ));
    }
    for &(ty, field) in CHECKED_OFFSETS {
        c_src.push_str(&format!(
            "const unsigned long __ABI_OFF_{ty}__{field} = __builtin_offsetof(struct {ty}, {field});\n"
        ));
    }

    fs::write(&probe_c, c_src).expect("write probe_ir.c");

    let mut cmd = Command::new("clang");
    cmd.args([
        "-x",
        "c",
        "-nostdinc",
        &format!("--target={}", arch.clang_triple),
        "-I",
        include_dir.to_str().unwrap(),
    ]);
    for def in arch.extra_defines {
        cmd.arg(format!("-D{def}"));
    }
    cmd.args(["-S", "-emit-llvm", "-O0", "-o", "-", probe_c.to_str().unwrap()]);

    let out = cmd.output().expect("run clang -S -emit-llvm");
    assert!(
        out.status.success(),
        "clang LLVM-IR ABI probe failed for {}:\n{}",
        arch.rust_arch,
        String::from_utf8_lossy(&out.stderr)
    );

    let ir = String::from_utf8(out.stdout).expect("utf8 IR");
    let mut parsed_globals: BTreeMap<String, usize> = BTreeMap::new();
    for line in ir.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@__ABI_") {
            if let Some((sym, rhs)) = rest.split_once('=') {
                let sym = sym.trim();
                // Format: `... constant i64 144, align 8` or `... constant i32 144, align 4`
                if let Some(val_str) = rhs
                    .split(',')
                    .next()
                    .and_then(|before_comma| before_comma.split_whitespace().last())
                {
                    if let Ok(val) = val_str.parse::<usize>() {
                        parsed_globals.insert(sym.to_string(), val);
                    }
                }
            }
        }
    }

    let mut sizes = BTreeMap::new();
    for &ty in CHECKED_SIZES {
        let key = format!("SIZE_{ty}");
        let val = *parsed_globals.get(&key).unwrap_or_else(|| {
            panic!("missing LLVM IR global `@__ABI_{key}` for {}", arch.rust_arch)
        });
        sizes.insert(ty, val);
    }

    let mut offsets = BTreeMap::new();
    for &(ty, field) in CHECKED_OFFSETS {
        let key = format!("OFF_{ty}__{field}");
        let val = *parsed_globals.get(&key).unwrap_or_else(|| {
            panic!("missing LLVM IR global `@__ABI_{key}` for {}", arch.rust_arch)
        });
        offsets.insert((ty, field), val);
    }

    LayoutMeasurements { sizes, offsets }
}

/// Runs `gcc` (host `x86_64`) and `clang` (all 8 architectures) ABI layout probes
/// and generates `tests/abi_layout.rs`.
pub fn generate_abi_test(workspace: &Path, linux_tag: &str) {
    let gcc_x86_64 = run_host_gcc_probe(linux_tag);

    let mut by_arch: Vec<(&'static str, LayoutMeasurements)> = Vec::with_capacity(ARCHES.len());
    for arch in ARCHES {
        let m = run_clang_ir_probe(arch, linux_tag);
        if arch.rust_arch == "x86_64" {
            assert_eq!(
                m, gcc_x86_64,
                "x86_64 clang LLVM-IR measurements diverged from real gcc!"
            );
        }
        by_arch.push((arch.rust_arch, m));
    }

    let tests_dir = workspace.join("tests");
    fs::create_dir_all(&tests_dir).expect("create tests dir");
    let test_path = tests_dir.join("abi_layout.rs");

    let mut rs = String::new();
    rs.push_str(&format!(
        "//! Auto-generated multi-architecture ABI layout verification tests for Linux `{linux_tag}`.\n"
    ));
    rs.push_str("//! Ground-truth sizes and field offsets measured against `make headers_install`\n");
    rs.push_str("//! using `gcc` on `x86_64` and `clang --target=<triple>` across all 8 architectures.\n\n");
    rs.push_str("#![cfg(target_os = \"linux\")]\n\n");
    rs.push_str("use core::mem::{offset_of, size_of};\n");
    rs.push_str("use linux_uapi::abi;\n\n");

    let mut total_checks = 0usize;
    for (rust_arch, m) in &by_arch {
        rs.push_str(&format!("#[cfg(target_arch = \"{rust_arch}\")]\n"));
        rs.push_str("const _: () = {\n");
        for (&ty, &sz) in &m.sizes {
            rs.push_str(&format!(
                "    assert!(size_of::<abi::{ty}>() == {sz});\n"
            ));
            total_checks += 1;
        }
        for (&(ty, field), &off) in &m.offsets {
            rs.push_str(&format!(
                "    assert!(offset_of!(abi::{ty}, {field}) == {off});\n"
            ));
            total_checks += 1;
        }
        rs.push_str("};\n\n");
    }

    rs.push_str("#[test]\n");
    rs.push_str("fn verify_uapi_layouts_match_compiler() {\n");
    rs.push_str("    // Compile-time `const` assertions above already verified every struct\n");
    rs.push_str("    // size and field offset for the active `target_arch`.\n");
    rs.push_str("}\n");

    fs::write(&test_path, rs).expect("write tests/abi_layout.rs");
    eprintln!(
        "[xtask] Verified with gcc (x86_64) + clang (all {} arches) and wrote {} ({total_checks} compile-time assertions)",
        ARCHES.len(),
        test_path.display()
    );
}
