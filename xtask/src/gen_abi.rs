//! Generates per-architecture `#![no_std]`, zero-`libc` Linux ABI bindings
//! (`src/arch/<arch>/abi.rs`) directly from `make headers_install` output using `bindgen`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::arch_spec::ArchSpec;
use crate::kernel::hdr_dir;

/// Core Linux UAPI headers covering all Linux syscall subsystems.
/// Headers that do not exist for a given architecture are automatically skipped.
const CORE_UAPI_HEADERS: &[&str] = &[
    // Fundamental types & errno
    "linux/types.h",
    "asm/types.h",
    "asm/bitsperlong.h",
    "asm/posix_types.h",
    "asm/byteorder.h",
    "asm/errno.h",
    "linux/errno.h",
    "linux/limits.h",
    "linux/const.h",
    "linux/magic.h",
    // File descriptors, filesystem, paths, stat, mount, xattr
    "asm/fcntl.h",
    "linux/fcntl.h",
    "linux/openat2.h",
    "asm/stat.h",
    "linux/stat.h",
    "asm/statfs.h",
    "linux/fs.h",
    "linux/falloc.h",
    "linux/fadvise.h",
    "linux/fiemap.h",
    "linux/close_range.h",
    "linux/xattr.h",
    "linux/mount.h",
    "linux/inotify.h",
    "linux/fanotify.h",
    "linux/quota.h",
    "linux/memfd.h",
    // Memory management
    "asm/mman.h",
    "linux/mman.h",
    "linux/membarrier.h",
    "linux/mempolicy.h",
    "linux/userfaultfd.h",
    // I/O, polling, events, epoll, io_uring, AIO
    "linux/uio.h",
    "asm/poll.h",
    "linux/poll.h",
    "linux/eventpoll.h",
    "linux/eventfd.h",
    "linux/timerfd.h",
    "linux/signalfd.h",
    "linux/aio_abi.h",
    "linux/io_uring.h",
    // Time & clocks
    "linux/time.h",
    "linux/time_types.h",
    "linux/timex.h",
    // Signals
    "asm/signal.h",
    "asm/siginfo.h",
    "linux/signal.h",
    // Networking & sockets
    "linux/socket.h",
    "asm/socket.h",
    "asm/sockios.h",
    "linux/sockios.h",
    "linux/net.h",
    "linux/in.h",
    "linux/in6.h",
    "linux/un.h",
    "linux/tcp.h",
    "linux/udp.h",
    "linux/netlink.h",
    "linux/rtnetlink.h",
    "linux/if.h",
    // Processes, scheduling, threads, namespaces, security
    "linux/wait.h",
    "linux/pidfd.h",
    "asm/resource.h",
    "linux/resource.h",
    "linux/sched.h",
    "linux/sched/types.h",
    "linux/futex.h",
    "linux/rseq.h",
    "linux/prctl.h",
    "linux/ptrace.h",
    "linux/seccomp.h",
    "linux/landlock.h",
    "linux/capability.h",
    "linux/kcmp.h",
    "linux/kexec.h",
    "linux/keyctl.h",
    "linux/lsm.h",
    "linux/module.h",
    "linux/reboot.h",
    "linux/acct.h",
    // System info, randomness, IPC, TTY, ioctl, BPF, perf
    "linux/utsname.h",
    "linux/sysinfo.h",
    "linux/random.h",
    "linux/ipc.h",
    "linux/msg.h",
    "linux/sem.h",
    "linux/shm.h",
    "linux/mqueue.h",
    "asm/ioctl.h",
    "asm/ioctls.h",
    "asm/termios.h",
    "linux/termios.h",
    "linux/bpf.h",
    "linux/perf_event.h",
    "linux/auxvec.h",
    "linux/elf.h",
    // Arch-specific headers (automatically skipped where absent)
    "asm/prctl.h",
    "asm/ldt.h",
    "asm/hwprobe.h",
];

/// Extracts `#define` socket constants (`AF_*`, `PF_*`, `MSG_*`, `SOL_*`, `SCM_*`)
/// directly from the kernel's `include/linux/socket.h` and `include/linux/net.h`,
/// because Linux historically kept these user-facing ABI constants outside `include/uapi/`.
fn extract_kernel_socket_defines(kernel_src: &Path) -> String {
    let mut out = String::new();
    let mut seen = BTreeSet::new();

    // 1) Parse AF_*, PF_*, MSG_*, SOL_*, SCM_* from include/linux/socket.h
    let socket_h = fs::read_to_string(kernel_src.join("include/linux/socket.h"))
        .expect("read include/linux/socket.h");
    out.push_str("/* Extracted directly from Linux include/linux/socket.h */\n");
    for line in socket_h.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#define ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(_val)) = (parts.next(), parts.next()) {
                let keep = (name.starts_with("AF_")
                    || name.starts_with("PF_")
                    || name.starts_with("MSG_")
                    || name.starts_with("SOL_")
                    || name.starts_with("SCM_"))
                    && !name.contains('(')
                    && !matches!(
                        name,
                        "MSG_CMSG_COMPAT"
                            | "MSG_INTERNAL_SENDMSG_FLAGS"
                            | "MSG_SPLICE_PAGES"
                            | "AF_MAX"
                            | "PF_MAX"
                    );
                if keep && seen.insert(name.to_string()) {
                    // Strip trailing C comments and skip lines with incomplete multi-line comments
                    let clean = strip_c_comment(trimmed);
                    if !clean.ends_with('\\') && !clean.contains("/*") {
                        out.push_str(&format!("#ifndef {name}\n{clean}\n#endif\n"));
                    }
                }
            }
        }
    }

    // 2) Extract enum sock_type values (SOCK_STREAM..SOCK_PACKET) & SHUT_RD/WR/RDWR from include/linux/net.h
    let net_h =
        fs::read_to_string(kernel_src.join("include/linux/net.h")).expect("read include/linux/net.h");
    out.push_str("\n/* Extracted directly from Linux include/linux/net.h */\n");
    let mut in_sock_type = false;
    for line in net_h.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("enum sock_type") {
            in_sock_type = true;
        }
        if in_sock_type {
            if let Some(eq_pos) = trimmed.find('=') {
                let name = trimmed[..eq_pos].trim();
                let val_part = trimmed[eq_pos + 1..]
                    .split(&[',', '/', '}'][..])
                    .next()
                    .unwrap_or("")
                    .trim();
                if name.starts_with("SOCK_")
                    && !val_part.is_empty()
                    && seen.insert(name.to_string())
                {
                    out.push_str(&format!("#ifndef {name}\n#define {name} {val_part}\n#endif\n"));
                }
            }
            if trimmed.contains('}') {
                in_sock_type = false;
            }
        }
        if trimmed.starts_with("#define SOCK_CLOEXEC")
            || trimmed.starts_with("#define SOCK_NONBLOCK")
            || trimmed.starts_with("#define SHUT_")
        {
            let clean = strip_c_comment(trimmed);
            if let Some(name) = clean.strip_prefix("#define ").and_then(|r| r.split_whitespace().next()) {
                if seen.insert(name.to_string()) {
                    out.push_str(&format!("#ifndef {name}\n{clean}\n#endif\n"));
                }
            }
        }
    }

    // SHUT_RD, SHUT_WR, SHUT_RDWR live in include/linux/net.h as enum sock_shutdown_cmd or standard 0/1/2
    for (name, val) in [("SHUT_RD", 0), ("SHUT_WR", 1), ("SHUT_RDWR", 2)] {
        if seen.insert(name.to_string()) {
            out.push_str(&format!("#ifndef {name}\n#define {name} {val}\n#endif\n"));
        }
    }

    // 3) Extract SPLICE_F_* from include/linux/splice.h
    let splice_h = fs::read_to_string(kernel_src.join("include/linux/splice.h"))
        .expect("read include/linux/splice.h");
    out.push_str("\n/* Extracted directly from Linux include/linux/splice.h */\n");
    for line in splice_h.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#define SPLICE_F_") {
            if let Some(suffix) = rest.split_whitespace().next() {
                let name = format!("SPLICE_F_{suffix}");
                if !name.contains('(') && seen.insert(name.clone()) {
                    let clean = strip_c_comment(trimmed);
                    out.push_str(&format!("#ifndef {name}\n{clean}\n#endif\n"));
                }
            }
        }
    }

    // 4) Re-export cast-wrapped EPOLL* flags from include/uapi/linux/eventpoll.h without `(__poll_t)`
    // so bindgen emits them as typed integer constants.
    let epoll_h = fs::read_to_string(kernel_src.join("include/uapi/linux/eventpoll.h"))
        .expect("read include/uapi/linux/eventpoll.h");
    out.push_str("\n/* Extracted directly from Linux include/uapi/linux/eventpoll.h */\n");
    for line in epoll_h.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#define EPOLL") {
            let clean = strip_c_comment(trimmed);
            if clean.contains("__poll_t") {
                if let Some(suffix) = rest.split_whitespace().next() {
                    let name = format!("EPOLL{suffix}");
                    if !name.contains('(') && seen.insert(name.clone()) {
                        let stripped = clean
                            .replace("(__force __poll_t)", "")
                            .replace("(__poll_t)", "");
                        out.push_str(&format!("#undef {name}\n{stripped}\n"));
                    }
                }
            }
        }
    }

    // Standard lseek whence constants from include/uapi/linux/fs.h (already included, fallback guard)
    // and standard pipe/socket ABI structs from Linux kernel socket.h / dirent.h:
    out.push_str(
        r#"
/* Standard Linux kernel ABI structs defined in include/linux/socket.h & include/linux/dirent.h */
struct sockaddr {
    __kernel_sa_family_t sa_family;
    char sa_data[14];
};

struct msghdr {
    void *msg_name;
    int msg_namelen;
    struct iovec *msg_iov;
    __kernel_size_t msg_iovlen;
    void *msg_control;
    __kernel_size_t msg_controllen;
    unsigned int msg_flags;
};

struct mmsghdr {
    struct msghdr msg_hdr;
    unsigned int msg_len;
};

struct cmsghdr {
    __kernel_size_t cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

struct linux_dirent {
    unsigned long d_ino;
    unsigned long d_off;
    unsigned short d_reclen;
    char d_name[];
};

struct linux_dirent64 {
    __u64 d_ino;
    __s64 d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

/* Kernel-level old/compat structs referenced by syscalls.h */
struct statfs64_compat_placeholder { int _unused; };
"#,
    );

    out
}

fn strip_c_comment(line: &str) -> String {
    let mut s = line.to_string();
    while let Some(start) = s.find("/*") {
        if let Some(end) = s[start + 2..].find("*/") {
            s.replace_range(start..start + 2 + end + 2, "");
        } else {
            s.truncate(start);
            break;
        }
    }
    if let Some(idx) = s.find("//") {
        s.truncate(idx);
    }
    s.trim().to_string()
}

/// Shared standalone C prelude for `-nostdinc` UAPI header parsing (`bindgen` and ABI layout probes).
pub const STANDALONE_UAPI_PRELUDE: &str = r#"/* Auto-generated wrapper for standalone Linux UAPI (zero libc) */
#include <linux/types.h>
#include <asm/bitsperlong.h>
#include <asm/posix_types.h>
#include <linux/socket.h>

typedef __u8 uint8_t;
typedef __u16 uint16_t;
typedef __u32 uint32_t;
typedef __u64 uint64_t;
typedef __s8 int8_t;
typedef __s16 int16_t;
typedef __s32 int32_t;
typedef __s64 int64_t;
typedef __kernel_size_t size_t;
typedef __kernel_ssize_t ssize_t;
typedef __kernel_off_t off_t;
typedef __kernel_loff_t loff_t;
typedef __kernel_pid_t pid_t;
typedef __kernel_uid32_t uid_t;
typedef __kernel_gid32_t gid_t;
typedef __kernel_mode_t mode_t;
typedef __kernel_clockid_t clockid_t;
typedef __kernel_timer_t timer_t;
typedef __kernel_mqd_t mqd_t;
typedef __kernel_key_t key_t;
typedef __kernel_sa_family_t sa_family_t;
typedef __u32 socklen_t;
"#;

/// Generates `src/arch/<arch>/abi.rs` using `bindgen` against the real kernel headers.
pub fn generate_abi(workspace: &Path, kernel_src: &Path, arch: &ArchSpec, linux_tag: &str) {
    let include_dir = hdr_dir(linux_tag, arch.linux_arch).join("include");
    let tmp_dir = std::env::temp_dir().join(format!("linux-uapi-gen-{}", arch.rust_arch));
    let _ = fs::create_dir_all(&tmp_dir);

    let mut wrapper = String::from(STANDALONE_UAPI_PRELUDE);
    wrapper.push_str(
        r#"
typedef __u32 qid_t;
typedef __u32 id_t;
typedef __kernel_ulong_t uintptr_t;
typedef __kernel_long_t intptr_t;

/* Forward-declare struct sockaddr before linux/if.h etc. */
"#,
    );

    // Emit the kernel-extracted socket constants & structs after linux/uio.h, asm/fcntl.h,
    // and linux/eventpoll.h so O_CLOEXEC / O_NONBLOCK / struct iovec are defined and EPOLL* overrides apply cleanly.
    wrapper.push_str("#include <asm/fcntl.h>\n");
    wrapper.push_str("#include <linux/fcntl.h>\n");
    wrapper.push_str("#include <linux/uio.h>\n");
    wrapper.push_str("#include <linux/eventpoll.h>\n");
    wrapper.push_str(&extract_kernel_socket_defines(kernel_src));
    wrapper.push('\n');

    for &hdr in CORE_UAPI_HEADERS {
        if include_dir.join(hdr).exists() {
            wrapper.push_str(&format!("#include <{hdr}>\n"));
        }
    }

    let wrapper_path = tmp_dir.join("wrapper.h");
    fs::write(&wrapper_path, &wrapper).expect("write wrapper.h");

    // Minimal pure-UAPI stub headers for `-nostdinc` when a kernel UAPI header
    // (such as `linux/if.h` or `linux/shm.h`) includes a libc header without libc.
    let stub_inc = tmp_dir.join("stub_inc");
    let stub_sys = stub_inc.join("sys");
    fs::create_dir_all(&stub_sys).expect("create stub_inc/sys");
    for (rel, content) in [
        ("sys/socket.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("sys/types.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("sys/time.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("unistd.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("time.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("signal.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("string.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("stdlib.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("stdint.h", "/* Satisfied by kernel UAPI wrapper (zero libc). */\n"),
        ("limits.h", "#include <linux/limits.h>\n"),
        ("errno.h", "#include <linux/errno.h>\n"),
        ("fcntl.h", "#include <linux/fcntl.h>\n"),
        (
            "stddef.h",
            "#ifndef _UAPI_STUB_STDDEF_H\n#define _UAPI_STUB_STDDEF_H\n#ifndef NULL\n#define NULL ((void *)0)\n#endif\n#endif\n",
        ),
    ] {
        fs::write(stub_inc.join(rel), content).expect("write stub header");
    }

    let mut builder = bindgen::Builder::default()
        .header(wrapper_path.to_str().unwrap())
        .use_core()
        .ctypes_prefix("crate::abi::primitives")
        .clang_arg(format!("--target={}", arch.clang_triple))
        .clang_arg("-nostdinc")
        .clang_arg("-I")
        .clang_arg(include_dir.to_str().unwrap())
        .clang_arg("-I")
        .clang_arg(stub_inc.to_str().unwrap())
        .clang_arg("-D__EXPORTED_HEADERS__")
        .derive_debug(true)
        .derive_default(true)
        .derive_copy(true)
        .layout_tests(false)
        .generate_comments(false)
        .prepend_enum_name(false)
        .default_macro_constant_type(bindgen::MacroTypeVariation::Unsigned)
        .blocklist_item("statfs64_compat_placeholder")
        // Avoid bindgen generating duplicate __uapi_internal items or huge unused blocks
        .allowlist_recursively(true);

    for def in arch.extra_defines {
        builder = builder.clang_arg(format!("-D{def}"));
    }

    let bindings = builder
        .generate()
        .unwrap_or_else(|e| panic!("bindgen failed for {}: {:?}", arch.rust_arch, e));

    let raw_rs = bindings.to_string();
    let dir = workspace.join("src/arch").join(arch.rust_arch);
    fs::create_dir_all(&dir).expect("create arch dir");
    let out_path = dir.join("abi.rs");

    let mut final_rs = String::with_capacity(raw_rs.len() + 512);
    final_rs.push_str(&format!(
        "//! Linux `{}` kernel ABI types and constants for `{}` (`ARCH={}`).\n",
        linux_tag, arch.rust_arch, arch.linux_arch
    ));
    final_rs.push_str("//!\n");
    final_rs.push_str(
        "//! Auto-generated by `cargo xtask` directly from Linux `make headers_install`.\n",
    );
    final_rs.push_str("//! Pure `#![no_std]`, zero `libc` dependency. Do not edit manually.\n\n");
    final_rs.push_str(
        "#![allow(\n    dead_code,\n    non_camel_case_types,\n    non_snake_case,\n    non_upper_case_globals,\n    unsafe_op_in_unsafe_fn,\n    clippy::all,\n    unnecessary_transmutes\n)]\n\n",
    );
    final_rs.push_str(&format!(
        "/// Linux kernel release tag from which these ABI bindings were generated.\npub const LINUX_VERSION: &str = \"{linux_tag}\";\n\n"
    ));
    final_rs.push_str(&raw_rs);

    fs::write(&out_path, &final_rs).expect("write uapi.rs");
    eprintln!(
        "[xtask] Wrote {} ({} bytes)",
        out_path.display(),
        final_rs.len()
    );
}
