//! Parses the real Linux kernel `include/linux/syscalls.h` and `syscall*.tbl`
//! to generate 100%-coverage Layer 2 `sys::*` wrappers using strict conceptual DRY:
//!
//! - Architecture-independent kernel syscalls (from `include/linux/syscalls.h`,
//!   keyed by actual kernel entry-point ABI family — e.g. `sys_setuid` vs
//!   `sys_setuid16`, `sys_nanosleep` vs `sys_nanosleep_time32`) are emitted ONCE
//!   in `src/sys/generated.rs` via `crate::define_syscalls!`.
//! - Genuinely architecture-specific kernel syscalls (e.g. `arch_prctl`,
//!   `modify_ldt`, `riscv_hwprobe`, `s390_*`, `clone` per-arch argument order,
//!   32-bit `mmap_arg_struct`) and 32-bit register-splitting wrappers are emitted
//!   in `src/arch/<arch>/sys.rs` and re-exported by `crate::sys`.
//! - Uses exact kernel C ABI types (`uapi::size_t`, `uapi::ssize_t`, `c_long`)
//!   rather than Rust `usize`/`isize`, and marks provably pure syscalls (`getpid`,
//!   `gettid`, `getuid`, `sched_yield`, `pause`, `sync`, `umask`, `exit`, ...)
//!   as safe `pub fn`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::arch_spec::{ARCHES, ArchSpec};
use crate::gen_nr::{SyscallEntry, sanitize_ident};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Param {
    name: String,
    rust_ty: String,
    is_64bit_int: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum FnKind {
    UnsafeSys,
    UnsafePtr,
    SafeSys,
    SafeInfallible(String),
    SafeUnit,
    SafeNoreturn,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Sig {
    /// Canonical kernel origin key: `Some(ep)` for core `include/linux/syscalls.h`
    /// syscalls (so two archs share an item ONLY if they invoke the same conceptual
    /// kernel entry point with identical ABI), or `None` for genuinely arch-specific
    /// syscalls that must always live in `src/arch/<arch>/sys.rs`.
    core_entry_point: Option<String>,
    params: Vec<Param>,
    kind: FnKind,
    deprecated_ni: bool,
}

#[derive(Debug, Clone)]
struct RawProto {
    params: Vec<(String, String)>, // (c_type, param_name)
}

/// Generates `src/sys/generated.rs` and every `src/arch/<arch>/sys.rs`.
pub fn generate_all_sys(
    workspace: &Path,
    kernel_src: &Path,
    linux_tag: &str,
    all_nrs: &BTreeMap<&'static str, Vec<SyscallEntry>>,
) {
    // 1. Parse all `asmlinkage long sys_<name>(...);` declarations from the real kernel.
    let mut protos = parse_syscalls_h(&kernel_src.join("include/linux/syscalls.h"));
    for rel in [
        "arch/x86/include/asm/syscalls.h",
        "arch/arm64/include/asm/syscall_wrapper.h",
        "arch/riscv/include/asm/syscall.h",
        "arch/s390/include/asm/syscall_wrapper.h",
        "arch/arm/include/asm/syscalls.h",
    ] {
        let p = kernel_src.join(rel);
        if p.exists() {
            for (k, v) in parse_syscalls_h(&p) {
                protos.entry(k).or_insert(v);
            }
        }
    }

    // 2. Parse `.tbl` files to map syscall name -> real kernel entry point.
    let tbl_entries = parse_all_syscall_tables(kernel_src);

    // 3. Collect the exact set of types defined in each arch's generated `abi.rs`.
    let mut abi_types_by_arch: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for arch in ARCHES {
        let abi_rs = workspace
            .join("src/arch")
            .join(arch.rust_arch)
            .join("abi.rs");
        let text = fs::read_to_string(&abi_rs)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", abi_rs.display()));
        abi_types_by_arch.insert(arch.rust_arch, scan_defined_types(&text));
    }

    // 4. Resolve exact Signature (with kernel origin) for EVERY (arch, syscall) pair.
    let mut per_arch_resolved: BTreeMap<&'static str, Vec<(SyscallEntry, Sig)>> = BTreeMap::new();
    // Keyed by `(syscall_name, Sig)` where `Sig` includes `core_entry_point`!
    let mut core_groups: BTreeMap<(String, Sig), Vec<&'static str>> = BTreeMap::new();
    let mut arch_items: BTreeMap<&'static str, Vec<(SyscallEntry, Sig)>> = BTreeMap::new();
    for arch in ARCHES {
        arch_items.insert(arch.rust_arch, Vec::new());
    }

    for arch in ARCHES {
        let entries = &all_nrs[arch.rust_arch];
        let abi_types = &abi_types_by_arch[arch.rust_arch];
        let mut resolved = Vec::with_capacity(entries.len());
        let mut seen_names = BTreeSet::new();

        for entry in entries {
            if !seen_names.insert(entry.name.clone()) {
                continue;
            }
            let sig = resolve_sig(arch, &entry.name, &protos, &tbl_entries, abi_types);
            let needs_32bit_split = arch.bits == 32 && sig.params.iter().any(|p| p.is_64bit_int);

            // Conceptual DRY decision:
            // - Core kernel syscall (exists in `include/linux/syscalls.h` and does NOT need
            //   arch-specific 32-bit register splitting) -> group by `(name, core_entry_point, sig)`
            //   into `src/sys/generated.rs`. Even if `setuid` maps to `sys_setuid` on 6 archs and
            //   `sys_setuid16` on 2 archs, BOTH families are emitted ONCE each with disjoint `#[cfg]`!
            // - Genuinely arch-specific syscall (`core_entry_point == None`) OR 32-bit split ->
            //   always lives in `src/arch/<arch>/sys.rs`.
            if sig.core_entry_point.is_some() && !needs_32bit_split {
                core_groups
                    .entry((entry.name.clone(), sig.clone()))
                    .or_default()
                    .push(arch.rust_arch);
            } else {
                arch_items
                    .get_mut(arch.rust_arch)
                    .unwrap()
                    .push((entry.clone(), sig.clone()));
            }
            resolved.push((entry.clone(), sig));
        }
        per_arch_resolved.insert(arch.rust_arch, resolved);
    }

    // 5. Write `src/sys/generated.rs` using `crate::define_syscalls!`.
    let sys_dir = workspace.join("src/sys");
    fs::create_dir_all(&sys_dir).expect("create src/sys");
    let common_path = sys_dir.join("generated.rs");
    let mut out = String::with_capacity(core_groups.len() * 140);
    out.push_str(&format!(
        "//! Architecture-independent Layer 2 Linux `{linux_tag}` syscall wrappers.\n"
    ));
    out.push_str("//!\n");
    out.push_str("//! Auto-generated by `cargo xtask` directly from Linux `include/linux/syscalls.h`.\n");
    out.push_str("//! Grouped by canonical Linux kernel entry-point ABI family (e.g. generic core,\n");
    out.push_str("//! `uid16`, `time32`, legacy non-`*at`) so each conceptual kernel syscall is\n");
    out.push_str("//! declared once and gated to the architectures whose kernel table implements it.\n");
    out.push_str("//! Do not edit manually.\n\n");
    out.push_str("#![allow(dead_code, unused_imports, clippy::too_many_arguments)]\n\n");
    out.push_str("use crate::abi::{\n");
    out.push_str("    self, MutablePointer, Pointer, c_char, c_int, c_long, c_short, c_uint, c_ulong,\n");
    out.push_str("    c_ushort, c_void,\n");
    out.push_str("};\n");
    out.push_str("use crate::error::Result;\n\n");
    out.push_str("crate::define_syscalls! {\n");

    let all_arch_count = ARCHES.len();
    let mut all_arch_regular = Vec::new();
    let mut by_arch_set: BTreeMap<Vec<&'static str>, Vec<(&String, &Sig)>> = BTreeMap::new();
    let mut noreturn_core = Vec::new();
    for ((name, sig), archs) in &core_groups {
        if matches!(sig.kind, FnKind::SafeNoreturn) {
            noreturn_core.push((name, sig, archs));
        } else if archs.len() == all_arch_count {
            all_arch_regular.push((name, sig));
        } else {
            by_arch_set.entry(archs.clone()).or_default().push((name, sig));
        }
    }
    for (name, sig) in all_arch_regular {
        emit_macro_entry(&mut out, "    ", name, sig, linux_tag);
    }
    out.push_str("}\n");

    if !by_arch_set.is_empty() {
        out.push_str("\ncrate::define_syscalls! {\n");
        for (archs, entries) in by_arch_set {
            let quoted: Vec<String> = archs.iter().map(|a| format!("\"{a}\"")).collect();
            out.push_str(&format!("    for [{}] {{\n", quoted.join(", ")));
            for (name, sig) in entries {
                emit_macro_entry(&mut out, "        ", name, sig, linux_tag);
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    if !noreturn_core.is_empty() {
        out.push_str("\ncrate::define_syscalls! {\n");
        for (name, sig, archs) in noreturn_core {
            if archs.len() < all_arch_count {
                let inner: Vec<String> = archs.iter().map(|a| format!("target_arch = \"{a}\"")).collect();
                out.push_str(&format!("    #[cfg(any({}))]\n", inner.join(", ")));
            }
            emit_macro_entry(&mut out, "    ", name, sig, linux_tag);
        }
        out.push_str("}\n");
    }

    fs::write(&common_path, &out).expect("write src/sys/generated.rs");
    eprintln!(
        "[xtask] Wrote {} ({} kernel-core syscall definitions)",
        common_path.display(),
        core_groups.len()
    );

    // 6. Write each `src/arch/<arch>/sys.rs`.
    for arch in ARCHES {
        let items = &arch_items[arch.rust_arch];
        let arch_sys_path = workspace
            .join("src/arch")
            .join(arch.rust_arch)
            .join("sys.rs");
        let mut aout = String::with_capacity(items.len() * 180 + 512);
        aout.push_str(&format!(
            "//! Architecture-specific Layer 2 Linux `{linux_tag}` syscall wrappers for `{}`.\n",
            arch.rust_arch
        ));
        aout.push_str("//!\n");
        aout.push_str("//! Contains only syscalls genuinely defined per architecture in Linux\n");
        aout.push_str("//! (or 32-bit 64-bit-argument register-splitting wrappers).\n");
        aout.push_str("//! Auto-generated by `cargo xtask`. Re-exported by `crate::sys`.\n");
        aout.push_str("//! Do not edit manually.\n\n");
        aout.push_str("#![allow(dead_code, unused_imports, clippy::too_many_arguments)]\n\n");
        aout.push_str("use super::nr;\n");
        aout.push_str("use crate::abi::{\n");
        aout.push_str("    self, MutablePointer, Pointer, c_char, c_int, c_long, c_short, c_uint, c_ulong,\n");
        aout.push_str("    c_ushort, c_void,\n");
        aout.push_str("};\n");
        aout.push_str("use crate::error::Result;\n\n");

        // Partition into plain macro entries vs 32-bit split-register functions.
        let mut macro_items = Vec::new();
        let mut split_items = Vec::new();
        for (entry, sig) in items {
            let needs_split = arch.bits == 32 && sig.params.iter().any(|p| p.is_64bit_int);
            if needs_split {
                split_items.push((entry, sig));
            } else {
                macro_items.push((entry, sig));
            }
        }

        let mut regular_macro = Vec::new();
        let mut noreturn_macro = Vec::new();
        for (entry, sig) in macro_items {
            if matches!(sig.kind, FnKind::SafeNoreturn) {
                noreturn_macro.push((entry, sig));
            } else {
                regular_macro.push((entry, sig));
            }
        }
        if !regular_macro.is_empty() {
            aout.push_str("crate::define_syscalls! {\n");
            for (entry, sig) in regular_macro {
                emit_macro_entry(&mut aout, "    ", &entry.name, sig, linux_tag);
            }
            aout.push_str("}\n");
        }
        if !noreturn_macro.is_empty() {
            aout.push_str("\ncrate::define_syscalls! {\n");
            for (entry, sig) in noreturn_macro {
                emit_macro_entry(&mut aout, "    ", &entry.name, sig, linux_tag);
            }
            aout.push_str("}\n");
        }

        for (entry, sig) in split_items {
            emit_split32_fn(&mut aout, &entry.name, sig, arch);
        }

        fs::write(&arch_sys_path, &aout).expect("write arch sys.rs");
        eprintln!(
            "[xtask] Wrote {} ({} arch-specific/split syscalls; total coverage = {}/{})",
            arch_sys_path.display(),
            items.len(),
            per_arch_resolved[arch.rust_arch].len(),
            all_nrs[arch.rust_arch].len()
        );
    }
}

fn emit_macro_entry(out: &mut String, indent: &str, name: &str, sig: &Sig, linux_tag: &str) {
    if sig.deprecated_ni {
        out.push_str(&format!(
            "{indent}#[deprecated(note = \"unimplemented in Linux {linux_tag} kernel (returns ENOSYS)\")]\n"
        ));
    }
    let fn_name = sanitize_ident(name);
    let params_str: Vec<String> = sig
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.rust_ty))
        .collect();

    let (prefix, ret_suffix) = match &sig.kind {
        FnKind::UnsafeSys => ("", String::new()),
        FnKind::UnsafePtr => ("", " -> Result<MutablePointer<c_void>>".to_string()),
        FnKind::SafeSys => ("safe ", String::new()),
        FnKind::SafeInfallible(ty) => ("safe ", format!(" -> {ty}")),
        FnKind::SafeUnit => ("safe ", " -> ()".to_string()),
        FnKind::SafeNoreturn => ("safe ", " -> !".to_string()),
    };

    out.push_str(&format!(
        "{indent}{prefix}{fn_name}({}){ret_suffix};\n",
        params_str.join(", ")
    ));
}

/// Emits an explicit `#[inline(always)]` wrapper for 32-bit syscalls that split
/// 64-bit integer arguments (`loff_t`/`u64`/`i64`) across two 32-bit registers.
fn emit_split32_fn(out: &mut String, name: &str, sig: &Sig, arch: &ArchSpec) {
    let fn_name = sanitize_ident(name);
    out.push_str(&format!(
        "\n/// Raw Linux `{name}` syscall with 32-bit register-pair splitting.\n"
    ));
    out.push_str("#[inline(always)]\n");

    let params_str: Vec<String> = sig
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.rust_ty))
        .collect();

    let mut reg_args: Vec<String> = Vec::new();
    let align_64bit_pairs = matches!(arch.rust_arch, "arm" | "riscv32");
    for p in &sig.params {
        if p.is_64bit_int {
            if align_64bit_pairs && reg_args.len() % 2 == 1 {
                reg_args.push("0usize".to_string());
            }
            let lo = format!("({} as u64 as u32) as usize", p.name);
            let hi = format!("(({} as u64) >> 32) as u32 as usize", p.name);
            if arch.big_endian {
                reg_args.push(hi);
                reg_args.push(lo);
            } else {
                reg_args.push(lo);
                reg_args.push(hi);
            }
        } else {
            reg_args.push(format!("{} as usize", p.name));
        }
    }

    assert!(
        reg_args.len() <= 6,
        "syscall `{name}` on {} expanded to {} register args (> 6)",
        arch.rust_arch,
        reg_args.len()
    );

    out.push_str(&format!(
        "pub unsafe fn {fn_name}({}) -> Result<c_long> {{\n",
        params_str.join(", ")
    ));
    out.push_str(&format!(
        "    unsafe {{ crate::raw::syscall!(nr::{fn_name}, {}) }}.as_c_long()\n",
        reg_args.join(", ")
    ));
    out.push_str("}\n");
}

/// Determines the safety & return kind of a syscall from its Linux kernel semantics.
fn classify_fn_kind(arch: &ArchSpec, name: &str) -> FnKind {
    let is_uid16_arch = matches!(arch.rust_arch, "x86" | "arm");
    match name {
        // Non-returning safe process/thread termination
        "exit" | "exit_group" => FnKind::SafeNoreturn,

        // Pointer-returning memory syscalls (unsafe)
        "mmap" | "mmap2" | "mremap" | "brk" | "shmat" | "map_shadow_stack" => FnKind::UnsafePtr,

        // Provably memory-safe, I/O-safe, infallible syscalls
        "getpid" | "getppid" | "gettid" | "getpgrp" => FnKind::SafeInfallible("abi::pid_t".into()),
        "getuid" | "geteuid" => {
            if is_uid16_arch {
                FnKind::SafeInfallible("u16".into())
            } else {
                FnKind::SafeInfallible("abi::uid_t".into())
            }
        }
        "getuid32" | "geteuid32" => FnKind::SafeInfallible("abi::uid_t".into()),
        "getgid" | "getegid" => {
            if is_uid16_arch {
                FnKind::SafeInfallible("u16".into())
            } else {
                FnKind::SafeInfallible("abi::gid_t".into())
            }
        }
        "getgid32" | "getegid32" => FnKind::SafeInfallible("abi::gid_t".into()),
        "umask" => FnKind::SafeInfallible("abi::mode_t".into()),
        "sync" => FnKind::SafeUnit,

        // Provably memory-safe, I/O-safe, fallible syscalls (pure scalar args, no pointer/FD/mem UB)
        "sched_yield"
        | "pause"
        | "alarm"
        | "setsid"
        | "getpgid"
        | "setpgid"
        | "getsid"
        | "getpriority"
        | "setpriority"
        | "nice"
        | "sched_get_priority_max"
        | "sched_get_priority_min"
        | "sched_getscheduler"
        | "ioprio_get"
        | "ioprio_set" => FnKind::SafeSys,

        // Everything else takes pointers, manipulates FDs/memory/processes/signals, etc.
        _ => FnKind::UnsafeSys,
    }
}

/// Resolves the exact signature and kernel origin for `name` on `arch`.
fn resolve_sig(
    arch: &ArchSpec,
    name: &str,
    protos: &BTreeMap<String, RawProto>,
    tbl_entries: &BTreeMap<(&'static str, String), String>,
    uapi_types: &BTreeSet<String>,
) -> Sig {
    let kind = classify_fn_kind(arch, name);

    // 1. Genuinely architecture-specific syscalls (always `core_entry_point: None`).
    if let Some(sig) = arch_specific_sig(arch, name, uapi_types) {
        return sig;
    }

    // 2. Check kernel syscall table entry point (`sys_ni_syscall` => unimplemented slot).
    let tbl_ep = tbl_entries.get(&(arch.rust_arch, name.to_string()));
    if let Some(ep) = tbl_ep {
        if ep == "sys_ni_syscall" || ep == "-" {
            return Sig {
                core_entry_point: Some("sys_ni_syscall".into()),
                params: Vec::new(),
                kind: FnKind::UnsafeSys,
                deprecated_ni: true,
            };
        }
    }

    // 3. Determine candidate `include/linux/syscalls.h` entry point(s).
    let mut candidates: Vec<String> = Vec::new();
    if let Some(ep) = tbl_ep {
        let stripped = ep
            .strip_prefix("sys_")
            .or_else(|| ep.strip_prefix("__x64_sys_"))
            .or_else(|| ep.strip_prefix("__arm64_sys_"))
            .or_else(|| ep.strip_prefix("__s390x_sys_"))
            .or_else(|| ep.strip_prefix("ksys_"))
            .unwrap_or(ep);
        candidates.push(stripped.to_string());
    }
    candidates.push(name.to_string());

    // Canonical Linux entry-point aliases from `kernel/` & `fs/`
    match name {
        "stat" => candidates.push("newstat".into()),
        "fstat" => candidates.push("newfstat".into()),
        "lstat" => candidates.push("newlstat".into()),
        "uname" => candidates.push("newuname".into()),
        "umount" => candidates.push("oldumount".into()),
        "sendfile" if arch.bits == 64 => candidates.push("sendfile64".into()),
        "_newselect" => candidates.push("select".into()),
        "_llseek" => candidates.push("llseek".into()),
        "sigaction" => candidates.push("rt_sigaction".into()),
        "sigprocmask" => candidates.push("rt_sigprocmask".into()),
        "mmap2" => candidates.push("mmap_pgoff".into()),
        "readdir" => candidates.push("old_readdir".into()),
        "getrlimit" if arch.bits == 32 => candidates.push("old_getrlimit".into()),
        "oldfstat" => candidates.push("fstat".into()),
        "oldstat" => candidates.push("stat".into()),
        "oldlstat" => candidates.push("lstat".into()),
        "olduname" | "oldolduname" => candidates.push("olduname".into()),
        "ugetrlimit" => candidates.push("getrlimit".into()),
        "chown32" => candidates.push("chown".into()),
        "lchown32" => candidates.push("lchown".into()),
        "fchown32" => candidates.push("fchown".into()),
        "getuid32" => candidates.push("getuid".into()),
        "getgid32" => candidates.push("getgid".into()),
        "geteuid32" => candidates.push("geteuid".into()),
        "getegid32" => candidates.push("getegid".into()),
        "setreuid32" => candidates.push("setreuid".into()),
        "setregid32" => candidates.push("setregid".into()),
        "getgroups32" => candidates.push("getgroups".into()),
        "setgroups32" => candidates.push("setgroups".into()),
        "setresuid32" => candidates.push("setresuid".into()),
        "getresuid32" => candidates.push("getresuid".into()),
        "setresgid32" => candidates.push("setresgid".into()),
        "getresgid32" => candidates.push("getresgid".into()),
        "setuid32" => candidates.push("setuid".into()),
        "setgid32" => candidates.push("setgid".into()),
        "setfsuid32" => candidates.push("setfsuid".into()),
        "setfsgid32" => candidates.push("setfsgid".into()),
        "time" if arch.bits == 32 => candidates.push("time32".into()),
        "stime" if arch.bits == 32 => candidates.push("stime32".into()),
        "utime" if arch.bits == 32 => candidates.push("utime32".into()),
        "utimes" if arch.bits == 32 => candidates.push("utimes_time32".into()),
        "futimesat" if arch.bits == 32 => candidates.push("futimesat_time32".into()),
        "utimensat" if arch.bits == 32 => candidates.push("utimensat_time32".into()),
        "utimensat_time64" => candidates.push("utimensat".into()),
        "nanosleep" if arch.bits == 32 => candidates.push("nanosleep_time32".into()),
        "clock_settime" if arch.bits == 32 => candidates.push("clock_settime32".into()),
        "clock_settime64" => candidates.push("clock_settime".into()),
        "clock_gettime" if arch.bits == 32 => candidates.push("clock_gettime32".into()),
        "clock_gettime64" => candidates.push("clock_gettime".into()),
        "clock_getres" if arch.bits == 32 => candidates.push("clock_getres_time32".into()),
        "clock_getres_time64" => candidates.push("clock_getres".into()),
        "clock_nanosleep" if arch.bits == 32 => candidates.push("clock_nanosleep_time32".into()),
        "clock_nanosleep_time64" => candidates.push("clock_nanosleep".into()),
        "clock_adjtime" if arch.bits == 32 => candidates.push("clock_adjtime32".into()),
        "clock_adjtime64" => candidates.push("clock_adjtime".into()),
        "timer_settime" if arch.bits == 32 => candidates.push("timer_settime32".into()),
        "timer_settime64" => candidates.push("timer_settime".into()),
        "timer_gettime" if arch.bits == 32 => candidates.push("timer_gettime32".into()),
        "timer_gettime64" => candidates.push("timer_gettime".into()),
        "timerfd_settime" if arch.bits == 32 => candidates.push("timerfd_settime32".into()),
        "timerfd_settime64" => candidates.push("timerfd_settime".into()),
        "timerfd_gettime" if arch.bits == 32 => candidates.push("timerfd_gettime32".into()),
        "timerfd_gettime64" => candidates.push("timerfd_gettime".into()),
        "futex" if arch.bits == 32 => candidates.push("futex_time32".into()),
        "futex_time64" => candidates.push("futex".into()),
        "pselect6" if arch.bits == 32 => candidates.push("pselect6_time32".into()),
        "pselect6_time64" => candidates.push("pselect6".into()),
        "ppoll" if arch.bits == 32 => candidates.push("ppoll_time32".into()),
        "ppoll_time64" => candidates.push("ppoll".into()),
        "recvmmsg" if arch.bits == 32 => candidates.push("recvmmsg_time32".into()),
        "recvmmsg_time64" => candidates.push("recvmmsg".into()),
        "mq_timedsend" if arch.bits == 32 => candidates.push("mq_timedsend_time32".into()),
        "mq_timedsend_time64" => candidates.push("mq_timedsend".into()),
        "mq_timedreceive" if arch.bits == 32 => candidates.push("mq_timedreceive_time32".into()),
        "mq_timedreceive_time64" => candidates.push("mq_timedreceive".into()),
        "rt_sigtimedwait" if arch.bits == 32 => candidates.push("rt_sigtimedwait_time32".into()),
        "rt_sigtimedwait_time64" => candidates.push("rt_sigtimedwait".into()),
        "sched_rr_get_interval" if arch.bits == 32 => {
            candidates.push("sched_rr_get_interval_time32".into())
        }
        "sched_rr_get_interval_time64" => candidates.push("sched_rr_get_interval".into()),
        "semtimedop" if arch.bits == 32 => candidates.push("semtimedop_time32".into()),
        "semtimedop_time64" => candidates.push("semtimedop".into()),
        "io_pgetevents" if arch.bits == 32 => candidates.push("io_pgetevents_time32".into()),
        "io_pgetevents_time64" => candidates.push("io_pgetevents".into()),
        "io_getevents" if arch.bits == 32 => candidates.push("io_getevents_time32".into()),
        _ => {}
    }

    for cand in &candidates {
        if let Some(raw) = protos.get(cand) {
            let mut params = Vec::with_capacity(raw.params.len());
            for (idx, (c_ty, p_name)) in raw.params.iter().enumerate() {
                let (rust_ty, is_64bit_int) = map_c_type(c_ty, uapi_types);
                let pname = if p_name.is_empty() {
                    format!("arg{idx}")
                } else {
                    sanitize_param_name(p_name)
                };
                params.push(Param {
                    name: pname,
                    rust_ty,
                    is_64bit_int,
                });
            }

            // On 32-bit, if splitting 64-bit args exceeds 6 registers (e.g. `sync_file_range`
            // on arm/riscv32 where alignment pushes past 6 regs — kernel uses `sync_file_range2`),
            // keep it arch-specific with raw register slots.
            if arch.bits == 32 && expanded_reg_count(arch, &params) > 6 {
                return Sig {
                    core_entry_point: None,
                    params: (0..6)
                        .map(|i| Param {
                            name: format!("arg{i}"),
                            rust_ty: "c_ulong".into(),
                            is_64bit_int: false,
                        })
                        .collect(),
                    kind,
                    deprecated_ni: false,
                };
            }

            return Sig {
                core_entry_point: Some(format!("sys_{cand}")),
                params,
                kind,
                deprecated_ni: false,
            };
        }
    }

    // Never silently emit an empty stub for an unresolved active syscall!
    panic!(
        "Unresolved active syscall `{name}` on `{}` (tbl_ep={tbl_ep:?}, candidates={candidates:?}) — refusing to emit silent fallback stub",
        arch.rust_arch
    );
}

fn expanded_reg_count(arch: &ArchSpec, params: &[Param]) -> usize {
    let align_pairs = arch.bits == 32 && matches!(arch.rust_arch, "arm" | "riscv32");
    let mut n = 0;
    for p in params {
        if arch.bits == 32 && p.is_64bit_int {
            if align_pairs && n % 2 == 1 {
                n += 1;
            }
            n += 2;
        } else {
            n += 1;
        }
    }
    n
}

fn p(name: &str, ty: &str) -> Param {
    Param {
        name: name.into(),
        rust_ty: ty.into(),
        is_64bit_int: false,
    }
}

fn p64(name: &str, ty: &str) -> Param {
    Param {
        name: name.into(),
        rust_ty: ty.into(),
        is_64bit_int: true,
    }
}

/// Genuinely architecture-specific or arch-divergent syscalls (defined in `arch/<arch>/`).
fn arch_specific_sig(
    arch: &ArchSpec,
    name: &str,
    uapi_types: &BTreeSet<String>,
) -> Option<Sig> {
    match name {
        "mmap" => {
            if arch.bits == 64 {
                // Standard 64-bit `ksys_mmap_pgoff` — conceptually shared across all 64-bit archs!
                Some(Sig {
                    core_entry_point: Some("ksys_mmap_64".into()),
                    params: vec![
                        p("addr", "MutablePointer<c_void>"),
                        p("length", "abi::size_t"),
                        p("prot", "c_int"),
                        p("flags", "c_int"),
                        p("fd", "c_int"),
                        p("offset", "abi::off_t"),
                    ],
                    kind: FnKind::UnsafePtr,
                    deprecated_ni: false,
                })
            } else {
                // Legacy 32-bit `old_mmap(struct mmap_arg_struct *)`
                Some(Sig {
                    core_entry_point: None,
                    params: vec![p("arg", "Pointer<c_void>")],
                    kind: FnKind::UnsafePtr,
                    deprecated_ni: false,
                })
            }
        }
        "mmap2" => Some(Sig {
            core_entry_point: Some("sys_mmap_pgoff".into()),
            params: vec![
                p("addr", "MutablePointer<c_void>"),
                p("length", "abi::size_t"),
                p("prot", "c_int"),
                p("flags", "c_int"),
                p("fd", "c_int"),
                p("pgoffset", "c_ulong"),
            ],
            kind: FnKind::UnsafePtr,
            deprecated_ni: false,
        }),
        "clone" => {
            // Linux `kernel/fork.c` compiles 3 genuinely distinct ABI variants:
            // - default (`x86_64`): (flags, newsp, parent_tid, child_tid, tls)
            // - CONFIG_CLONE_BACKWARDS2 (`s390x`): (newsp, flags, parent_tid, child_tid, tls)
            // - CONFIG_CLONE_BACKWARDS (`aarch64`, `riscv*`, `loongarch64`, `x86`, `arm`):
            //   (flags, newsp, parent_tid, tls, child_tid)
            let params = match arch.rust_arch {
                "s390x" => vec![
                    p("newsp", "MutablePointer<c_void>"),
                    p("flags", "c_ulong"),
                    p("parent_tidptr", "MutablePointer<c_int>"),
                    p("child_tidptr", "MutablePointer<c_int>"),
                    p("tls", "c_ulong"),
                ],
                "x86_64" => vec![
                    p("flags", "c_ulong"),
                    p("newsp", "MutablePointer<c_void>"),
                    p("parent_tidptr", "MutablePointer<c_int>"),
                    p("child_tidptr", "MutablePointer<c_int>"),
                    p("tls", "c_ulong"),
                ],
                _ => vec![
                    p("flags", "c_ulong"),
                    p("newsp", "MutablePointer<c_void>"),
                    p("parent_tidptr", "MutablePointer<c_int>"),
                    p("tls", "c_ulong"),
                    p("child_tidptr", "MutablePointer<c_int>"),
                ],
            };
            Some(Sig {
                core_entry_point: None,
                params,
                kind: FnKind::UnsafeSys,
                deprecated_ni: false,
            })
        }
        "rt_sigreturn" | "sigreturn" => Some(Sig {
            core_entry_point: None,
            params: vec![],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "arch_prctl" => Some(Sig {
            core_entry_point: None,
            params: vec![p("option", "c_int"), p("arg2", "c_ulong")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "modify_ldt" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("func", "c_int"),
                p("ptr", "MutablePointer<c_void>"),
                p("bytecount", "c_ulong"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "iopl" => Some(Sig {
            core_entry_point: None,
            params: vec![p("level", "c_uint")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "ioperm" => Some(Sig {
            core_entry_point: None,
            params: vec![p("from", "c_ulong"), p("num", "c_ulong"), p("turn_on", "c_int")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "set_thread_area" | "get_thread_area" => Some(Sig {
            core_entry_point: None,
            params: vec![p("u_info", "MutablePointer<c_void>")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "riscv_flush_icache" => Some(Sig {
            core_entry_point: None,
            params: vec![p("start", "c_ulong"), p("end", "c_ulong"), p("flags", "c_ulong")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "riscv_hwprobe" => {
            let pair_ty = if uapi_types.contains("riscv_hwprobe") {
                "MutablePointer<abi::riscv_hwprobe>"
            } else {
                "MutablePointer<c_void>"
            };
            Some(Sig {
                core_entry_point: None,
                params: vec![
                    p("pairs", pair_ty),
                    p("pair_count", "abi::size_t"),
                    p("cpu_count", "abi::size_t"),
                    p("cpus", "MutablePointer<c_ulong>"),
                    p("flags", "c_uint"),
                ],
                kind: FnKind::UnsafeSys,
                deprecated_ni: false,
            })
        }
        "arm_fadvise64_64" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("fd", "c_int"),
                p("advice", "c_int"),
                p64("offset", "abi::loff_t"),
                p64("len", "abi::loff_t"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "arm_sync_file_range" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("fd", "c_int"),
                p("flags", "c_uint"),
                p64("offset", "abi::loff_t"),
                p64("nbytes", "abi::loff_t"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "vm86old" => Some(Sig {
            core_entry_point: None,
            params: vec![p("info", "MutablePointer<c_void>")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "vm86" => Some(Sig {
            core_entry_point: None,
            params: vec![p("fn_code", "c_ulong"), p("v86", "MutablePointer<c_void>")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "ipc" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("call", "c_uint"),
                p("first", "c_int"),
                p("second", "c_ulong"),
                p("third", "c_ulong"),
                p("ptr", "MutablePointer<c_void>"),
                p("fifth", "c_long"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "socketcall" => Some(Sig {
            core_entry_point: None,
            params: vec![p("call", "c_int"), p("args", "MutablePointer<c_ulong>")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "map_shadow_stack" => Some(Sig {
            core_entry_point: None,
            params: vec![p("addr", "c_ulong"), p("size", "c_ulong"), p("flags", "c_uint")],
            kind: FnKind::UnsafePtr,
            deprecated_ni: false,
        }),
        "uretprobe" | "uprobe" => Some(Sig {
            core_entry_point: None,
            params: vec![],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "s390_pci_mmio_write" | "s390_pci_mmio_read" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("mmio_addr", "c_ulong"),
                p("user_buffer", "MutablePointer<c_void>"),
                p("length", "abi::size_t"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "s390_runtime_instr" => Some(Sig {
            core_entry_point: None,
            params: vec![p("command", "c_int"), p("signum", "c_int")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "s390_sthyi" => Some(Sig {
            core_entry_point: None,
            params: vec![
                p("function_code", "c_ulong"),
                p("resp_buffer", "MutablePointer<c_void>"),
                p("return_code", "MutablePointer<u64>"),
                p("flags", "c_ulong"),
            ],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        "s390_guarded_storage" => Some(Sig {
            core_entry_point: None,
            params: vec![p("command", "c_int"), p("gs_cb", "MutablePointer<c_void>")],
            kind: FnKind::UnsafeSys,
            deprecated_ni: false,
        }),
        _ => None,
    }
}

/// Parses `asmlinkage long sys_<name>(...);` declarations from a Linux kernel header.
fn parse_syscalls_h(path: &Path) -> BTreeMap<String, RawProto> {
    let text = fs::read_to_string(path).expect("read syscalls.h");
    let clean = strip_all_comments(&text);

    let mut map = BTreeMap::new();
    let mut rest = clean.as_str();
    while let Some(pos) = rest.find("asmlinkage long sys_") {
        rest = &rest[pos + "asmlinkage long sys_".len()..];
        let Some(semi) = rest.find(';') else {
            break;
        };
        let decl = &rest[..semi];
        rest = &rest[semi + 1..];

        let Some(lp) = decl.find('(') else {
            continue;
        };
        let Some(rp) = decl.rfind(')') else {
            continue;
        };
        let fn_name = decl[..lp].trim();
        if fn_name.is_empty() || !fn_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let params_raw = decl[lp + 1..rp].trim();
        let params = parse_c_param_list(params_raw);
        map.entry(fn_name.to_string()).or_insert(RawProto { params });
    }
    map
}

fn strip_all_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn parse_c_param_list(params_raw: &str) -> Vec<(String, String)> {
    let trimmed = params_raw.trim();
    if trimmed.is_empty() || trimmed == "void" {
        return Vec::new();
    }
    let mut result = Vec::new();
    for raw_part in trimmed.split(',') {
        let part = raw_part
            .replace("__user", " ")
            .replace("__force", " ")
            .replace("restrict", " ");
        let tokens: Vec<&str> = part.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        let mut flat: Vec<String> = Vec::new();
        for tok in tokens {
            let mut cur = String::new();
            for ch in tok.chars() {
                if ch == '*' {
                    if !cur.is_empty() {
                        flat.push(std::mem::take(&mut cur));
                    }
                    flat.push("*".into());
                } else {
                    cur.push(ch);
                }
            }
            if !cur.is_empty() {
                flat.push(cur);
            }
        }

        let (ty_tokens, name) = if let Some(last) = flat.last() {
            if last == "*" || is_c_type_keyword(last) || flat.len() == 1 {
                (flat.as_slice(), String::new())
            } else {
                let clean_name = last.split('[').next().unwrap_or(last).to_string();
                let mut ty_vec = flat[..flat.len() - 1].to_vec();
                if last.contains('[') {
                    ty_vec.push("*".into());
                }
                result.push((ty_vec.join(" "), clean_name));
                continue;
            }
        } else {
            continue;
        };

        result.push((ty_tokens.join(" "), name));
    }
    result
}

fn is_c_type_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "const"
            | "struct"
            | "union"
            | "enum"
            | "size_t"
            | "ssize_t"
            | "loff_t"
            | "off_t"
            | "pid_t"
            | "uid_t"
            | "gid_t"
            | "umode_t"
            | "mode_t"
            | "u32"
            | "u64"
            | "s32"
            | "s64"
            | "__u32"
            | "__u64"
            | "__s32"
            | "__s64"
            | "aio_context_t"
            | "clockid_t"
            | "timer_t"
            | "mqd_t"
            | "key_t"
            | "qid_t"
            | "key_serial_t"
            | "cap_user_header_t"
            | "cap_user_data_t"
            | "rwf_t"
            | "sigset_t"
            | "old_sigset_t"
            | "compat_ulong_t"
            | "old_uid_t"
            | "old_gid_t"
    )
}

/// Maps a normalized C type from `syscalls.h` into its exact kernel C ABI Rust type
/// (`core::ffi::*`, `uapi::size_t`, `uapi::ssize_t`, `uapi::*`), plus whether it is
/// a 64-bit integer value requiring register-pair splitting on 32-bit architectures.
fn map_c_type(c_ty: &str, uapi_types: &BTreeSet<String>) -> (String, bool) {
    let toks: Vec<&str> = c_ty.split_whitespace().collect();
    let ptr_depth = toks.iter().filter(|&&t| t == "*").count();

    if ptr_depth >= 2 {
        if toks.contains(&"char") {
            return ("Pointer<Pointer<c_char>>".into(), false);
        }
        return ("MutablePointer<MutablePointer<c_void>>".into(), false);
    }

    if ptr_depth == 1 {
        let is_const = toks.first().copied() == Some("const");
        let ptr_wrapper = if is_const { "Pointer" } else { "MutablePointer" };

        let base_toks: Vec<&str> = toks
            .iter()
            .copied()
            .filter(|&t| !matches!(t, "const" | "*" | "struct" | "union" | "enum"))
            .collect();
        let base = base_toks.join(" ");

        let pointee = match base.as_str() {
            "void" => "c_void".to_string(),
            "char" => "c_char".to_string(),
            "unsigned char" | "u8" | "__u8" => "u8".to_string(),
            "int" | "s32" | "__s32" | "int32_t" => "c_int".to_string(),
            "unsigned int" | "unsigned" | "u32" | "__u32" | "uint32_t" => "c_uint".to_string(),
            "long" => "c_long".to_string(),
            "unsigned long" => "c_ulong".to_string(),
            "u64" | "__u64" | "uint64_t" | "unsigned long long" => "u64".to_string(),
            "s64" | "__s64" | "int64_t" | "long long" => "i64".to_string(),
            "size_t" => "abi::size_t".to_string(),
            "ssize_t" => "abi::ssize_t".to_string(),
            "loff_t" => "abi::loff_t".to_string(),
            "off_t" => "abi::off_t".to_string(),
            "pid_t" => "abi::pid_t".to_string(),
            "uid_t" => "abi::uid_t".to_string(),
            "gid_t" => "abi::gid_t".to_string(),
            "old_uid_t" | "old_gid_t" => "u16".to_string(),
            "timer_t" => "abi::timer_t".to_string(),
            "aio_context_t" => "abi::aio_context_t".to_string(),
            "user_msghdr" => {
                if uapi_types.contains("msghdr") {
                    "abi::msghdr".to_string()
                } else {
                    "c_void".to_string()
                }
            }
            "siginfo" => {
                if uapi_types.contains("siginfo_t") {
                    "abi::siginfo_t".to_string()
                } else {
                    "c_void".to_string()
                }
            }
            other => {
                if uapi_types.contains(other) {
                    format!("abi::{other}")
                } else {
                    "c_void".to_string()
                }
            }
        };

        return (format!("{ptr_wrapper}<{pointee}>"), false);
    }

    let base_toks: Vec<&str> = toks
        .iter()
        .copied()
        .filter(|&t| !matches!(t, "const" | "struct" | "union" | "enum"))
        .collect();
    let base = base_toks.join(" ");

    match base.as_str() {
        "int" | "s32" | "__s32" | "int32_t" => ("c_int".into(), false),
        "unsigned int" | "unsigned" | "u32" | "__u32" | "uint32_t" | "qid_t" | "rwf_t"
        | "key_serial_t" => ("c_uint".into(), false),
        "short" | "s16" | "__s16" => ("c_short".into(), false),
        "unsigned short" | "u16" | "__u16" | "old_uid_t" | "old_gid_t" => ("c_ushort".into(), false),
        "char" => ("c_char".into(), false),
        "unsigned char" | "u8" | "__u8" => ("u8".into(), false),
        "long" => ("c_long".into(), false),
        "unsigned long" => ("c_ulong".into(), false),
        "size_t" => ("abi::size_t".into(), false),
        "ssize_t" => ("abi::ssize_t".into(), false),
        "u64" | "__u64" | "uint64_t" | "unsigned long long" => ("u64".into(), true),
        "s64" | "__s64" | "int64_t" | "long long" => ("i64".into(), true),
        "loff_t" => ("abi::loff_t".into(), true),
        "off_t" => ("abi::off_t".into(), false),
        "pid_t" => ("abi::pid_t".into(), false),
        "uid_t" => ("abi::uid_t".into(), false),
        "gid_t" => ("abi::gid_t".into(), false),
        "umode_t" | "mode_t" => ("abi::mode_t".into(), false),
        "clockid_t" => ("abi::clockid_t".into(), false),
        "timer_t" => ("abi::timer_t".into(), false),
        "mqd_t" => ("abi::mqd_t".into(), false),
        "key_t" => ("abi::key_t".into(), false),
        "aio_context_t" => ("abi::aio_context_t".into(), false),
        "cap_user_header_t" => {
            if uapi_types.contains("cap_user_header_t") {
                ("abi::cap_user_header_t".into(), false)
            } else {
                ("MutablePointer<c_void>".into(), false)
            }
        }
        "cap_user_data_t" => {
            if uapi_types.contains("cap_user_data_t") {
                ("abi::cap_user_data_t".into(), false)
            } else {
                ("MutablePointer<c_void>".into(), false)
            }
        }
        "old_sigset_t" => ("c_ulong".into(), false),
        "__sighandler_t" | "sighandler_t" => ("Pointer<c_void>".into(), false),
        "__kernel_old_time_t" | "time_t" => ("c_long".into(), false),
        other => {
            if uapi_types.contains(other) {
                (format!("abi::{other}"), false)
            } else {
                ("c_ulong".into(), false)
            }
        }
    }
}

/// Parses Linux `.tbl` files to map `(rust_arch, syscall_name)` -> real kernel entry point.
fn parse_all_syscall_tables(kernel_src: &Path) -> BTreeMap<(&'static str, String), String> {
    let mut map = BTreeMap::new();

    let tables: &[(&str, &str, &[&str])] = &[
        (
            "x86_64",
            "arch/x86/entry/syscalls/syscall_64.tbl",
            &["common", "64"],
        ),
        (
            "x86",
            "arch/x86/entry/syscalls/syscall_32.tbl",
            &["i386"],
        ),
        (
            "aarch64",
            "arch/arm64/tools/syscall_64.tbl",
            &["common", "64", "rlimit", "renameat", "memfd_secret"],
        ),
        ("arm", "arch/arm/tools/syscall.tbl", &["common", "eabi"]),
        (
            "s390x",
            "arch/s390/kernel/syscalls/syscall.tbl",
            &["common", "64"],
        ),
        (
            "riscv64",
            "scripts/syscall.tbl",
            &["common", "64", "rlimit", "memfd_secret"],
        ),
        (
            "riscv32",
            "scripts/syscall.tbl",
            &["common", "32", "time32", "stat64", "rlimit", "memfd_secret"],
        ),
        (
            "loongarch64",
            "scripts/syscall.tbl",
            &["common", "64", "memfd_secret"],
        ),
    ];

    for &(rust_arch, rel_path, abis) in tables {
        let full = kernel_src.join(rel_path);
        if !full.exists() {
            continue;
        }
        let text = fs::read_to_string(&full).expect("read syscall.tbl");
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 {
                let abi = cols[1];
                if abis.contains(&abi) {
                    let name = cols[2].to_string();
                    let ep = cols.get(3).copied().unwrap_or("sys_ni_syscall").to_string();
                    map.insert((rust_arch, name), ep);
                }
            }
        }
    }

    map
}

fn scan_defined_types(uapi_rs: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in uapi_rs.lines() {
        let trimmed = line.trim();
        for prefix in ["pub struct ", "pub union ", "pub enum ", "pub type "] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    set.insert(ident);
                }
            }
        }
    }
    set
}

fn sanitize_param_name(name: &str) -> String {
    match name {
        "type" => "kind".into(),
        "in" => "input".into(),
        "match" => "pat".into(),
        "loop" => "loop_val".into(),
        "move" => "mv".into(),
        "mod" => "module".into(),
        "ref" => "rref".into(),
        "fn" => "func".into(),
        "use" => "usage".into(),
        "where" => "wh".into(),
        "async" => "is_async".into(),
        "await" => "aw".into(),
        "dyn" => "dyn_val".into(),
        "try" => "try_val".into(),
        "gen" => "gen_val".into(),
        "box" => "bx".into(),
        "self" => "this".into(),
        "super" => "sup".into(),
        "crate" => "krate".into(),
        "struct" => "st".into(),
        "enum" => "en".into(),
        "unsafe" => "uns".into(),
        "pub" => "p".into(),
        "mut" => "m".into(),
        "const" => "c".into(),
        "static" => "st".into(),
        "let" => "l".into(),
        "if" => "cond".into(),
        "else" => "el".into(),
        "for" => "f".into(),
        "while" => "w".into(),
        "break" => "brk".into(),
        "continue" => "cont".into(),
        "return" => "ret".into(),
        "yield" => "yld".into(),
        other => other.to_string(),
    }
}
