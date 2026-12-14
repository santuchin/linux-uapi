//! `cargo xtask` — generates `linux-uapi` syscall numbers, UAPI types/constants,
//! Layer 2 `sys::*` wrappers, and GCC ABI verification tests directly from the
//! official Linux kernel source tree (`torvalds/linux`).

mod arch_spec;
mod gen_abi;
mod gen_nr;
mod gen_sys;
mod kernel;
mod verify_abi;

use std::collections::BTreeMap;
use std::env;

use arch_spec::ARCHES;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("all");
    let force_headers = args.iter().any(|a| a == "--force-headers");

    let workspace = kernel::workspace_root();
    let linux_tag = kernel::resolve_linux_tag();
    eprintln!("[xtask] Target Linux kernel release: {linux_tag}");
    let kernel_src = kernel::ensure_kernel_source(&linux_tag);

    match cmd {
        "headers" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, true);
        }
        "nr" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, force_headers);
            for arch in ARCHES {
                let entries = gen_nr::extract_syscalls(arch, &linux_tag);
                gen_nr::write_nr_rs(&workspace, arch, &linux_tag, &entries);
            }
        }
        "abi" | "uapi" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, force_headers);
            for arch in ARCHES {
                gen_abi::generate_abi(&workspace, &kernel_src, arch, &linux_tag);
            }
        }
        "sys" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, force_headers);
            let mut all_nrs = BTreeMap::new();
            for arch in ARCHES {
                let entries = gen_nr::extract_syscalls(arch, &linux_tag);
                all_nrs.insert(arch.rust_arch, entries);
            }
            gen_sys::generate_all_sys(&workspace, &kernel_src, &linux_tag, &all_nrs);
        }
        "verify-abi" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, force_headers);
            verify_abi::generate_abi_test(&workspace, &linux_tag);
        }
        "all" => {
            kernel::install_all_headers(&kernel_src, &linux_tag, force_headers);
            let mut all_nrs = BTreeMap::new();
            for arch in ARCHES {
                let entries = gen_nr::extract_syscalls(arch, &linux_tag);
                gen_nr::write_nr_rs(&workspace, arch, &linux_tag, &entries);
                all_nrs.insert(arch.rust_arch, entries);
            }
            for arch in ARCHES {
                gen_abi::generate_abi(&workspace, &kernel_src, arch, &linux_tag);
            }
            gen_sys::generate_all_sys(&workspace, &kernel_src, &linux_tag, &all_nrs);
            verify_abi::generate_abi_test(&workspace, &linux_tag);
            eprintln!("[xtask] All generation stages completed successfully for Linux {linux_tag}!");
        }
        other => {
            eprintln!(
                "Usage: cargo xtask <all|headers|nr|abi|sys|verify-abi> [--force-headers]\nUnknown command: {other}"
            );
            std::process::exit(1);
        }
    }
}
