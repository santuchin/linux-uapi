//! Linux kernel source discovery, sparse checkout, and `make headers_install`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::arch_spec::ARCHES;

/// Official Linux kernel git repository.
pub const LINUX_GIT_URL: &str = "https://github.com/torvalds/linux.git";

/// Returns the workspace root directory (`linux-uapi/`).
pub fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("xtask must live directly under workspace root")
        .to_path_buf()
}

/// Returns the user's cache directory (`~/.cache/linux-uapi-src`).
fn cache_base() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".cache")
    } else {
        env::temp_dir()
    }
}

/// Parses a stable mainline Linux release tag strictly matching `v<major>.<minor>`
/// (excluding `-rc*` release candidates and non-numeric suffixes).
fn parse_stable_tag(tag: &str) -> Option<(u32, u32)> {
    let rest = tag.strip_prefix('v')?;
    let (maj_s, min_s) = rest.split_once('.')?;
    if maj_s.is_empty()
        || min_s.is_empty()
        || !maj_s.bytes().all(|b| b.is_ascii_digit())
        || !min_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((maj_s.parse().ok()?, min_s.parse().ok()?))
}

/// Reads `VERSION` and `PATCHLEVEL` (and non-zero `SUBLEVEL`) from a local kernel `Makefile`.
fn read_tag_from_makefile(kernel_src: &Path) -> Option<String> {
    let text = fs::read_to_string(kernel_src.join("Makefile")).ok()?;
    let mut version: Option<u32> = None;
    let mut patchlevel: Option<u32> = None;
    let mut sublevel: Option<u32> = None;
    for line in text.lines().take(20) {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "VERSION" => version = v.trim().parse().ok(),
                "PATCHLEVEL" => patchlevel = v.trim().parse().ok(),
                "SUBLEVEL" => sublevel = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    match (version, patchlevel, sublevel) {
        (Some(v), Some(p), Some(s)) if s > 0 => Some(format!("v{v}.{p}.{s}")),
        (Some(v), Some(p), _) => Some(format!("v{v}.{p}")),
        _ => None,
    }
}

/// Resolves the target Linux kernel tag automatically:
/// 1. Explicit `LINUX_TAG` environment variable (if set and non-empty).
/// 2. `LINUX_SRC` local kernel `Makefile` / `git describe` (if `LINUX_SRC` is set).
/// 3. Latest stable mainline `v<major>.<minor>` tag from `torvalds/linux` via `git ls-remote`
///    (falling back to the highest cached tag in `~/.cache/linux-uapi-src` when offline).
pub fn resolve_linux_tag() -> String {
    if let Ok(tag) = env::var("LINUX_TAG") {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    if let Ok(src) = env::var("LINUX_SRC") {
        let p = PathBuf::from(src);
        if let Some(tag) = read_tag_from_makefile(&p) {
            return tag;
        }
        if let Ok(out) = Command::new("git")
            .current_dir(&p)
            .args(["describe", "--tags", "--abbrev=0"])
            .output()
        {
            if out.status.success() {
                let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !t.is_empty() {
                    return t;
                }
            }
        }
        return "custom".to_string();
    }

    if let Ok(out) = Command::new("git")
        .args(["ls-remote", "--tags", "--refs", LINUX_GIT_URL])
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut best: Option<((u32, u32), String)> = None;
            for line in stdout.lines() {
                if let Some((_, ref_name)) = line.split_once('\t') {
                    if let Some(tag) = ref_name.strip_prefix("refs/tags/") {
                        if let Some(ver) = parse_stable_tag(tag) {
                            if best.as_ref().map_or(true, |(bver, _)| ver > *bver) {
                                best = Some((ver, tag.to_string()));
                            }
                        }
                    }
                }
            }
            if let Some((_, tag)) = best {
                return tag;
            }
        }
    }

    // Offline fallback: pick highest cached stable tag in `~/.cache/linux-uapi-src`.
    let src_cache = cache_base().join("linux-uapi-src");
    if let Ok(entries) = fs::read_dir(&src_cache) {
        let mut best: Option<((u32, u32), String)> = None;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(ver) = parse_stable_tag(name) {
                    if best.as_ref().map_or(true, |(bver, _)| ver > *bver) {
                        best = Some((ver, name.to_string()));
                    }
                }
            }
        }
        if let Some((_, tag)) = best {
            return tag;
        }
    }

    panic!(
        "Could not resolve latest stable Linux tag from {LINUX_GIT_URL} and no cached tree found in {}. \
         Set LINUX_TAG=vX.Y or LINUX_SRC=/path/to/linux.",
        src_cache.display()
    );
}

/// Ensures the official Linux kernel source tree at `linux_tag` is present
/// (either via `$LINUX_SRC` or sparse-cloned into `~/.cache/linux-uapi-src/<tag>`).
pub fn ensure_kernel_source(linux_tag: &str) -> PathBuf {
    if let Ok(src) = env::var("LINUX_SRC") {
        let p = PathBuf::from(src);
        assert!(
            p.join("include/linux/syscalls.h").exists(),
            "LINUX_SRC={} does not look like a Linux kernel source tree",
            p.display()
        );
        return p;
    }

    let dir = cache_base().join("linux-uapi-src").join(linux_tag);
    if !dir.join("include/linux/syscalls.h").exists() {
        eprintln!(
            "[xtask] Sparse-cloning torvalds/linux ({linux_tag}) into {} ...",
            dir.display()
        );
        fs::create_dir_all(dir.parent().unwrap()).expect("create cache dir");

        if !dir.join(".git").exists() {
            run_ok(Command::new("git").args([
                "clone",
                "--depth",
                "1",
                "--branch",
                linux_tag,
                "--filter=blob:none",
                "--sparse",
                LINUX_GIT_URL,
                dir.to_str().unwrap(),
            ]));
        }

        run_ok(Command::new("git").current_dir(&dir).args([
            "sparse-checkout",
            "set",
            "--cone",
            "include/uapi",
            "include/linux",
            "scripts",
            "tools/include",
            "usr",
            "arch/x86",
            "arch/arm64",
            "arch/arm",
            "arch/riscv",
            "arch/loongarch",
            "arch/s390",
            "arch/powerpc",
        ]));
    }
    dir
}

/// Returns the path where `make headers_install ARCH=<linux_arch>` puts `include/`.
pub fn hdr_dir(linux_tag: &str, linux_arch: &str) -> PathBuf {
    cache_base()
        .join("linux-uapi-hdrs")
        .join(linux_tag)
        .join(linux_arch)
}

/// Runs `make headers_install` out-of-tree for every unique Linux kernel arch in [`ARCHES`].
pub fn install_all_headers(kernel_src: &Path, linux_tag: &str, force: bool) {
    let mut unique_archs = BTreeSet::new();
    for arch in ARCHES {
        unique_archs.insert(arch.linux_arch);
    }

    // Ensure the source tree itself is clean so `O=...` out-of-tree builds never complain.
    // NEVER run `git clean` on a user-supplied `$LINUX_SRC` tree!
    if kernel_src.join(".config").exists()
        || kernel_src.join("include/config").exists()
        || kernel_src.join("scripts/unifdef").exists()
    {
        let is_managed_cache =
            env::var_os("LINUX_SRC").is_none() && kernel_src.starts_with(cache_base().join("linux-uapi-src"));
        if !is_managed_cache {
            panic!(
                "LINUX_SRC={} contains in-tree build artifacts (.config, include/config, or scripts/unifdef), \
                 which Linux `make O=...` rejects. Please run `make mrproper` in that tree yourself or unset LINUX_SRC.",
                kernel_src.display()
            );
        }
        eprintln!("[xtask] Cleaning dirty managed kernel cache with git clean -fdx ...");
        run_ok(Command::new("git").current_dir(kernel_src).args(["clean", "-fdx", "-q"]));
    }

    for linux_arch in unique_archs {
        let out_hdr = hdr_dir(linux_tag, linux_arch);
        let marker = out_hdr.join("include/linux/version.h");
        if !force && marker.exists() {
            eprintln!("[xtask] Headers for ARCH={linux_arch} already installed at {}", out_hdr.display());
            continue;
        }

        let build_dir = env::temp_dir().join(format!("linux-uapi-kbuild-{linux_tag}-{linux_arch}"));
        let _ = fs::remove_dir_all(&build_dir);
        let _ = fs::remove_dir_all(&out_hdr);
        fs::create_dir_all(&build_dir).expect("create kbuild dir");
        fs::create_dir_all(&out_hdr).expect("create hdr dir");

        eprintln!("[xtask] Running `make headers_install ARCH={linux_arch}` ...");
        run_ok(
            Command::new("make")
                .current_dir(kernel_src)
                .arg("-s")
                .arg(format!("O={}", build_dir.display()))
                .arg(format!("ARCH={linux_arch}"))
                .arg(format!("INSTALL_HDR_PATH={}", out_hdr.display()))
                .arg("headers_install"),
        );

        let _ = fs::remove_dir_all(&build_dir);
    }
}

pub fn run_ok(cmd: &mut Command) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to execute {:?}: {}", cmd, e));
    assert!(status.success(), "command failed ({}): {:?}", status, cmd);
}
