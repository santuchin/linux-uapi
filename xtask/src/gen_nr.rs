//! Extracts exact syscall numbers directly from the kernel's `make headers_install`
//! output (`<asm/unistd*.h>`) using the C preprocessor (`clang -E`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::arch_spec::ArchSpec;
use crate::kernel::hdr_dir;

/// A single syscall entry extracted from the Linux kernel headers.
#[derive(Debug, Clone)]
pub struct SyscallEntry {
    /// Original kernel lowercase name (without `__NR_`), e.g. `"read"`, `"openat2"`.
    pub name: String,
    /// Exact numeric syscall number for this architecture.
    pub number: usize,
}

/// Escapes Rust keywords with `r#` while preserving the exact Linux kernel identifier.
pub fn sanitize_ident(name: &str) -> String {
    match name {
        "as" | "async" | "await" | "box" | "break" | "const" | "continue" | "crate" | "dyn"
        | "else" | "enum" | "extern" | "false" | "fn" | "for" | "gen" | "if" | "impl" | "in"
        | "let" | "loop" | "macro" | "match" | "mod" | "move" | "mut" | "pub" | "ref"
        | "return" | "self" | "Self" | "static" | "struct" | "super" | "trait" | "true"
        | "try" | "type" | "unsafe" | "use" | "where" | "while" | "yield" => {
            format!("r#{name}")
        }
        other => other.to_string(),
    }
}

/// Macro names under `__NR_*` that are metadata/base offsets rather than actual syscalls.
fn is_meta_nr(name: &str) -> bool {
    matches!(
        name,
        "syscalls"
            | "arch_specific_syscall"
            | "SYSCALL_BASE"
            | "SYSCALL_MASK"
            | "OABI_SYSCALL_BASE"
            | "Linux"
            | "Linux_syscalls"
            | "syscall_max"
            | "syscall_compat_max"
            | "available"
    )
}

/// Extracts all `(name, number)` syscall definitions for `arch` directly from
/// the Linux kernel-generated `asm/unistd*.h`.
pub fn extract_syscalls(arch: &ArchSpec, linux_tag: &str) -> Vec<SyscallEntry> {
    let include_dir = hdr_dir(linux_tag, arch.linux_arch).join("include");
    let tmp_dir = std::env::temp_dir().join(format!("linux-uapi-nr-{}", arch.rust_arch));
    let _ = fs::create_dir_all(&tmp_dir);

    // Step 1: Dump all macros defined by the target's unistd header.
    let probe_c = tmp_dir.join("probe.c");
    fs::write(&probe_c, format!("#include <{}>\n", arch.unistd_header)).expect("write probe.c");

    let mut cmd = Command::new("clang");
    cmd.args([
        "-E",
        "-dM",
        "-nostdinc",
        &format!("--target={}", arch.clang_triple),
        "-I",
        include_dir.to_str().unwrap(),
    ]);
    for def in arch.extra_defines {
        cmd.arg(format!("-D{def}"));
    }
    cmd.arg(&probe_c);

    let output = cmd.output().expect("run clang -E -dM");
    assert!(
        output.status.success(),
        "clang -E -dM failed for {}: {}",
        arch.rust_arch,
        String::from_utf8_lossy(&output.stderr)
    );

    let macros = String::from_utf8(output.stdout).expect("utf8");
    let mut nr_names = BTreeSet::new();
    for line in macros.lines() {
        // Format: `#define __NR_<name> <value>`
        if let Some(rest) = line.strip_prefix("#define __NR_") {
            if let Some(name) = rest.split_whitespace().next() {
                if !name.contains('(') && !is_meta_nr(name) {
                    nr_names.insert(name.to_string());
                }
            }
        }
    }

    assert!(
        !nr_names.is_empty(),
        "No __NR_* macros found for {} in {}",
        arch.rust_arch,
        arch.unistd_header
    );

    // Step 2: Expand every discovered `__NR_<name>` via the real C preprocessor.
    let eval_c = tmp_dir.join("eval.c");
    let mut eval_src = format!("#include <{}>\n", arch.unistd_header);
    for name in &nr_names {
        eval_src.push_str(&format!("__UAPI_NR__ {name} = __NR_{name};\n"));
    }
    fs::write(&eval_c, eval_src).expect("write eval.c");

    let mut cmd2 = Command::new("clang");
    cmd2.args([
        "-E",
        "-P",
        "-nostdinc",
        &format!("--target={}", arch.clang_triple),
        "-I",
        include_dir.to_str().unwrap(),
    ]);
    for def in arch.extra_defines {
        cmd2.arg(format!("-D{def}"));
    }
    cmd2.arg(&eval_c);

    let out2 = cmd2.output().expect("run clang -E -P");
    assert!(
        out2.status.success(),
        "clang -E -P failed for {}: {}",
        arch.rust_arch,
        String::from_utf8_lossy(&out2.stderr)
    );

    let expanded = String::from_utf8(out2.stdout).expect("utf8");
    let mut entries = Vec::new();
    for line in expanded.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("__UAPI_NR__ ") {
            let rest = rest.trim_end_matches(';').trim();
            if let Some((name, expr)) = rest.split_once('=') {
                let name = name.trim();
                let expr = expr.trim();
                let number = eval_c_int_expr(expr).unwrap_or_else(|e| {
                    panic!(
                        "Failed to evaluate __NR_{name} = `{expr}` on {}: {e}",
                        arch.rust_arch
                    )
                });
                entries.push(SyscallEntry {
                    name: name.to_string(),
                    number,
                });
            }
        }
    }

    entries.sort_by(|a, b| a.number.cmp(&b.number).then_with(|| a.name.cmp(&b.name)));
    entries
}

/// Writes `src/arch/<rust_arch>/nr.rs`.
pub fn write_nr_rs(
    workspace: &Path,
    arch: &ArchSpec,
    linux_tag: &str,
    entries: &[SyscallEntry],
) {
    let dir = workspace.join("src/arch").join(arch.rust_arch);
    fs::create_dir_all(&dir).expect("create arch dir");
    let out_path = dir.join("nr.rs");

    let mut s = String::with_capacity(entries.len() * 24 + 256);
    s.push_str(&format!(
        "//! Linux `{}` syscall numbers for `{}` (`ARCH={}`).\n",
        linux_tag, arch.rust_arch, arch.linux_arch
    ));
    s.push_str("//!\n");
    s.push_str(&format!(
        "//! Auto-generated by `cargo xtask` directly from `<{}>`.\n",
        arch.unistd_header
    ));
    s.push_str("//! Do not edit manually.\n\n");
    s.push_str("#![allow(dead_code, non_upper_case_globals)]\n\n");
    s.push_str("crate::define_nr! {\n");
    for e in entries {
        let ident = sanitize_ident(&e.name);
        s.push_str(&format!("    {ident} = {},\n", e.number));
    }
    s.push_str("}\n");

    fs::write(&out_path, s).expect("write nr.rs");
    eprintln!(
        "[xtask] Wrote {} ({} syscalls)",
        out_path.display(),
        entries.len()
    );
}

/// Simple recursive-descent evaluator for C integer constant expressions
/// produced by preprocessing `asm/unistd*.h` (e.g. `((0) + 123)`, `(244 + 14)`).
fn eval_c_int_expr(input: &str) -> Result<usize, String> {
    let tokens = tokenize(input)?;
    let mut pos = 0;
    let val = parse_expr(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return Err(format!("trailing tokens at pos {pos}: {:?}", &tokens[pos..]));
    }
    usize::try_from(val).map_err(|_| format!("negative syscall number: {val}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Num(i64),
    Plus,
    Minus,
    Star,
    LParen,
    RParen,
}

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let raw = &s[start..i];
                let trimmed = raw.trim_end_matches(|c: char| matches!(c, 'u' | 'U' | 'l' | 'L'));
                let num = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    i64::from_str_radix(hex, 16)
                } else if trimmed.starts_with('0') && trimmed.len() > 1 {
                    i64::from_str_radix(&trimmed[1..], 8)
                } else {
                    trimmed.parse::<i64>()
                }
                .map_err(|e| format!("invalid integer `{raw}`: {e}"))?;
                out.push(Tok::Num(num));
            }
            other => return Err(format!("unexpected char `{}` in `{s}`", other as char)),
        }
    }
    Ok(out)
}

fn parse_expr(toks: &[Tok], pos: &mut usize) -> Result<i64, String> {
    let mut lhs = parse_term(toks, pos)?;
    while *pos < toks.len() {
        match toks[*pos] {
            Tok::Plus => {
                *pos += 1;
                lhs += parse_term(toks, pos)?;
            }
            Tok::Minus => {
                *pos += 1;
                lhs -= parse_term(toks, pos)?;
            }
            _ => break,
        }
    }
    Ok(lhs)
}

fn parse_term(toks: &[Tok], pos: &mut usize) -> Result<i64, String> {
    let mut lhs = parse_unary(toks, pos)?;
    while *pos < toks.len() {
        if toks[*pos] == Tok::Star {
            *pos += 1;
            lhs *= parse_unary(toks, pos)?;
        } else {
            break;
        }
    }
    Ok(lhs)
}

fn parse_unary(toks: &[Tok], pos: &mut usize) -> Result<i64, String> {
    if *pos >= toks.len() {
        return Err("unexpected end of expression".into());
    }
    match toks[*pos] {
        Tok::Plus => {
            *pos += 1;
            parse_unary(toks, pos)
        }
        Tok::Minus => {
            *pos += 1;
            Ok(-parse_unary(toks, pos)?)
        }
        Tok::LParen => {
            *pos += 1;
            let v = parse_expr(toks, pos)?;
            if *pos >= toks.len() || toks[*pos] != Tok::RParen {
                return Err("missing closing paren".into());
            }
            *pos += 1;
            Ok(v)
        }
        Tok::Num(n) => {
            *pos += 1;
            Ok(n)
        }
        ref t => Err(format!("unexpected token {t:?}")),
    }
}
