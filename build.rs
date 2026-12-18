//! Build-time source guards for `src/` inspired by `openproxy-build-guards`.
//!
//! Uses a line-tracking Rust lexer/tokenizer (skipping comments, char/string/raw-string
//! literals) to enforce strict production hygiene with exact `path:line` diagnostics:
//! - No test files, `tests/` subdirectories, `#![cfg(test)]`, inline test attributes
//!   (`#[test]`, `#[tokio::test]`, `cfg_attr(..., test)`), inline test modules, or
//!   `#[cfg(test)] mod <name>;` without an external `#[path = "../..."]` inside `src/`.
//! - No `.unwrap()`, `.expect(...)`, `unbounded_channel`, `todo!`, `unimplemented!`,
//!   `dbg!`, or `static mut` inside `src/`.
//! - No `allow(...)` / `expect(...)` attributes silencing `dead_code`, `unused_imports`,
//!   `clippy::too_many_arguments`, `clippy::unwrap_used`, or `clippy::expect_used`.

use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|e| panic!("CARGO_MANIFEST_DIR not set: {e}"));
    verify_src_dir(&Path::new(&manifest_dir).join("src"));
}

#[derive(Debug)]
enum Token {
    Attr {
        is_inner: bool,
        body: String,
        line: usize,
    },
    Ident {
        text: String,
        line: usize,
    },
    Punct {
        ch: char,
        line: usize,
    },
}

fn raw_string_prefix_len(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    if bytes[i] == b'r' {
        Some(1)
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r'
    {
        Some(2)
    } else {
        None
    }
}

fn skip_raw_string(bytes: &[u8], start: usize, hashes: usize, line: &mut usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            *line += 1;
        }
        if bytes[i] == b'"'
            && i + 1 + hashes <= bytes.len()
            && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
        {
            return i + 1 + hashes;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_quoted_string(bytes: &[u8], start: usize, line: &mut usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                *line += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\n' {
            *line += 1;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_block_comment(bytes: &[u8], start: usize, line: &mut usize) -> usize {
    let mut i = start;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'\n' {
            *line += 1;
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn read_attribute(
    content: &str,
    bytes: &[u8],
    open_bracket: usize,
    line: &mut usize,
) -> (String, usize) {
    let mut i = open_bracket + 1;
    let mut depth = 1usize;
    let mut body = String::new();

    while i < bytes.len() && depth > 0 {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i + 2, line);
            continue;
        }
        if let Some(pfx) = raw_string_prefix_len(bytes, i) {
            let mut j = i + pfx;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - (i + pfx);
                let end = skip_raw_string(bytes, j + 1, hashes, line);
                body.push_str(&content[i..end]);
                i = end;
                continue;
            }
        }
        if bytes[i] == b'"' {
            let end = skip_quoted_string(bytes, i + 1, line);
            body.push_str(&content[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'\n' {
            *line += 1;
            body.push(' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            depth += 1;
            body.push('[');
            i += 1;
            continue;
        }
        if bytes[i] == b']' {
            depth -= 1;
            if depth > 0 {
                body.push(']');
            }
            i += 1;
            continue;
        }
        if let Some(ch) = content[i..].chars().next() {
            body.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (body, i)
}

fn tokenize_rust(content: &str) -> Vec<Token> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i + 2, &mut line);
            continue;
        }
        if let Some(pfx) = raw_string_prefix_len(bytes, i) {
            let mut j = i + pfx;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let hashes = j - (i + pfx);
                i = skip_raw_string(bytes, j + 1, hashes, &mut line);
                continue;
            }
        }
        if b == b'"' {
            i = skip_quoted_string(bytes, i + 1, &mut line);
            continue;
        }
        if b == b'\'' {
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            let attr_line = line;
            let mut j = i + 1;
            let is_inner = if j < len && bytes[j] == b'!' {
                j += 1;
                true
            } else {
                false
            };
            let mut scan_line = line;
            while j < len && bytes[j].is_ascii_whitespace() {
                if bytes[j] == b'\n' {
                    scan_line += 1;
                }
                j += 1;
            }
            if j < len && bytes[j] == b'[' {
                line = scan_line;
                let (body, end) = read_attribute(content, bytes, j, &mut line);
                tokens.push(Token::Attr {
                    is_inner,
                    body,
                    line: attr_line,
                });
                i = end;
                continue;
            }
            tokens.push(Token::Punct { ch: '#', line });
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let ident_line = line;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token::Ident {
                text: content[start..i].to_string(),
                line: ident_line,
            });
            continue;
        }
        if let Some(ch) = content[i..].chars().next() {
            tokens.push(Token::Punct { ch, line });
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    tokens
}

fn is_forbidden_test_attr(norm: &str) -> bool {
    norm == "test"
        || norm.ends_with("::test")
        || norm.contains("::test(")
        || (norm.starts_with("cfg_attr(")
            && (norm.contains(",test)")
                || norm.contains(",test,")
                || norm.contains("::test)")
                || norm.contains("::test,")
                || norm.contains("::test(")))
}

fn extract_external_test_path(body: &str) -> bool {
    let Some((lhs, rhs)) = body.split_once('=') else {
        return false;
    };
    if lhs.trim() != "path" {
        return false;
    }
    let rhs = rhs.trim();
    let Some(rest) = rhs.strip_prefix('"') else {
        return false;
    };
    let Some(end) = rest.find('"') else {
        return false;
    };
    rest[..end].starts_with("../")
}

fn check_allow_attr(path: &Path, norm: &str, line: usize) {
    const FORBIDDEN_LINTS: &[(&str, &str, &str)] = &[
        (
            "dead_code",
            "ALLOW(DEAD_CODE) FORBIDDEN IN SRC",
            "Remove dead code instead of silencing warnings.",
        ),
        (
            "clippy::too_many_arguments",
            "ALLOW(CLIPPY::TOO_MANY_ARGUMENTS) FORBIDDEN IN SRC",
            "Group arguments into a dedicated parameter struct.",
        ),
        (
            "unused_imports",
            "ALLOW(UNUSED_IMPORTS) FORBIDDEN IN SRC",
            "Remove unused imports instead of silencing warnings.",
        ),
        (
            "clippy::unwrap_used",
            "ALLOW(CLIPPY::UNWRAP_USED) FORBIDDEN IN SRC",
            "Handle errors explicitly instead of silencing unwrap_used.",
        ),
        (
            "clippy::expect_used",
            "ALLOW(CLIPPY::EXPECT_USED) FORBIDDEN IN SRC",
            "Handle errors explicitly instead of silencing expect_used.",
        ),
    ];

    let bytes = norm.as_bytes();
    for keyword in ["allow(", "expect("] {
        let mut search_from = 0usize;
        while let Some(rel_idx) = norm[search_from..].find(keyword) {
            let idx = search_from + rel_idx;
            let at_attr_boundary = idx == 0 || matches!(bytes[idx - 1], b',' | b'(');
            let content_start = idx + keyword.len();
            if at_attr_boundary {
                let mut depth = 1usize;
                let mut end = content_start;
                while end < bytes.len() && depth > 0 {
                    match bytes[end] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        end += 1;
                    }
                }
                let inner = &norm[content_start..end];
                for lint in inner.split(',') {
                    for &(forbidden, label, advice) in FORBIDDEN_LINTS {
                        assert!(
                            lint != forbidden,
                            "{label}: `{}:{line}` contains `{keyword}{inner})`. {advice}",
                            path.display(),
                        );
                    }
                }
            }
            search_from = content_start;
        }
    }
}

fn skip_visibility(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    if matches!(tokens.get(i), Some(Token::Ident { text, .. }) if text == "pub") {
        i += 1;
        if matches!(tokens.get(i), Some(Token::Punct { ch: '(', .. })) {
            let mut depth = 1usize;
            i += 1;
            while i < tokens.len() && depth > 0 {
                match &tokens[i] {
                    Token::Punct { ch: '(', .. } => depth += 1,
                    Token::Punct { ch: ')', .. } => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
        }
    }
    i
}

fn check_file_guards(path: &Path, content: &str) {
    let tokens = tokenize_rust(content);
    let mut i = 0usize;
    let mut pending_cfg_test_line: Option<usize> = None;
    let mut pending_external_test_path = false;

    while i < tokens.len() {
        match &tokens[i] {
            Token::Attr {
                is_inner,
                body,
                line,
            } => {
                let norm: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                check_allow_attr(path, &norm, *line);
                if *is_inner {
                    assert!(
                        norm != "cfg(test)",
                        "INNER CFG(TEST) FORBIDDEN IN SRC: `{}:{line}` contains `#![{body}]`. Move test-only modules into `tests/`.",
                        path.display(),
                    );
                } else {
                    assert!(
                        !is_forbidden_test_attr(&norm),
                        "INLINE TEST FORBIDDEN IN SRC: `{}:{line}` contains `#[{body}]`. Move all tests into `tests/`.",
                        path.display(),
                    );
                    if norm == "cfg(test)" {
                        pending_cfg_test_line = Some(*line);
                    } else if extract_external_test_path(body) {
                        pending_external_test_path = true;
                    }
                }
                i += 1;
            }
            Token::Punct { ch: '.', line } => {
                if let Some(Token::Ident { text, .. }) = tokens.get(i + 1) {
                    if text == "unwrap"
                        && matches!(tokens.get(i + 2), Some(Token::Punct { ch: '(', .. }))
                        && matches!(tokens.get(i + 3), Some(Token::Punct { ch: ')', .. }))
                    {
                        panic!(
                            "UNWRAP FORBIDDEN IN SRC: `{}:{line}` contains `.unwrap()`. Handle errors explicitly instead of panicking.",
                            path.display(),
                        );
                    }
                    if text == "expect"
                        && matches!(tokens.get(i + 2), Some(Token::Punct { ch: '(', .. }))
                    {
                        panic!(
                            "EXPECT FORBIDDEN IN SRC: `{}:{line}` contains `.expect(...)`. Handle errors explicitly instead of panicking.",
                            path.display(),
                        );
                    }
                }
                pending_cfg_test_line = None;
                pending_external_test_path = false;
                i += 1;
            }
            Token::Ident { text, line } => {
                if text == "unbounded_channel" {
                    panic!(
                        "UNBOUNDED_CHANNEL FORBIDDEN IN SRC: `{}:{line}` references `unbounded_channel`. Use bounded channels with explicit backpressure.",
                        path.display(),
                    );
                }
                if matches!(text.as_str(), "todo" | "unimplemented" | "dbg")
                    && matches!(tokens.get(i + 1), Some(Token::Punct { ch: '!', .. }))
                {
                    panic!(
                        "FORBIDDEN MACRO IN SRC: `{}:{line}` contains `{text}!`. Remove debug/placeholder macros from production code.",
                        path.display(),
                    );
                }
                if text == "static"
                    && matches!(
                        tokens.get(i + 1),
                        Some(Token::Ident { text: next, .. }) if next == "mut"
                    )
                {
                    panic!(
                        "STATIC MUT FORBIDDEN IN SRC: `{}:{line}` contains `static mut`. Use safe synchronization primitives instead.",
                        path.display(),
                    );
                }

                let after_vis = skip_visibility(&tokens, i);
                if matches!(tokens.get(after_vis), Some(Token::Ident { text: m, .. }) if m == "mod")
                    && let Some(Token::Ident {
                        text: mod_name,
                        line: mod_line,
                    }) = tokens.get(after_vis + 1)
                {
                    match tokens.get(after_vis + 2) {
                        Some(Token::Punct { ch: '{', .. }) => {
                            if pending_cfg_test_line.is_some()
                                || mod_name == "tests"
                                || mod_name.ends_with("_tests")
                                || mod_name.ends_with("_test")
                            {
                                panic!(
                                    "INLINE TEST MODULE FORBIDDEN IN SRC: `{}:{mod_line}` defines `mod {mod_name} {{ ... }}`. Move it into `tests/` and link via `#[path = \"../tests/...\"]`.",
                                    path.display(),
                                );
                            }
                        }
                        Some(Token::Punct { ch: ';', .. }) => {
                            if let Some(cfg_line) = pending_cfg_test_line
                                && !pending_external_test_path
                            {
                                panic!(
                                    "CFG(TEST) MODULE IN SRC FORBIDDEN: `{}:{mod_line}` declares `#[cfg(test)] mod {mod_name};` (cfg at line {cfg_line}) without an external `#[path = \"../tests/...\"]`. Move the module into `tests/`.",
                                    path.display(),
                                );
                            }
                        }
                        _ => {}
                    }
                    pending_cfg_test_line = None;
                    pending_external_test_path = false;
                    i = after_vis + 2;
                    continue;
                }

                if let Some(cfg_line) = pending_cfg_test_line {
                    panic!(
                        "CFG(TEST) ITEM FORBIDDEN IN SRC: `{}:{cfg_line}` contains `#[cfg(test)]` on a non-external item. Move test code into `tests/`.",
                        path.display(),
                    );
                }
                pending_cfg_test_line = None;
                pending_external_test_path = false;
                i += 1;
            }
            Token::Punct { .. } => {
                pending_cfg_test_line = None;
                pending_external_test_path = false;
                i += 1;
            }
        }
    }
}

fn is_forbidden_test_file(file_name: &str) -> bool {
    file_name == "tests.rs"
        || file_name.ends_with("_tests.rs")
        || file_name.ends_with("_test.rs")
        || file_name == "test_helpers.rs"
        || file_name == "test_support.rs"
        || file_name == "test_utils.rs"
        || file_name == "test_util.rs"
        || file_name == "testutil.rs"
}

fn verify_src_dir(src_dir: &Path) {
    fn walk(dir: &Path) {
        println!("cargo:rerun-if-changed={}", dir.display());
        let entries =
            fs::read_dir(dir).unwrap_or_else(|e| panic!("Failed to read {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("Failed to read dir entry: {e}"));
            let path = entry.path();
            if path.is_dir() {
                let dir_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                assert!(
                    dir_name != "tests",
                    "TEST DIR IN SRC FORBIDDEN: `{}` must live under `tests/` instead of `src/`.",
                    path.display(),
                );
                walk(&path);
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            println!("cargo:rerun-if-changed={}", path.display());
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            assert!(
                !is_forbidden_test_file(file_name),
                "TEST FILE IN SRC FORBIDDEN: `{}` must live under `tests/` instead of `src/`.",
                path.display(),
            );

            let content = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
            const MAX_SRC_FILE_LINES: usize = 800;
            let line_count = content.lines().count();
            assert!(
                line_count <= MAX_SRC_FILE_LINES,
                "FILE TOO LARGE IN SRC: `{}` has {line_count} lines (max {MAX_SRC_FILE_LINES}). Split it into focused submodules.",
                path.display(),
            );
            check_file_guards(&path, &content);
        }
    }

    if src_dir.exists() {
        walk(src_dir);
    }
}
