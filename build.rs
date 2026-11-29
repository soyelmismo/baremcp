use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    verify_src_guards(&Path::new(&manifest_dir).join("src"));
}

#[derive(Default)]
struct ScanState {
    block_comment_depth: usize,
    in_string: bool,
    raw_string_hashes: Option<usize>,
}

fn strip_comments_and_strings(line: &str, state: &mut ScanState) -> String {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if let Some(hashes) = state.raw_string_hashes {
            if bytes[i] == b'"'
                && i + 1 + hashes <= len
                && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
            {
                state.raw_string_hashes = None;
                i += 1 + hashes;
                continue;
            }
            i += 1;
            continue;
        }
        if state.in_string {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                state.in_string = false;
            }
            i += 1;
            continue;
        }
        if state.block_comment_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                state.block_comment_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                state.block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            state.block_comment_depth = 1;
            i += 2;
            continue;
        }
        let raw_prefix_len =
            if i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                if bytes[i] == b'r' {
                    Some(1)
                } else if (bytes[i] == b'b' || bytes[i] == b'c')
                    && i + 1 < len
                    && bytes[i + 1] == b'r'
                {
                    Some(2)
                } else {
                    None
                }
            } else {
                None
            };
        if let Some(prefix_len) = raw_prefix_len {
            let mut j = i + prefix_len;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                state.raw_string_hashes = Some(j - (i + prefix_len));
                i = j + 1;
                continue;
            }
        }
        if bytes[i] == b'"' {
            state.in_string = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }

        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn check_line_guards(path: &Path, line_no: usize, code: &str) {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return;
    }

    let forbidden_tokens = [
        (
            ".unwrap()",
            "UNWRAP FORBIDDEN IN SRC",
            "Handle errors explicitly instead of panicking with `.unwrap()`.",
        ),
        (
            ".expect(",
            "EXPECT FORBIDDEN IN SRC",
            "Handle errors explicitly instead of panicking with `.expect(...)`.",
        ),
        (
            "allow(dead_code)",
            "ALLOW(DEAD_CODE) FORBIDDEN IN SRC",
            "Remove dead code instead of silencing warnings.",
        ),
        (
            "allow(clippy::too_many_arguments)",
            "ALLOW(CLIPPY::TOO_MANY_ARGUMENTS) FORBIDDEN IN SRC",
            "Group arguments into a dedicated parameter struct.",
        ),
        (
            "allow(unused_imports)",
            "ALLOW(UNUSED_IMPORTS) FORBIDDEN IN SRC",
            "Remove unused imports instead of silencing warnings.",
        ),
        (
            "unbounded_channel",
            "UNBOUNDED_CHANNEL FORBIDDEN IN SRC",
            "Use bounded channels with explicit backpressure.",
        ),
        (
            "static mut",
            "STATIC MUT FORBIDDEN IN SRC",
            "Use safe synchronization primitives instead of `static mut`.",
        ),
    ];

    for (needle, label, advice) in forbidden_tokens {
        assert!(
            !trimmed.contains(needle),
            "{label}: `{}:{line_no}` contains `{trimmed}`. {advice}",
            path.display(),
        );
    }

    let is_inline_test_attr = trimmed == "#[test]"
        || trimmed.starts_with("#[test]")
        || trimmed == "#[tokio::test]"
        || trimmed.starts_with("#[tokio::test(")
        || trimmed.starts_with("#[tokio::test]")
        || trimmed.contains("::test]");
    assert!(
        !is_inline_test_attr,
        "INLINE TEST FORBIDDEN IN SRC: `{}:{line_no}` contains `{trimmed}`. Move all tests into `tests/`.",
        path.display(),
    );

    if let Some(after_mod) = trimmed.strip_prefix("mod ")
        && let Some(mod_name) = after_mod.split('{').next().map(str::trim)
        && after_mod.contains('{')
        && (mod_name == "tests" || mod_name.ends_with("_tests") || mod_name.ends_with("_test"))
    {
        panic!(
            "INLINE TEST MODULE FORBIDDEN IN SRC: `{}:{line_no}` defines `mod {mod_name} {{ ... }}`. Move it into `tests/`.",
            path.display(),
        );
    }
}

fn verify_src_guards(src_dir: &Path) {
    fn walk(dir: &Path) {
        println!("cargo:rerun-if-changed={}", dir.display());
        let entries =
            fs::read_dir(dir).unwrap_or_else(|e| panic!("Failed to read {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.expect("Failed to read dir entry");
            let path = entry.path();
            if path.is_dir() {
                walk(&path);
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            println!("cargo:rerun-if-changed={}", path.display());
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let is_forbidden_test_file = file_name == "tests.rs"
                || file_name.ends_with("_tests.rs")
                || file_name.ends_with("_test.rs")
                || file_name == "test_helpers.rs"
                || file_name == "test_support.rs";
            assert!(
                !is_forbidden_test_file,
                "TEST FILE IN SRC FORBIDDEN: `{}` must live under `tests/` instead of `src/`.",
                path.display()
            );

            let content = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
            let mut state = ScanState::default();
            for (idx, line) in content.lines().enumerate() {
                let code = strip_comments_and_strings(line, &mut state);
                check_line_guards(&path, idx + 1, &code);
            }
        }
    }

    if src_dir.exists() {
        walk(src_dir);
    }
}
