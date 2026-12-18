#![allow(dead_code)]

#[path = "../build.rs"]
mod build_script;

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("baremcp-guard-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn panic_message(f: impl FnOnce()) -> Option<String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => None,
        Err(payload) => {
            if let Some(s) = payload.downcast_ref::<String>() {
                Some(s.clone())
            } else if let Some(s) = payload.downcast_ref::<&str>() {
                Some((*s).to_string())
            } else {
                Some("<non-string panic>".to_string())
            }
        }
    }
}

fn assert_guard_rejects(content: &str, expected_substr: &str) {
    let msg = panic_message(|| {
        build_script::check_file_guards(Path::new("src/sample.rs"), content);
    })
    .unwrap_or_else(|| panic!("expected guard to reject:\n{content}"));
    assert!(
        msg.contains(expected_substr),
        "expected panic containing `{expected_substr}`, got:\n{msg}"
    );
}

fn assert_guard_accepts(content: &str) {
    if let Some(msg) = panic_message(|| {
        build_script::check_file_guards(Path::new("src/sample.rs"), content);
    }) {
        panic!("expected guard to accept, but panicked:\n{msg}\n\nsource:\n{content}");
    }
}

#[test]
fn rejects_forbidden_patterns_with_exact_line_numbers() {
    assert_guard_rejects(
        "fn f(x: Option<i32>) {\n    let _ = x.unwrap();\n}\n",
        "src/sample.rs:2",
    );
    assert_guard_rejects(
        "fn f(x: Option<i32>) {\n    let _ = x.expect(\"boom\");\n}\n",
        "src/sample.rs:2",
    );
    assert_guard_rejects("fn f() {\n    todo!();\n}\n", "src/sample.rs:2");
    assert_guard_rejects("fn f() {\n    unimplemented!();\n}\n", "src/sample.rs:2");
    assert_guard_rejects("fn f(x: i32) {\n    dbg!(x);\n}\n", "src/sample.rs:2");
    assert_guard_rejects(
        "static mut COUNTER: usize = 0;\n",
        "STATIC MUT FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "fn f() { let _ = tokio::sync::mpsc::unbounded_channel::<()>(); }\n",
        "UNBOUNDED_CHANNEL FORBIDDEN IN SRC",
    );
}

#[test]
fn rejects_forbidden_test_and_allow_attributes() {
    assert_guard_rejects(
        "#![cfg(test)]\nfn f() {}\n",
        "INNER CFG(TEST) FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[cfg_attr(all(), test)]\nfn f() {}\n",
        "INLINE TEST FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
        "INLINE TEST MODULE FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[cfg(test)]\nmod helper {\n    fn t() {}\n}\n",
        "INLINE TEST MODULE FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[cfg(test)]\nmod unit;\n",
        "CFG(TEST) MODULE IN SRC FORBIDDEN",
    );
    assert_guard_rejects(
        "#[cfg(test)]\nfn helper() {}\n",
        "CFG(TEST) ITEM FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[allow(dead_code)]\nfn unused() {}\n",
        "ALLOW(DEAD_CODE) FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[allow(clippy::unwrap_used)]\nfn f() {}\n",
        "ALLOW(CLIPPY::UNWRAP_USED) FORBIDDEN IN SRC",
    );
    assert_guard_rejects(
        "#[expect(clippy::expect_used)]\nfn f() {}\n",
        "ALLOW(CLIPPY::EXPECT_USED) FORBIDDEN IN SRC",
    );
}

#[test]
fn ignores_comments_literals_and_valid_external_test_paths() {
    assert_guard_accepts(
        r##"
// x.unwrap() x.expect("ok") todo!() static mut X unbounded_channel #[cfg(test)]
/* nested /* .unwrap() dbg!(1) #[allow(dead_code)] */ .expect("nested") */
#[cfg(test)]
#[path = "../tests/external_unit.rs"]
mod external_unit;

pub fn safe(v: Option<i32>) -> i32 {
    let _s1 = "x.unwrap() .expect(\"a\") todo!() unimplemented!() dbg!(x) static mut";
    let _s2 = r#"#[cfg(test)] mod tests {} #[allow(dead_code)]"#;
    let _c = '#';
    v.unwrap_or_default()
}
"##,
    );
}

#[test]
fn stray_hash_does_not_skew_line_numbers() {
    // `#` followed by newlines and a non-`[` token must not double-count lines in `tokenize_rust`.
    let src = "macro_rules! m { (#\n\n x) => {}; }\nfn bad(x: Option<i32>) {\n    let _ = x.unwrap();\n}\n";
    assert_guard_rejects(src, "src/sample.rs:5");
}

#[test]
fn verify_src_dir_enforces_dir_filename_and_line_cap() {
    // 1. Forbidden src/**/tests/ directory
    let dir = TempDir::new("tests-dir");
    fs::create_dir_all(dir.path().join("sub/tests")).expect("mkdir");
    let msg = panic_message(|| build_script::verify_src_dir(dir.path()))
        .expect("should reject tests dir");
    assert!(msg.contains("TEST DIR IN SRC FORBIDDEN"), "got: {msg}");

    // 2. Forbidden test_util*.rs file
    let dir = TempDir::new("test-util");
    fs::write(dir.path().join("test_utils.rs"), "pub fn ok() {}\n").expect("write");
    let msg = panic_message(|| build_script::verify_src_dir(dir.path()))
        .expect("should reject test_utils.rs");
    assert!(msg.contains("TEST FILE IN SRC FORBIDDEN"), "got: {msg}");

    // 3. Exceeds MAX_SRC_FILE_LINES (800)
    let dir = TempDir::new("line-cap");
    let big = "// ok\n".repeat(801);
    fs::write(dir.path().join("big.rs"), big).expect("write");
    let msg = panic_message(|| build_script::verify_src_dir(dir.path()))
        .expect("should reject >800 lines");
    assert!(msg.contains("FILE TOO LARGE IN SRC"), "got: {msg}");

    // 4. Exactly 800 lines is accepted
    let dir = TempDir::new("line-ok");
    let ok = "// ok\n".repeat(800);
    fs::write(dir.path().join("ok.rs"), ok).expect("write");
    assert!(
        panic_message(|| build_script::verify_src_dir(dir.path())).is_none(),
        "800-line clean file should pass"
    );
}
