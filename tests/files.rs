use baremcp::executor::ExecConfig;
use baremcp::files::{ReadFileRequest, WriteFileRequest, read_file, write_file};

#[tokio::test]
async fn local_read_and_write_file_roundtrip() {
    let dir = std::env::temp_dir().join(format!("baremcp-test-{}", uuid::Uuid::new_v4()));
    let cfg = ExecConfig {
        default_cwd: dir.clone(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let written = write_file(
        &cfg,
        WriteFileRequest {
            path: "sub/test.txt",
            content: "line1\nline2\nline3\n",
            host: None,
            create_dirs: true,
        },
    )
    .await
    .expect("write should succeed");
    assert_eq!(written, 18);

    let full = read_file(
        &cfg,
        ReadFileRequest {
            path: "sub/test.txt",
            host: None,
            offset_line: None,
            max_lines: None,
        },
    )
    .await
    .expect("read should succeed");
    assert_eq!(full, "line1\nline2\nline3\n");

    let sliced = read_file(
        &cfg,
        ReadFileRequest {
            path: "sub/test.txt",
            host: None,
            offset_line: Some(2),
            max_lines: Some(1),
        },
    )
    .await
    .expect("sliced read should succeed");
    assert_eq!(sliced, "line2");

    let _ = tokio::fs::remove_dir_all(&dir).await;
}
