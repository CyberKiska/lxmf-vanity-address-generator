use std::process::Command;

#[test]
fn vector_prints_only_the_fixed_public_interop_fields() {
    // Cross-checked with the Go standard library by research/rust-gpu/gocheck.
    let expected = concat!(
        "5b020e6487d787bacdce18c89351ab10437d5099953b7e45e171f98e453ecb5a ",
        "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7 ",
        "7186bf7a858782365160a682bcdc702b\n"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rustbench"))
        .arg("vector")
        .output()
        .expect("run the vector command");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    // Avoid including unexpected output in a test failure.
    assert!(output.stdout == expected.as_bytes());
}
