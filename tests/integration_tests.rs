// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2024 Ryan Sadler

//! Integration tests for the `sandbox` binary.
//!
//! These tests build and run the actual `sandbox` binary to verify
//! end-to-end sandbox behavior including process spawning, exit code
//! proxying, and filesystem restriction enforcement.
//!
//! Both concise (`-rwx . -rx /bin ls`) and verbose (`--allow-read /bin -- ls`)
//! syntax styles are tested.

use std::path::PathBuf;
use std::process::Command;

/// Get the path to the built `sandbox` binary.
fn sandbox_binary() -> PathBuf {
    // cargo test builds binaries in target/debug
    let mut path = std::env::current_exe()
        .expect("Failed to get current exe path")
        .parent()
        .expect("Failed to get parent dir")
        .parent()
        .expect("Failed to get grandparent dir")
        .to_path_buf();
    path.push("sandbox");
    path
}

#[test]
fn test_sandbox_binary_exists() {
    let binary = sandbox_binary();
    assert!(
        binary.exists(),
        "sandbox binary not found at {:?}. Run `cargo build -p sandbox` first.",
        binary
    );
}

// ─── Concise syntax tests ───────────────────────────────────────────────────

#[test]
fn test_concise_echo_in_sandbox() {
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/usr/bin",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/echo",
            "hello from sandbox",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello from sandbox"),
        "Expected 'hello from sandbox' in stdout, got: {}",
        stdout
    );
    assert!(
        output.status.success(),
        "sandbox should exit 0, got: {:?}. stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_concise_rwx_with_write() {
    let tmp = tempfile::tempdir().expect("Failed to create temp dir");
    let test_file = tmp.path().join("test_output.txt");

    let output = Command::new(sandbox_binary())
        .args([
            "-rwx",
            tmp.path().to_str().unwrap(),
            "-rx",
            "/usr/bin",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/sh",
            "-c",
            &format!("echo 'written' > {}", test_file.display()),
        ])
        .output()
        .expect("Failed to run sandbox");

    assert!(
        output.status.success(),
        "Writing to allowed path should succeed. stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        test_file.exists(),
        "File should have been written to allowed path"
    );
    let content = std::fs::read_to_string(&test_file).expect("Failed to read test file");
    assert!(
        content.contains("written"),
        "File content should contain 'written'"
    );
}

#[test]
fn test_concise_exit_code_proxying() {
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/usr/bin",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .output()
        .expect("Failed to run sandbox");

    assert_eq!(
        output.status.code(),
        Some(42),
        "sandbox should proxy child exit code 42"
    );
}

#[test]
fn test_concise_multiple_paths() {
    // Test multiple concise flags in a single invocation
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/usr/bin",
            "-rx",
            "/bin",
            "-r",
            "/usr/lib",
            "--allow-full-env",
            "/bin/echo",
            "multi-path test",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("multi-path test"),
        "Expected output, got: {}",
        stdout
    );
    assert!(output.status.success());
}

// ─── Verbose syntax tests (backward compatibility) ──────────────────────────

#[test]
fn test_verbose_echo_in_sandbox() {
    let output = Command::new(sandbox_binary())
        .args([
            "--allow-read",
            "/usr/bin",
            "--allow-read",
            "/bin",
            "--allow-exec",
            "/usr/bin",
            "--allow-exec",
            "/bin",
            "--allow-full-env",
            "--",
            "/bin/echo",
            "hello from sandbox",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello from sandbox"),
        "Expected 'hello from sandbox' in stdout, got: {}",
        stdout
    );
    assert!(
        output.status.success(),
        "sandbox should exit 0, got: {:?}",
        output.status
    );
}

#[test]
fn test_verbose_exit_code_proxying() {
    let output = Command::new(sandbox_binary())
        .args([
            "--allow-read",
            "/usr/bin",
            "--allow-read",
            "/bin",
            "--allow-exec",
            "/usr/bin",
            "--allow-exec",
            "/bin",
            "--allow-full-env",
            "--",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .output()
        .expect("Failed to run sandbox");

    assert_eq!(
        output.status.code(),
        Some(42),
        "sandbox should proxy child exit code 42"
    );
}

#[test]
fn test_verbose_write_to_allowed_path() {
    let tmp = tempfile::tempdir().expect("Failed to create temp dir");
    let test_file = tmp.path().join("test_output.txt");

    let output = Command::new(sandbox_binary())
        .args([
            "--allow-read",
            "/usr/bin",
            "--allow-read",
            "/bin",
            "--allow-exec",
            "/usr/bin",
            "--allow-exec",
            "/bin",
            "--allow-write",
            tmp.path().to_str().unwrap(),
            "--allow-full-env",
            "--",
            "/bin/sh",
            "-c",
            &format!("echo 'written' > {}", test_file.display()),
        ])
        .output()
        .expect("Failed to run sandbox");

    assert!(
        output.status.success(),
        "Writing to allowed path should succeed. stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        test_file.exists(),
        "File should have been written to allowed path"
    );
    let content = std::fs::read_to_string(&test_file).expect("Failed to read test file");
    assert!(
        content.contains("written"),
        "File content should contain 'written'"
    );
}

#[test]
fn test_write_to_disallowed_path_fails() {
    let tmp = tempfile::tempdir().expect("Failed to create temp dir");
    let test_file = tmp.path().join("should_not_exist.txt");

    // Don't add write access for the temp dir (read-only via -r)
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/usr/bin",
            "-rx",
            "/bin",
            "-r",
            tmp.path().to_str().unwrap(),
            "--allow-full-env",
            "/bin/sh",
            "-c",
            &format!("echo 'blocked' > {}", test_file.display()),
        ])
        .output()
        .expect("Failed to run sandbox");

    // The command should fail because writing is not allowed
    assert!(
        !output.status.success(),
        "Writing to disallowed path should fail"
    );
    assert!(
        !test_file.exists(),
        "File should NOT have been created at disallowed path"
    );
}

// ─── Preset and config tests ────────────────────────────────────────────────

#[test]
fn test_preset_agent_default() {
    let output = Command::new(sandbox_binary())
        .args([
            "--preset",
            "agent-default",
            "--",
            "/bin/echo",
            "preset test",
        ])
        .output()
        .expect("Failed to run sandbox with preset");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("preset test"),
        "Expected 'preset test' in stdout, got: {}",
        stdout
    );
    assert!(output.status.success(), "Preset agent-default should work");
}

#[test]
fn test_unknown_preset_fails() {
    let output = Command::new(sandbox_binary())
        .args([
            "--preset",
            "nonexistent-preset",
            "--",
            "/bin/echo",
            "should fail",
        ])
        .output()
        .expect("Failed to run sandbox");

    assert!(
        !output.status.success(),
        "Unknown preset should cause failure"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Unknown preset"),
        "Error should mention unknown preset, got: {}",
        stderr
    );
}

#[test]
fn test_config_file_loading() {
    let tmp = tempfile::tempdir().expect("Failed to create temp dir");
    let config_path = tmp.path().join("sandbox.toml");

    std::fs::write(
        &config_path,
        r#"
read_paths = ["/usr/bin", "/bin"]
exec_paths = ["/usr/bin", "/bin"]
full_environment = true
network = false
"#,
    )
    .expect("Failed to write config file");

    let output = Command::new(sandbox_binary())
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "--",
            "/bin/echo",
            "config test",
        ])
        .output()
        .expect("Failed to run sandbox with config");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("config test"),
        "Expected 'config test' in stdout, got: {}",
        stdout
    );
    assert!(output.status.success());
}

// ─── Verbose/debug output tests ────────────────────────────────────────────

#[test]
fn test_verbose_output() {
    let output = Command::new(sandbox_binary())
        .args([
            "--verbose",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/echo",
            "verbose test",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stderr = String::from_utf8_lossy(&output.stderr);
    // Verbose mode should show sandbox configuration on stderr
    assert!(
        stderr.contains("sandbox:") || stderr.contains("command ="),
        "Verbose mode should output config info to stderr, got: {}",
        stderr
    );
    assert!(output.status.success());
}

#[test]
fn test_verbose_short_flag() {
    let output = Command::new(sandbox_binary())
        .args([
            "-v",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/echo",
            "verbose short",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("sandbox:") || stderr.contains("command ="),
        "Short -v flag should enable verbose mode, got stderr: {}",
        stderr
    );
    assert!(output.status.success());
}

// ─── Edge case tests ────────────────────────────────────────────────────────

#[test]
fn test_no_command_fails() {
    let output = Command::new(sandbox_binary())
        .args(["--allow-full-env", "--"])
        .output()
        .expect("Failed to run sandbox");

    assert!(
        !output.status.success(),
        "Running without a command should fail"
    );
}

#[test]
fn test_stdout_passthrough() {
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/sh",
            "-c",
            "echo line1; echo line2; echo line3",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("line1"), "Missing line1");
    assert!(stdout.contains("line2"), "Missing line2");
    assert!(stdout.contains("line3"), "Missing line3");
    assert!(output.status.success());
}

#[test]
fn test_stderr_passthrough() {
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/sh",
            "-c",
            "echo error_message >&2",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error_message"),
        "stderr should contain error_message, got: {}",
        stderr
    );
    assert!(output.status.success());
}

// ─── Help flag tests ────────────────────────────────────────────────────────

#[test]
fn test_help_long_flag() {
    let output = Command::new(sandbox_binary())
        .arg("--help")
        .output()
        .expect("Failed to run sandbox --help");

    assert!(
        output.status.success(),
        "sandbox --help should exit 0, got: {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("USAGE"),
        "Help output should contain USAGE section, got: {}",
        stdout
    );
    assert!(
        stdout.contains("-rwx"),
        "Help should show concise flag examples, got: {}",
        stdout
    );
}

#[test]
fn test_help_short_flag() {
    let output = Command::new(sandbox_binary())
        .arg("-h")
        .output()
        .expect("Failed to run sandbox -h");

    assert!(
        output.status.success(),
        "sandbox -h should exit 0, got: {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("USAGE"),
        "Help output should contain USAGE section"
    );
}

// ─── Mixed syntax tests ────────────────────────────────────────────────────

#[test]
fn test_mixed_concise_and_verbose() {
    // Use both concise and verbose flags together
    let output = Command::new(sandbox_binary())
        .args([
            "-rx",
            "/bin",
            "--allow-read",
            "/usr/lib",
            "--allow-full-env",
            "--",
            "/bin/echo",
            "mixed syntax",
        ])
        .output()
        .expect("Failed to run sandbox");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("mixed syntax"),
        "Expected 'mixed syntax' in stdout, got: {}",
        stdout
    );
    assert!(output.status.success());
}
