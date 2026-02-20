// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2024 Ryan Sadler

//! `sandbox` — OS-level sandbox wrapper for arbitrary commands.
//!
//! This binary wraps a command in a Birdcage sandbox, restricting filesystem
//! and network access. It can be used standalone to sandbox any process.
//!
//! # Usage
//!
//! ## Concise syntax (recommended)
//!
//! ```text
//! sandbox [-rwx PATH]... [OPTIONS] COMMAND [ARGS...]
//! ```
//!
//! Permission flags are combined Unix-style:
//! - `-r PATH`   — read-only access
//! - `-w PATH`   — read+write access (implies read)
//! - `-x PATH`   — execute+read access (implies read)
//! - `-rw PATH`  — read+write access
//! - `-rx PATH`  — read+execute access
//! - `-rwx PATH` — read+write+execute access
//!
//! ## Verbose syntax
//!
//! ```text
//! sandbox [--allow-read PATH]... [OPTIONS] -- COMMAND [ARGS...]
//! ```
//!
//! # Examples
//!
//! ```text
//! # Concise: run ls with read+exec on /bin and read+write on cwd
//! sandbox -rwx . -rx /bin ls
//!
//! # Concise: run python with network access
//! sandbox -rx /usr/bin -r /usr/lib --allow-network --allow-full-env python3 -c "print('hi')"
//!
//! # Verbose: same as above
//! sandbox --allow-read /usr/bin --allow-exec /usr/bin --allow-read /usr/lib \
//!         --allow-network --allow-full-env -- python3 -c "print('hi')"
//! ```

use anyhow::{bail, Context, Result};
use sandbox::SandboxConfig;
use std::path::PathBuf;
use std::process::Command;

/// Parsed command-line arguments for the sandbox binary.
///
/// Supports both concise (`-rwx . -rx /bin ls`) and verbose
/// (`--allow-read /bin --allow-exec /bin -- ls`) syntax.
#[derive(Debug, Default)]
struct CliArgs {
    read_paths: Vec<PathBuf>,
    write_paths: Vec<PathBuf>,
    exec_paths: Vec<PathBuf>,
    env_vars: Vec<String>,
    full_environment: bool,
    network: bool,
    config: Option<PathBuf>,
    preset: Option<String>,
    verbose: bool,
    command: Vec<String>,
}

/// Check if a string looks like a concise permission flag (e.g., -r, -rw, -rwx, -rx, -w, -wx, -x).
///
/// A concise permission flag starts with `-` followed by one or more of [r, w, x] and nothing else.
fn is_permission_flag(s: &str) -> bool {
    if !s.starts_with('-') || s.len() < 2 {
        return false;
    }
    let rest = &s[1..];
    // Must not start with '-' (that would be a long flag)
    if rest.starts_with('-') {
        return false;
    }
    // Every character must be r, w, or x
    !rest.is_empty() && rest.chars().all(|c| matches!(c, 'r' | 'w' | 'x'))
}

/// Parse a concise permission flag into (read, write, exec) booleans.
fn parse_permission_flag(s: &str) -> (bool, bool, bool) {
    let rest = &s[1..];
    let r = rest.contains('r');
    let w = rest.contains('w');
    let x = rest.contains('x');
    (r, w, x)
}

/// Print usage/help text to stdout and exit.
fn print_help() {
    println!(
        "\
sandbox — OS-level sandbox wrapper for arbitrary commands

USAGE:
    sandbox [OPTIONS] [-rwx PATH]... COMMAND [ARGS...]
    sandbox [OPTIONS] [--allow-read PATH]... -- COMMAND [ARGS...]

CONCISE SYNTAX (recommended):
    sandbox -rwx . -rx /bin ls -la

    Permission flags are combined Unix-style:
      -r PATH     read-only access
      -w PATH     read+write access (implies read)
      -x PATH     execute+read access (implies read)
      -rw PATH    read+write access
      -rx PATH    read+execute access
      -rwx PATH   read+write+execute access

VERBOSE SYNTAX:
    sandbox --allow-read /bin --allow-exec /bin -- ls -la

OPTIONS:
    -h, --help           Print this help message and exit
    -v, --verbose        Enable verbose/debug output on stderr
    --allow-read PATH    Allow read access to PATH
    --allow-write PATH   Allow write access to PATH
    --allow-exec PATH    Allow execute access to PATH
    --allow-env VAR      Allow access to environment variable VAR
    --allow-full-env     Allow access to all environment variables
    --allow-network      Allow network access
    --config FILE        Load sandbox config from a TOML file
    --preset NAME        Use a named preset (available: agent-default)

EXAMPLES:
    # Run ls with read+exec on /bin and read+write on cwd
    sandbox -rwx . -rx /bin ls

    # Run python with network access
    sandbox -rx /usr/bin -r /usr/lib --allow-network --allow-full-env python3 -c \"print('hi')\"

    # Use a preset
    sandbox --preset agent-default -- /bin/echo hello

    # Load config from file
    sandbox --config sandbox.toml -- /bin/echo test"
    );
}

/// Parse command-line arguments, supporting both concise and verbose syntax.
///
/// Concise syntax: `sandbox -rwx . -rx /bin ls -la`
/// Verbose syntax: `sandbox --allow-read /bin --allow-exec /bin -- ls -la`
///
/// The two syntaxes can be mixed. The concise flags (`-rwx`, `-r`, etc.) are
/// parsed first. Long flags (`--allow-read`, `--config`, etc.) are also recognized.
/// The command begins at the first unrecognized positional argument (concise mode)
/// or after `--` (verbose mode).
fn parse_args(args: Vec<String>) -> Result<CliArgs> {
    let mut cli = CliArgs::default();
    let mut iter = args.into_iter();

    // Skip program name
    let _ = iter.next();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            // Help flag: print usage and exit
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }

            // Separator: everything after is the command
            "--" => {
                cli.command = iter.collect();
                break;
            }

            // Long flags (verbose syntax)
            "--allow-read" => {
                let path = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--allow-read requires a PATH argument"))?;
                cli.read_paths.push(PathBuf::from(path));
            }
            "--allow-write" => {
                let path = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--allow-write requires a PATH argument"))?;
                cli.write_paths.push(PathBuf::from(path));
            }
            "--allow-exec" => {
                let path = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--allow-exec requires a PATH argument"))?;
                cli.exec_paths.push(PathBuf::from(path));
            }
            "--allow-env" => {
                let var = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--allow-env requires a VAR argument"))?;
                cli.env_vars.push(var);
            }
            "--allow-full-env" => {
                cli.full_environment = true;
            }
            "--allow-network" => {
                cli.network = true;
            }
            "--config" => {
                let path = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--config requires a FILE argument"))?;
                cli.config = Some(PathBuf::from(path));
            }
            "--preset" => {
                let name = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--preset requires a NAME argument"))?;
                cli.preset = Some(name);
            }
            "--verbose" => {
                cli.verbose = true;
            }

            // Short flags
            "-v" => {
                cli.verbose = true;
            }

            // Concise permission flags: -r, -w, -x, -rw, -rx, -rwx, etc.
            s if is_permission_flag(s) => {
                let path = iter
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{} requires a PATH argument", s))?;
                let (r, w, x) = parse_permission_flag(s);
                let pb = PathBuf::from(&path);
                if r {
                    cli.read_paths.push(pb.clone());
                }
                if w {
                    cli.write_paths.push(pb.clone());
                }
                if x {
                    cli.exec_paths.push(pb);
                }
            }

            // First non-flag argument is the start of the command
            _ => {
                cli.command.push(arg);
                cli.command.extend(iter);
                break;
            }
        }
    }

    Ok(cli)
}

fn main() -> Result<()> {
    let cli = parse_args(std::env::args().collect())?;

    // Setup tracing if verbose
    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_target(false)
            .with_writer(std::io::stderr)
            .init();
    }

    // Build sandbox config from CLI args
    let mut config = if let Some(preset_name) = &cli.preset {
        match preset_name.as_str() {
            "agent-default" => {
                let cwd = std::env::current_dir().context("Failed to get current directory")?;
                SandboxConfig::agent_default(&cwd)
            }
            _ => bail!(
                "Unknown preset: '{}'. Available: agent-default",
                preset_name
            ),
        }
    } else if let Some(config_path) = &cli.config {
        let content = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {:?}", config_path))?;
        let value: toml::Value = toml::from_str(&content)
            .with_context(|| format!("Invalid TOML in {:?}", config_path))?;
        SandboxConfig::from_toml_value(&value)?
    } else {
        SandboxConfig::new()
    };

    // Merge CLI overrides into config
    let cli_overrides = SandboxConfig {
        read_paths: cli.read_paths,
        write_paths: cli.write_paths,
        exec_paths: cli.exec_paths,
        env_vars: cli.env_vars,
        full_environment: cli.full_environment,
        network: cli.network,
    };
    config.merge(&cli_overrides);

    // Validate command
    if cli.command.is_empty() {
        bail!("No command specified. Usage: sandbox -rwx . -rx /bin <command> [args...]");
    }

    let program = &cli.command[0];
    let args = &cli.command[1..];

    if cli.verbose {
        eprintln!("sandbox: command = {} {:?}", program, args);
        eprintln!("sandbox: read_paths = {:?}", config.read_paths);
        eprintln!("sandbox: write_paths = {:?}", config.write_paths);
        eprintln!("sandbox: exec_paths = {:?}", config.exec_paths);
        eprintln!("sandbox: full_environment = {}", config.full_environment);
        eprintln!("sandbox: network = {}", config.network);
    }

    // Build the command
    let mut command = Command::new(program);
    command.args(args);

    // Build sandbox and spawn the command inside it
    let mut child = config
        .spawn(command)
        .with_context(|| format!("Failed to spawn sandboxed command: {}", program))?;

    // Wait for child and proxy exit code
    let status = child
        .wait()
        .context("Failed to wait for sandboxed child process")?;

    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper to build args as if from command line (includes program name).
    fn args(parts: &[&str]) -> Vec<String> {
        std::iter::once("sandbox")
            .chain(parts.iter().copied())
            .map(String::from)
            .collect()
    }

    #[test]
    fn test_parse_concise_rwx() {
        let cli = parse_args(args(&["-rwx", ".", "/bin/echo", "hello"])).unwrap();
        assert!(cli.read_paths.contains(&PathBuf::from(".")));
        assert!(cli.write_paths.contains(&PathBuf::from(".")));
        assert!(cli.exec_paths.contains(&PathBuf::from(".")));
        assert_eq!(cli.command, vec!["/bin/echo", "hello"]);
    }

    #[test]
    fn test_parse_concise_rx() {
        let cli = parse_args(args(&["-rx", "/bin", "ls", "-la"])).unwrap();
        assert!(cli.read_paths.contains(&PathBuf::from("/bin")));
        assert!(cli.exec_paths.contains(&PathBuf::from("/bin")));
        assert!(cli.write_paths.is_empty());
        assert_eq!(cli.command, vec!["ls", "-la"]);
    }

    #[test]
    fn test_parse_concise_r_only() {
        let cli = parse_args(args(&["-r", "/usr/lib", "my-cmd"])).unwrap();
        assert!(cli.read_paths.contains(&PathBuf::from("/usr/lib")));
        assert!(cli.write_paths.is_empty());
        assert!(cli.exec_paths.is_empty());
        assert_eq!(cli.command, vec!["my-cmd"]);
    }

    #[test]
    fn test_parse_concise_w_only() {
        let cli = parse_args(args(&["-w", "/tmp", "my-cmd"])).unwrap();
        assert!(cli.write_paths.contains(&PathBuf::from("/tmp")));
        assert!(cli.read_paths.is_empty());
        assert!(cli.exec_paths.is_empty());
        assert_eq!(cli.command, vec!["my-cmd"]);
    }

    #[test]
    fn test_parse_concise_multiple_flags() {
        let cli = parse_args(args(&["-rwx", ".", "-rx", "/bin", "-r", "/usr/lib", "ls"])).unwrap();
        assert_eq!(cli.read_paths.len(), 3);
        assert_eq!(cli.write_paths.len(), 1);
        assert_eq!(cli.exec_paths.len(), 2);
        assert_eq!(cli.command, vec!["ls"]);
    }

    #[test]
    fn test_parse_verbose_syntax() {
        let cli = parse_args(args(&[
            "--allow-read",
            "/usr/lib",
            "--allow-write",
            "/workspace",
            "--allow-exec",
            "/usr/bin",
            "--allow-full-env",
            "--allow-network",
            "--",
            "echo",
            "hello",
        ]))
        .unwrap();
        assert!(cli.read_paths.contains(&PathBuf::from("/usr/lib")));
        assert!(cli.write_paths.contains(&PathBuf::from("/workspace")));
        assert!(cli.exec_paths.contains(&PathBuf::from("/usr/bin")));
        assert!(cli.full_environment);
        assert!(cli.network);
        assert_eq!(cli.command, vec!["echo", "hello"]);
    }

    #[test]
    fn test_parse_mixed_syntax() {
        let cli = parse_args(args(&[
            "-rwx",
            ".",
            "--allow-read",
            "/usr/lib",
            "--allow-full-env",
            "--",
            "echo",
            "hello",
        ]))
        .unwrap();
        assert_eq!(cli.read_paths.len(), 2); // . and /usr/lib
        assert!(cli.write_paths.contains(&PathBuf::from(".")));
        assert!(cli.full_environment);
        assert_eq!(cli.command, vec!["echo", "hello"]);
    }

    #[test]
    fn test_parse_verbose_flag() {
        let cli = parse_args(args(&["-v", "-rx", "/bin", "ls"])).unwrap();
        assert!(cli.verbose);
        assert_eq!(cli.command, vec!["ls"]);
    }

    #[test]
    fn test_parse_verbose_long_flag() {
        let cli = parse_args(args(&["--verbose", "-rx", "/bin", "ls"])).unwrap();
        assert!(cli.verbose);
    }

    #[test]
    fn test_parse_preset() {
        let cli = parse_args(args(&["--preset", "agent-default", "--", "echo", "hi"])).unwrap();
        assert_eq!(cli.preset.as_deref(), Some("agent-default"));
        assert_eq!(cli.command, vec!["echo", "hi"]);
    }

    #[test]
    fn test_parse_config() {
        let cli = parse_args(args(&["--config", "/path/to/config.toml", "--", "ls"])).unwrap();
        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("/path/to/config.toml"))
        );
        assert_eq!(cli.command, vec!["ls"]);
    }

    #[test]
    fn test_parse_no_command() {
        let cli = parse_args(args(&["-rwx", "."])).unwrap();
        assert!(cli.command.is_empty());
    }

    #[test]
    fn test_parse_env_vars() {
        let cli = parse_args(args(&[
            "--allow-env",
            "HOME",
            "--allow-env",
            "PATH",
            "--",
            "ls",
        ]))
        .unwrap();
        assert_eq!(cli.env_vars, vec!["HOME", "PATH"]);
    }

    #[test]
    fn test_is_permission_flag() {
        assert!(is_permission_flag("-r"));
        assert!(is_permission_flag("-w"));
        assert!(is_permission_flag("-x"));
        assert!(is_permission_flag("-rw"));
        assert!(is_permission_flag("-rx"));
        assert!(is_permission_flag("-rwx"));
        assert!(is_permission_flag("-wx"));
        assert!(is_permission_flag("-xr"));
        assert!(is_permission_flag("-wrx"));

        // Not permission flags
        assert!(!is_permission_flag("-v")); // verbose
        assert!(!is_permission_flag("--allow-read"));
        assert!(!is_permission_flag("-la")); // has 'l' and 'a'
        assert!(!is_permission_flag("-")); // too short
        assert!(!is_permission_flag("foo"));
        assert!(!is_permission_flag(""));
    }

    #[test]
    fn test_parse_permission_flag() {
        assert_eq!(parse_permission_flag("-r"), (true, false, false));
        assert_eq!(parse_permission_flag("-w"), (false, true, false));
        assert_eq!(parse_permission_flag("-x"), (false, false, true));
        assert_eq!(parse_permission_flag("-rw"), (true, true, false));
        assert_eq!(parse_permission_flag("-rx"), (true, false, true));
        assert_eq!(parse_permission_flag("-rwx"), (true, true, true));
        assert_eq!(parse_permission_flag("-wx"), (false, true, true));
    }

    #[test]
    fn test_concise_command_with_its_own_flags() {
        // `ls -la` — the -la should be part of the command, not parsed as sandbox flags
        let cli = parse_args(args(&["-rx", "/bin", "ls", "-la"])).unwrap();
        assert_eq!(cli.command, vec!["ls", "-la"]);
        // -la contains 'l' and 'a' which are not valid permission chars,
        // so it should NOT be parsed as a permission flag
    }

    #[test]
    fn test_concise_preserves_command_args() {
        let cli = parse_args(args(&[
            "-rwx",
            ".",
            "-rx",
            "/bin",
            "--allow-full-env",
            "/bin/sh",
            "-c",
            "echo hello && echo world",
        ]))
        .unwrap();
        assert_eq!(
            cli.command,
            vec!["/bin/sh", "-c", "echo hello && echo world"]
        );
    }

    #[test]
    fn test_missing_path_after_flag() {
        let result = parse_args(args(&["-rwx"]));
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_path_after_allow_read() {
        let result = parse_args(args(&["--allow-read"]));
        assert!(result.is_err());
    }
}

/// Integration-style tests for --help (run the binary in a subprocess).
#[cfg(test)]
mod help_tests {
    use std::path::PathBuf;
    use std::process::Command;

    fn sandbox_binary() -> PathBuf {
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
        assert!(stdout.contains("sandbox"), "Help should mention sandbox");
        assert!(
            stdout.contains("USAGE"),
            "Help should contain USAGE section"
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
            "Help should contain USAGE section"
        );
    }
}
