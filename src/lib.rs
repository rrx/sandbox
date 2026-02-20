// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2024 Ryan Sadler

//! Sandbox configuration and builder for restricting subprocess access.
//!
//! Provides [`SandboxConfig`] for configuring filesystem and network restrictions
//! using the [Birdcage](https://github.com/phylum-dev/birdcage) library.
//!
//! # Example
//!
//! ```no_run
//! use sandbox::SandboxConfig;
//!
//! let config = SandboxConfig {
//!     read_paths: vec!["/usr/bin".into(), "/usr/lib".into()],
//!     write_paths: vec!["/workspace".into()],
//!     exec_paths: vec!["/usr/bin".into()],
//!     env_vars: vec![],
//!     full_environment: true,
//!     network: true,
//! };
//! ```

use anyhow::{Context, Result};
use birdcage::error::Error as BirdcageError;
use birdcage::{Birdcage, Exception, Sandbox};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::{Child, Command};
use tracing::debug;

/// The name of the sandbox binary.
///
/// Used by callers that need to spawn the sandbox wrapper as a subprocess.
pub const SANDBOX_BINARY_NAME: &str = "sandbox";

/// Configuration for the OS-level sandbox.
///
/// Specifies which filesystem paths, environment variables, and network access
/// should be allowed inside the sandbox. Everything not explicitly allowed is denied.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SandboxConfig {
    /// Paths with read-only access.
    #[serde(default)]
    pub read_paths: Vec<PathBuf>,

    /// Paths with read+write access.
    #[serde(default)]
    pub write_paths: Vec<PathBuf>,

    /// Paths with execute+read access.
    #[serde(default)]
    pub exec_paths: Vec<PathBuf>,

    /// Individual environment variables to allow.
    #[serde(default)]
    pub env_vars: Vec<String>,

    /// Allow access to all environment variables.
    #[serde(default)]
    pub full_environment: bool,

    /// Allow network access.
    #[serde(default)]
    pub network: bool,
}

impl SandboxConfig {
    /// Create a new empty sandbox config (deny-all by default).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a default config suitable for running agent CLIs.
    ///
    /// Allows:
    /// - Read access to system paths (`/usr/bin`, `/bin`, `/usr/lib`, `/lib`, `/lib64`, `/etc/ssl`, `/etc/resolv.conf`)
    /// - Execute access to `/usr/bin` and `/bin`
    /// - Full environment (agents need API keys like `ANTHROPIC_API_KEY`)
    /// - Network access (agents call cloud APIs)
    /// - Read+write access to the specified working directory
    pub fn agent_default(cwd: &std::path::Path) -> Self {
        Self {
            read_paths: default_read_paths(),
            write_paths: vec![cwd.to_path_buf()],
            exec_paths: default_exec_paths(),
            env_vars: vec![],
            full_environment: true,
            network: true,
        }
    }

    /// Build a Birdcage sandbox from this configuration.
    ///
    /// Adds all configured exceptions to a new Birdcage instance.
    /// Returns the configured sandbox ready for spawning.
    pub fn build_sandbox(&self) -> Result<Birdcage> {
        let mut sandbox = Birdcage::new();

        // Add read-only path exceptions
        for path in &self.read_paths {
            if path.exists() {
                debug!("Sandbox: allowing read access to {:?}", path);
                sandbox
                    .add_exception(Exception::Read(path.clone()))
                    .map_err(|e| birdcage_error_to_anyhow(e, "read", path))?;
            } else {
                debug!(
                    "Sandbox: skipping non-existent read path {:?} (may exist at runtime)",
                    path
                );
            }
        }

        // Add read+write path exceptions
        for path in &self.write_paths {
            if path.exists() {
                debug!("Sandbox: allowing write access to {:?}", path);
                sandbox
                    .add_exception(Exception::WriteAndRead(path.clone()))
                    .map_err(|e| birdcage_error_to_anyhow(e, "write", path))?;
            } else {
                debug!(
                    "Sandbox: skipping non-existent write path {:?} (may exist at runtime)",
                    path
                );
            }
        }

        // Add execute+read path exceptions
        for path in &self.exec_paths {
            if path.exists() {
                debug!("Sandbox: allowing exec access to {:?}", path);
                sandbox
                    .add_exception(Exception::ExecuteAndRead(path.clone()))
                    .map_err(|e| birdcage_error_to_anyhow(e, "exec", path))?;
            } else {
                debug!(
                    "Sandbox: skipping non-existent exec path {:?} (may exist at runtime)",
                    path
                );
            }
        }

        // Add environment variable exceptions
        if self.full_environment {
            debug!("Sandbox: allowing full environment access");
            sandbox
                .add_exception(Exception::FullEnvironment)
                .context("Failed to add full environment exception")?;
        } else {
            for var in &self.env_vars {
                debug!("Sandbox: allowing env var {:?}", var);
                sandbox
                    .add_exception(Exception::Environment(var.clone()))
                    .with_context(|| format!("Failed to add environment exception for {}", var))?;
            }
        }

        // Add network exception
        if self.network {
            debug!("Sandbox: allowing network access");
            sandbox
                .add_exception(Exception::Networking)
                .context("Failed to add networking exception")?;
        }

        Ok(sandbox)
    }

    /// Build a sandbox and spawn a command inside it.
    ///
    /// This is the main entry point for running a sandboxed process.
    /// The sandbox restrictions are applied before the child process is spawned.
    pub fn spawn(&self, command: Command) -> Result<Child> {
        let sandbox = self.build_sandbox()?;
        sandbox
            .spawn(command)
            .context("Failed to spawn sandboxed process")
    }

    /// Build CLI arguments for passing this config to the `sandbox` binary.
    ///
    /// Uses concise Unix-style permission flags where possible:
    /// - `-r /path` for read-only
    /// - `-w /path` for write-only
    /// - `-x /path` for exec-only
    /// - `-rw /path`, `-rx /path`, `-rwx /path` for combinations
    ///
    /// Paths that appear in multiple permission sets are combined into a single
    /// flag (e.g., a path in both `read_paths` and `exec_paths` becomes `-rx /path`).
    ///
    /// Boolean flags like `--allow-full-env` and `--allow-network` use long-form
    /// since they don't have concise equivalents.
    pub fn to_cli_args(&self) -> Vec<String> {
        use std::collections::BTreeMap;

        // Collect all unique paths with their permission bits (r, w, x).
        // Use BTreeMap for deterministic ordering in tests.
        let mut perms: BTreeMap<String, (bool, bool, bool)> = BTreeMap::new();

        for path in &self.read_paths {
            let key = path.display().to_string();
            let entry = perms.entry(key).or_insert((false, false, false));
            entry.0 = true;
        }
        for path in &self.write_paths {
            let key = path.display().to_string();
            let entry = perms.entry(key).or_insert((false, false, false));
            entry.1 = true;
        }
        for path in &self.exec_paths {
            let key = path.display().to_string();
            let entry = perms.entry(key).or_insert((false, false, false));
            entry.2 = true;
        }

        let mut args = Vec::new();

        // Emit concise permission flags for each path
        for (path, (r, w, x)) in &perms {
            let mut flag = String::from("-");
            if *r {
                flag.push('r');
            }
            if *w {
                flag.push('w');
            }
            if *x {
                flag.push('x');
            }
            args.push(flag);
            args.push(path.clone());
        }

        // Boolean flags (no concise equivalent)
        if self.full_environment {
            args.push("--allow-full-env".to_string());
        } else {
            for var in &self.env_vars {
                args.push("--allow-env".to_string());
                args.push(var.clone());
            }
        }

        if self.network {
            args.push("--allow-network".to_string());
        }

        args
    }

    /// Build a full argument list for spawning a command via the `sandbox` binary.
    ///
    /// Returns the sandbox binary name and the complete argument list including
    /// the target command with its arguments. Uses `--` as a separator to clearly
    /// delimit sandbox flags from the wrapped command.
    ///
    /// # Example
    ///
    /// ```
    /// use sandbox::SandboxConfig;
    ///
    /// let config = SandboxConfig {
    ///     read_paths: vec!["/usr/lib".into()],
    ///     ..SandboxConfig::new()
    /// };
    /// let (binary, args) = config.wrap_command("echo", &["hello".to_string()]);
    /// assert_eq!(binary, "sandbox");
    /// // Concise: -r /usr/lib -- echo hello
    /// assert!(args.contains(&"-r".to_string()));
    /// assert!(args.contains(&"echo".to_string()));
    /// ```
    pub fn wrap_command(&self, command: &str, command_args: &[String]) -> (String, Vec<String>) {
        let mut sandbox_args = self.to_cli_args();
        sandbox_args.push("--".to_string());
        sandbox_args.push(command.to_string());
        sandbox_args.extend(command_args.iter().cloned());
        (SANDBOX_BINARY_NAME.to_string(), sandbox_args)
    }

    /// Parse a SandboxConfig from a TOML table value.
    pub fn from_toml_value(value: &toml::Value) -> Result<Self> {
        let config: SandboxConfig = value.clone().try_into().context("Invalid sandbox config")?;
        Ok(config)
    }

    /// Merge another config into this one.
    ///
    /// **Path fields** (`read_paths`, `write_paths`, `exec_paths`, `env_vars`) are
    /// combined additively — entries from `other` are appended to `self`.
    ///
    /// **Boolean fields** (`full_environment`, `network`) are merged with
    /// **additive-only** semantics: if `other` sets a boolean to `true`, `self`
    /// is updated to `true`. A `false` value in `other` does **not** override a
    /// `true` value in `self`. This is by design for the CLI-override pattern,
    /// where CLI flags default to `false` and should not accidentally disable
    /// settings from a config file.
    ///
    /// If you need to explicitly disable a boolean, set it on `self` directly
    /// rather than relying on merge.
    pub fn merge(&mut self, other: &SandboxConfig) {
        self.read_paths.extend(other.read_paths.iter().cloned());
        self.write_paths.extend(other.write_paths.iter().cloned());
        self.exec_paths.extend(other.exec_paths.iter().cloned());
        self.env_vars.extend(other.env_vars.iter().cloned());
        if other.full_environment {
            self.full_environment = true;
        }
        if other.network {
            self.network = true;
        }
    }
}

/// Default read-only paths for system libraries and SSL certificates.
pub fn default_read_paths() -> Vec<PathBuf> {
    [
        "/usr/bin",
        "/bin",
        "/usr/lib",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/resolv.conf",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

/// Default executable paths.
pub fn default_exec_paths() -> Vec<PathBuf> {
    ["/usr/bin", "/bin"].iter().map(PathBuf::from).collect()
}

/// Convert a Birdcage error to an anyhow error with context.
fn birdcage_error_to_anyhow(
    err: BirdcageError,
    access_type: &str,
    path: &std::path::Path,
) -> anyhow::Error {
    anyhow::anyhow!(
        "Failed to add {} exception for {:?}: {}",
        access_type,
        path,
        err
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_config_default() {
        let config = SandboxConfig::new();
        assert!(config.read_paths.is_empty());
        assert!(config.write_paths.is_empty());
        assert!(config.exec_paths.is_empty());
        assert!(config.env_vars.is_empty());
        assert!(!config.full_environment);
        assert!(!config.network);
    }

    #[test]
    fn test_sandbox_config_agent_default() {
        let cwd = std::env::current_dir().unwrap();
        let config = SandboxConfig::agent_default(&cwd);
        assert!(!config.read_paths.is_empty());
        assert!(config.write_paths.contains(&cwd));
        assert!(!config.exec_paths.is_empty());
        assert!(config.full_environment);
        assert!(config.network);
    }

    #[test]
    fn test_to_cli_args_empty() {
        let config = SandboxConfig::new();
        let args = config.to_cli_args();
        assert!(args.is_empty());
    }

    #[test]
    fn test_to_cli_args_full() {
        let config = SandboxConfig {
            read_paths: vec![PathBuf::from("/usr/lib")],
            write_paths: vec![PathBuf::from("/workspace")],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            env_vars: vec![],
            full_environment: true,
            network: true,
        };
        let args = config.to_cli_args();
        // Concise flags: -r /usr/lib, -x /usr/bin, -w /workspace
        assert!(args.contains(&"-r".to_string()));
        assert!(args.contains(&"/usr/lib".to_string()));
        assert!(args.contains(&"-w".to_string()));
        assert!(args.contains(&"/workspace".to_string()));
        assert!(args.contains(&"-x".to_string()));
        assert!(args.contains(&"/usr/bin".to_string()));
        assert!(args.contains(&"--allow-full-env".to_string()));
        assert!(args.contains(&"--allow-network".to_string()));
    }

    #[test]
    fn test_to_cli_args_combined_permissions() {
        // A path in both read and exec should produce -rx
        let config = SandboxConfig {
            read_paths: vec![PathBuf::from("/usr/bin")],
            write_paths: vec![],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            env_vars: vec![],
            full_environment: false,
            network: false,
        };
        let args = config.to_cli_args();
        assert!(args.contains(&"-rx".to_string()));
        assert!(args.contains(&"/usr/bin".to_string()));
        assert_eq!(args.len(), 2); // Just -rx /usr/bin
    }

    #[test]
    fn test_to_cli_args_rwx() {
        // A path in all three should produce -rwx
        let config = SandboxConfig {
            read_paths: vec![PathBuf::from(".")],
            write_paths: vec![PathBuf::from(".")],
            exec_paths: vec![PathBuf::from(".")],
            env_vars: vec![],
            full_environment: false,
            network: false,
        };
        let args = config.to_cli_args();
        assert!(args.contains(&"-rwx".to_string()));
        assert!(args.contains(&".".to_string()));
        assert_eq!(args.len(), 2);
    }

    #[test]
    fn test_to_cli_args_env_vars() {
        let config = SandboxConfig {
            read_paths: vec![],
            write_paths: vec![],
            exec_paths: vec![],
            env_vars: vec!["ANTHROPIC_API_KEY".to_string(), "HOME".to_string()],
            full_environment: false,
            network: false,
        };
        let args = config.to_cli_args();
        assert!(args.contains(&"--allow-env".to_string()));
        assert!(args.contains(&"ANTHROPIC_API_KEY".to_string()));
        assert!(args.contains(&"HOME".to_string()));
        assert!(!args.contains(&"--allow-full-env".to_string()));
        assert!(!args.contains(&"--allow-network".to_string()));
    }

    #[test]
    fn test_merge_configs() {
        let mut base = SandboxConfig {
            read_paths: vec![PathBuf::from("/usr/lib")],
            write_paths: vec![],
            exec_paths: vec![],
            env_vars: vec![],
            full_environment: false,
            network: false,
        };

        let override_config = SandboxConfig {
            read_paths: vec![PathBuf::from("/etc/ssl")],
            write_paths: vec![PathBuf::from("/workspace")],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            env_vars: vec![],
            full_environment: true,
            network: true,
        };

        base.merge(&override_config);

        assert_eq!(base.read_paths.len(), 2);
        assert!(base.read_paths.contains(&PathBuf::from("/usr/lib")));
        assert!(base.read_paths.contains(&PathBuf::from("/etc/ssl")));
        assert_eq!(base.write_paths.len(), 1);
        assert_eq!(base.exec_paths.len(), 1);
        assert!(base.full_environment);
        assert!(base.network);
    }

    #[test]
    fn test_from_toml_value() {
        let toml_str = r#"
            read_paths = ["/usr/lib"]
            write_paths = ["/workspace"]
            exec_paths = ["/usr/bin"]
            full_environment = true
            network = false
        "#;
        let value: toml::Value = toml::from_str(toml_str).unwrap();
        let config = SandboxConfig::from_toml_value(&value).unwrap();
        assert_eq!(config.read_paths, vec![PathBuf::from("/usr/lib")]);
        assert_eq!(config.write_paths, vec![PathBuf::from("/workspace")]);
        assert_eq!(config.exec_paths, vec![PathBuf::from("/usr/bin")]);
        assert!(config.full_environment);
        assert!(!config.network);
    }

    #[test]
    fn test_default_read_paths() {
        let paths = default_read_paths();
        assert!(paths.contains(&PathBuf::from("/usr/bin")));
        assert!(paths.contains(&PathBuf::from("/usr/lib")));
        assert!(paths.contains(&PathBuf::from("/etc/ssl")));
    }

    #[test]
    fn test_default_exec_paths() {
        let paths = default_exec_paths();
        assert!(paths.contains(&PathBuf::from("/usr/bin")));
        assert!(paths.contains(&PathBuf::from("/bin")));
    }

    #[test]
    fn test_wrap_command() {
        let config = SandboxConfig {
            read_paths: vec![PathBuf::from("/usr/lib")],
            write_paths: vec![],
            exec_paths: vec![],
            env_vars: vec![],
            full_environment: true,
            network: false,
        };

        let (binary, args) = config.wrap_command("echo", &["hello".to_string()]);
        assert_eq!(binary, SANDBOX_BINARY_NAME);
        // Concise: -r /usr/lib
        assert!(args.contains(&"-r".to_string()));
        assert!(args.contains(&"/usr/lib".to_string()));
        assert!(args.contains(&"--allow-full-env".to_string()));
        assert!(args.contains(&"--".to_string()));
        assert!(args.contains(&"echo".to_string()));
        assert!(args.contains(&"hello".to_string()));
        // Network should not be in args since it's false
        assert!(!args.contains(&"--allow-network".to_string()));
    }

    #[test]
    fn test_sandbox_binary_name() {
        assert_eq!(SANDBOX_BINARY_NAME, "sandbox");
    }
}
