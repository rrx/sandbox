# lunch-sandbox

OS-level sandbox wrapper for filesystem and network restriction using
[Birdcage](https://github.com/phylum-dev/birdcage).

`lunch-sandbox` wraps any command in an OS-level sandbox (macOS Seatbelt /
Linux seccomp via Birdcage), restricting filesystem and network access to only
what you explicitly allow. It was originally built for the
[lunch](https://github.com/rsadler/lunch) agent runner, but works as a
general-purpose sandbox for any process.

## Installation

### Via Cargo

```bash
cargo install lunch-sandbox
```

### Via pip

```bash
pip install lunch-sandbox
```

### From Source

```bash
git clone https://github.com/rsadler/sandbox.git
cd sandbox
cargo build --release
# Binary is at target/release/sandbox
```

## Usage

The installed binary is named `sandbox`.

### Concise Syntax (Recommended)

```bash
sandbox [-rwx PATH]... [OPTIONS] COMMAND [ARGS...]
```

Permission flags are combined Unix-style:

| Flag | Access |
|------|--------|
| `-r PATH` | Read-only |
| `-w PATH` | Read+write (implies read) |
| `-x PATH` | Execute+read (implies read) |
| `-rw PATH` | Read+write |
| `-rx PATH` | Read+execute |
| `-rwx PATH` | Read+write+execute |

### Verbose Syntax

```bash
sandbox [--allow-read PATH]... [OPTIONS] -- COMMAND [ARGS...]
```

Both syntaxes can be mixed freely.

### Examples

```bash
# Run ls with read+exec on /bin and full access to cwd
sandbox -rwx . -rx /bin ls -la

# Run python with network access and full environment
sandbox -rx /usr/bin -r /usr/lib --allow-network --allow-full-env python3 -c "print('hi')"

# Use a preset (includes sensible defaults for agent CLIs)
sandbox --preset agent-default -- /bin/echo hello

# Load config from a TOML file
sandbox --config sandbox.toml -- /bin/echo test

# Verbose mode (debug output on stderr)
sandbox -v -rx /bin --allow-full-env /bin/echo hello
```

### Options

| Option | Description |
|--------|-------------|
| `-h`, `--help` | Print help message and exit |
| `-v`, `--verbose` | Enable verbose/debug output on stderr |
| `--allow-read PATH` | Allow read access to PATH |
| `--allow-write PATH` | Allow write access to PATH |
| `--allow-exec PATH` | Allow execute access to PATH |
| `--allow-env VAR` | Allow access to environment variable VAR |
| `--allow-full-env` | Allow access to all environment variables |
| `--allow-network` | Allow network access |
| `--config FILE` | Load sandbox config from a TOML file |
| `--preset NAME` | Use a named preset (available: `agent-default`) |

## Configuration File

You can define sandbox settings in a TOML file:

```toml
read_paths = ["/usr/bin", "/bin", "/usr/lib"]
write_paths = ["/workspace"]
exec_paths = ["/usr/bin", "/bin"]
full_environment = true
network = false
```

Then use it with:

```bash
sandbox --config sandbox.toml -- your-command
```

CLI flags are merged on top of the config file settings, so you can use both
together.

## Presets

### `agent-default`

A sensible default for running AI agent CLIs:

- Read access to system paths (`/usr/bin`, `/bin`, `/usr/lib`, `/lib`, `/lib64`, `/etc/ssl`, `/etc/resolv.conf`)
- Execute access to `/usr/bin` and `/bin`
- Full environment (agents need API keys)
- Network access (agents call cloud APIs)
- Read+write to the current working directory

```bash
sandbox --preset agent-default -- your-agent-cli
```

## Library Usage

The `sandbox` library crate can also be used directly from Rust:

```rust
use sandbox::SandboxConfig;

let config = SandboxConfig {
    read_paths: vec!["/usr/bin".into(), "/usr/lib".into()],
    write_paths: vec!["/workspace".into()],
    exec_paths: vec!["/usr/bin".into()],
    env_vars: vec![],
    full_environment: true,
    network: true,
};

// Build CLI args for spawning via the sandbox binary
let (binary, args) = config.wrap_command("echo", &["hello".to_string()]);

// Or build a Birdcage sandbox directly
let sandbox = config.build_sandbox().unwrap();
```

## Platform Notes

- **macOS**: Uses Seatbelt (sandbox profiles). Write restrictions work correctly.
  Read restrictions are advisory only due to Seatbelt limitations.
- **Linux**: Uses seccomp-based sandboxing via Birdcage. Both read and write
  restrictions are enforced.
- **Windows**: Not supported by Birdcage.

## License

This project is licensed under **GPL-3.0-or-later** (GNU General Public
License v3.0 or later).

This license is required because the [Birdcage](https://github.com/phylum-dev/birdcage)
dependency is licensed GPL-3.0-or-later, and `lunch-sandbox` statically links it.

See [LICENSE](LICENSE) for the full license text.
