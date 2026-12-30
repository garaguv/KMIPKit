# Command Line (`kmipkit`)

`kmipkit` is a standalone CLI for managing keys, certificates, secrets, envelope-encrypted files, server profiles, and crypto-agility policies on any KMIP 2.0, 2.1, or 3.0 server. Every command supports human-readable output and `--json` for scripts.

## Install

- **Prebuilt binary**: Download `kmipkit-cli-1.6.0-<platform>.tar.gz` (`.zip` on Windows) from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) and put `kmipkit` on your `PATH`. (Release archives also bundle standard compliance policy packs under `policies/`.)
- **Cargo**: `cargo install --locked kmipkit-cli`

Enable shell completions:

```bash
kmipkit completions bash > ~/.local/share/bash-completion/completions/kmipkit
kmipkit completions zsh  > ~/.kmipkit.zsh        # source after compinit
kmipkit completions fish > ~/.config/fish/completions/kmipkit.fish
```

## Configuration

Settings follow a strict precedence: **CLI flags > environment variables (`KMIP_*`) > config file** (`~/.config/kmipkit/config.yaml` or `KMIP_CONFIG`).

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmipkit-cli.schema.json
default: prod

servers:
  prod:
    host: kms.example.com
    port: 5696
    ca: /etc/kmipkit/ca.pem
    cert: /etc/kmipkit/client.pem
    key: /etc/kmipkit/client.key
    profile: "Cosmian KMS 5.30.0"   # omit for standard KMIP servers
```

Switch named servers anytime with `--server prod` (or `KMIP_SERVER=prod`).

## Five-minute tour

```bash
# 1. Verify connectivity, TLS negotiation, KMIP version, and suggested profile
kmipkit config check

# 2. Create an active AES-256 key
kmipkit key create --name reports --activate

# 3. Envelope-encrypt and decrypt a local file (KMS sees only the 32-byte data key)
kmipkit encrypt q4.pdf --key-id <id> --out q4.pdf.sealed --context q4
kmipkit decrypt q4.pdf.sealed --key-id <id> --out q4-restored.pdf --context q4

# 4. Find, rotate, revoke, and destroy
kmipkit key list --name reports
kmipkit key rotate <id>
kmipkit key revoke <id> --reason cessation
kmipkit key destroy <id>
```

## Command overview

Run `kmipkit <group> --help` for full flag details on any command:

| Command group | What it does |
|---|---|
| `kmipkit config check` | Tests connection, prints TLS details, KMIP versions, supported operations, and detected profile. |
| `kmipkit key ...` | Create, list, inspect, activate, rotate, revoke, destroy, obliterate, export, import, derive, wrap-for-cloud (BYOK). |
| `kmipkit attribute ...` | List, get, add, set, modify, adjust, and delete object attributes. |
| `kmipkit encrypt` / `decrypt` / `rewrap` | Envelope encryption & key-rotation rewrapping for local files. |
| `kmipkit crypto ...` | Server-side encrypt, decrypt, sign, verify, MAC, hash, encapsulate/decapsulate, RNG. |
| `kmipkit secret` / `opaque` / `split-key` | Manage secret data, opaque objects, and split keys. |
| `kmipkit certificate ...` | Issue, inspect, check expiring (`--within 30d`), and renew X.509 certificates. |
| `kmipkit policy ...` | Validate YAML policies, check KMS readiness, audit key inventory / CBOM, rotate due keys, migrate algorithms. |
| `kmipkit central ...` | Run or manage the central crypto-agility policy server. |
| `kmipkit transfer` | Migrate objects from one KMIP server to another (`--dry-run`, resumable journal). |
| `kmipkit profile probe` | Probe an unknown KMIP server and write its `profile.yaml`. |
| `kmipkit run` | Launch any program with `kmip:<secret>` values injected as environment variables. |
| `kmipkit send` | Send any raw KMIP or vendor operation directly from JSON/TTLV/XML. |
| `kmipkit fips-state` | Print whether OpenSSL's FIPS provider is active for the CLI process. |

> [!TIP]
> Destructive operations ask for confirmation interactively (and support `--dry-run` before passing `--yes` in automation). Use `--json` for machine-readable output in CI/CD pipelines.
