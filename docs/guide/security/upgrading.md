# Upgrading & Versioning

KMIPKit follows **Semantic Versioning** from `1.0.0` onward: only a `MAJOR` release breaks source compatibility, except where a `MINOR` adds stricter safety checks (such as message bounds or refusing malformed inputs).

> [!IMPORTANT]
> Always upgrade all KMIPKit packages used by a program together — including `kmipkit-agility` and the native library `kmipkit_c` where installed separately.

## Upgrading from 1.5.x to 1.6.0

Most programs require **no code changes**. Data written by earlier 1.x versions (envelopes, sealed files/columns, signed policies, transfer journals) remains readable. Check these tighter defaults if you hit an error:

- **Message item limit**: Responses with more than `262,144` items (structures + fields) are now refused by default. Use *Maximum Items* pagination on *Locate* or raise `limits.max_message_items`.
- **CRLs in `ca_file` refused**: Move any PEM CRL out of `ca_file`/`ca_pem` into `crl_file`/`crl_pem`.
- **File safety**: `rewrap_file` refuses symlink targets; `open_file`/`rewrap_file`/`info_file` refuse pipes/devices (use stream APIs); transfer journals must not be symlinks or group/world-writable (`chmod 600`).
- **Listener handshake limits**: Listeners enforce `handshake_timeout` (30s), `max_handshakes` (64), and `max_handshakes_per_address` (16). Raise `max_handshakes_per_address` if servers connect through a single load balancer IP.
- **Native library discovery**: Java and C# prefer their bundled library unless overridden via `KMIPKIT_LIBRARY` or `-Dkmipkit.library.path`; C# on Windows no longer searches `PATH`; setuid/privileged binaries ignore `KMIPKIT_*` environment variables.
- **C++ & Go**: Recompile against the 1.6.0 C headers (`kmipkit_c` 1.6.0).

## Upgrading from 1.5.0 to 1.5.1

Updates bundled OpenSSL inside prebuilt packages from 3.6.3 to **OpenSSL 4.0.4** (and fixes TLS session ticket rejection on listeners). No API changes.

> [!WARNING]
> **OpenSSL 4 removed `engines`.** If your custom `OPENSSL_CONF` contains an `engines = ...` line before your FIPS provider section, OpenSSL 4 stops reading that section silently. Remove the `engines` line and verify with `fips_state()`.

## Upgrading from 1.4.0 to 1.5.0

1.5.0 bumped the C ABI from `1` to `2` (`KMIP_ABI_VERSION = 2`) and aligned behavior across all eight languages:

- **Default HTTPS port** changed from `9998` to `5696` (pass `9998` explicitly for Cosmian KMS HTTPS).
- **Batches** are single-use after `send()` in every language (create a new batch instead of reusing one).
- **Rust**: `builder.pool(n)?` and `builder.pool_async(n).await?` return `Result`; `client.batch()` requires `mut`; `create_key_pair(..).name(priv, pub)` takes both names; `envelope.key()` returns an `Identifier`.
- **C**: `libkmipkit_c.so.2`; identifier parameters take `const kmip_id *` instead of raw `const char *`.
- **Java**: Identifier types are `Id` (compare strings via `id.text()`, not `id.equals("...")`).
- **Go**: `Transfer` with an empty `Only` list requires `Everything: true` to move all objects; cancelled calls return `*Error` (`StatusCancelled`) wrapping `context.Canceled`.

Full per-package changelogs and release archives are published on [GitHub Releases](https://github.com/garaguv/KMIPKit/releases).
