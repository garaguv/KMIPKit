# Release notes (2.0.x)

This section covers every release in the **KMIPKit 2.0** documentation line (`v2.0`).

Starting with `2.0.0`, the documentation website keeps a permanent snapshot for each `MAJOR.MINOR` line at `/KMIPKit/vX.Y/` (with the latest stable line also served at `/KMIPKit/`, and unreleased work on `main` at `/KMIPKit/dev/`). Patch releases (`2.0.1`, `2.0.2`, ...) update the `/KMIPKit/v2.0/` snapshot in place and add their notes below without overwriting newer or older minor lines.

## Releases in 2.0.x

| Version | Status | Notes |
|---|---|---|
| [2.0.0](2.0.0.md) | In preparation on `main` | First release of the 2.0 line: stricter TLS certificate verification (RFC 9525 SAN by default), explicit key purposes on creation shortcuts, C ABI v3, bounded pool wait by default, and updated language baselines. |

## Upgrading from 1.x

If you are migrating an existing application from KMIPKit `1.6.x`, read [Upgrading from 1.6 to 2.0.0](../upgrading-to-2.0.0.md) for the step-by-step migration checklist and behavioural changes.
