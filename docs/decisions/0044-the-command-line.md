# 0044. The command line `kmipkit`: a crate over the library, for administrators and scripts

**Status:** Accepted · 2026-12-17. Adds to
[0025](0025-publishing-to-registries.md) (a sixteenth package) and
[0033](0033-the-profile-probe.md) (built and released as the probe). Amended
2026-12-28: point 3 ([below](#amended-2026-12-28-a-server-of-the-file-is-for-its-host))

## Context

An administrator who wants to make a key, revoke one, encrypt a file or see
which keys break a policy had to write a program for it. Every KMS has its
own command line, each different, and none knows KMIPKit's policies,
envelope format or server profiles. Scripts and CI jobs need the same, with
an output they can read and an exit status they can trust.

## Decision

1. **A crate of its own, `kmipkit-cli`, whose program is `kmipkit`**, over
   `kmipkit` (with `profile-files`) and `kmipkit-agility`. It implements
   nothing of them again: a policy is checked, applied, inventoried and
   rotated by the crate of crypto-agility; files are sealed by the
   library's `envelope`. A subcommand the crates do not offer is left out.
2. **Released as the probe**: package `cli`, tag `cli-vX.Y.Z`, programs for
   the five platforms of the C library, built by its jobs and tried before
   they are packed, and the crate on crates.io (its first publish with a
   token). It starts at 1.1.0, the version of KMIPKit it comes with.
3. **The connection** is that of the probe and the examples: the same flags
   and `KMIP_*` variables, then a configuration file of named servers, in
   that order. The file is the YAML subset of the profiles, read by hand. A
   password is never a flag nor in the file: a variable, a file only its
   owner reads, or asked without echo.
4. **No new dependency**: options parsed by hand as the probe does,
   `serde_json` for `--json`, `nix` (already there for the probe) to ask for
   a password without echo. No color at all.
5. **A contract for scripts**: `--json` for every command, with shapes in
   [cli.md](../cli.md) that only grow; errors on standard error with the
   kind and the hint; exit status 0 ok, 1 failed, 2 usage, 3 findings. A
   change to them is a MAJOR version of the package.
6. **Safe by default**: revoking, destroying and rotating by a policy say
   what they touch and ask on a terminal, and need `--yes` otherwise; key
   material and plaintext reach the terminal only with `--show`; the files
   it writes are new and readable only by their owner.

## Consequences

- The tool is tested against the fake server of the tests, command by
  command, with its errors and JSON shapes; a test checks that
  [cli.md](../cli.md) names every command and option.
- A key pair is made with the server's defaults; `key import` takes
  symmetric keys as raw bytes only. Wider forms come when they are asked
  for.
- On Windows the password prompt echoes; the variable or the file is the
  way there.

## Amended 2026-12-28: a server of the file is for its host

From 1.6.0 on, the order of point 3 (a flag, a variable, the file) is that of one server. What the
file says of a server, its password and what it trusts included, is not used for another host. The
server of `default:` is left out if `--host` or `KMIP_HOST` says another host, and one that was named
is then an error. To ask before mixing the two was rejected: a script cannot answer.

In the same way, a sealed file does not choose the key it is opened with: `rewrap` needs `--from`, and
`decrypt` needs `--key-id` or `--any-key`.
