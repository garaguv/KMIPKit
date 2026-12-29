# The server and the connection

What the server is, the connection to it, and this program.

## `kmipkit config check`

Says where each setting came from, then connects and says what TLS agreed on (from 1.5.0
on) and what it found. On a failure it says what to check.

```text
$ kmipkit config check --server lab --port 1
configuration: /home/ana/.config/kmipkit/config.yaml (server lab)
ca: /home/ana/kms/ca.pem (file)
host: localhost (file)
port: 1 (flag)
...
not connected: (CONNECTION) KMIPKit: could not connect to localhost:1 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS usually has another).; check --host and --port, that the server runs, and the TLS files: --ca for its certificate, --cert and --key if it asks for a client certificate, --server-name if its certificate has another name
```

## `kmipkit info`

What the server is: the KMIP versions it speaks, its vendor and product,
its operations and object types, and the profile KMIPKit has for it. When
there is none for its version, it names the nearest one, to try with care.

```text
$ kmipkit info
server: the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
KMIP versions: 2.1, 2.0 (this connection: 2.1)
operations: Create, Create Key Pair, Register, Re-key, ...
object types: Certificate, Symmetric Key, Public Key, Private Key, ...
profile: Cosmian KMS 5.30.0 (--profile "Cosmian KMS 5.30.0")
```

## `kmipkit fips-state`

Whether OpenSSL's FIPS module is in use by the command line, with the OpenSSL and the
configuration it finds, and which version. From 1.5.0 on. It needs no server.

```text
$ kmipkit fips-state
FIPS module in use: no
OpenSSL: OpenSSL 3.5.5 27 Jan 2026
fips=yes in the default properties: no
provider "fips" loaded: no
```

It is a fact, not a certificate, and speaks of this program, not of yours: [how to read
it](../fips.md#asking-the-library). The exit status is 0 whatever the answer; a script looks at
`in_use` of `--json`.

## `kmipkit --version`

The version of the program, `kmipkit 1.5.1`, and nothing else. Also `-V`. From 1.4.0 on.

## `kmipkit completions SHELL`

A completion script for `bash`, `zsh`, `fish` or `powershell`
([Install](../cli.md#install)).

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `config check` | `{"ok": bool, "settings": {"host": {"value", "from": "flag"/"variable"/"file"}, ...}, "tls": {"version", "cipher_suite", "group"} (from 1.5.0 on), "server": (as info), "error": {"kind", "message", "hint"}}` |
| `info` | `{"versions": ["2.1", ...], "version": "2.1", "vendor", "server_name", "product_name", "server_version", "operations": [...], "object_types": [...], "profile": "Cosmian KMS 5.30.0" or null, "profile_exact": bool}` |
| `fips-state` | `{"in_use", "openssl_version", "fips_by_default", "provider_loaded", "provider_name", "provider_version"}`; the last two null when it is not loaded |
