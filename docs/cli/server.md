# The server and the connection

What the server is, the connection to it, and this program. To change what a server does for everybody, or who
can use it, see [its administration](administration.md); to measure what it needs beyond KMIP,
[the profiles](profile.md).

From 1.6.0 on: `server ping`, `server log`, `--all` of `info` and `--offline` of `config check`.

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

With `--offline` it does not connect. It looks at the settings, at the files of TLS and at the key of the
client with its passphrase, and says which one is wrong, by the name you gave it with: for a machine that has
no way to the server yet, or a check of a configuration before it is used. If the key is in a device, OpenSSL
opens it, as it does to connect.

```text
$ kmipkit config check --offline --host kms.example.com --ca ca.pem --groups X25519:none-such
ca: ca.pem (flag)
groups: X25519:none-such (flag)
host: kms.example.com (flag)
not connected: (usage) --groups X25519:none-such: the key exchange group "none-such" is not one this OpenSSL has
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

With `--all` it asks for all that *Query* can say: the profiles of KMIP the server says it follows, its
capabilities, its validations, its generators of random numbers, its defaults, how a client can register. Each
goes in a line, by its name in KMIP. What the server does not answer is said at the end, and does not hide the
rest.

```text
$ kmipkit info --all
...
Server Information: {"Server Serial Number":"serial-1"}
RNG Parameters: {"RNG Algorithm":"Unspecified"}
not answered: Query Defaults Information
```

## `kmipkit server ping`

Asks the server only whether it answers (*Ping*, which KMIP 2.0 does not have), and says in how long. It is one
request, after the connection is open: for a monitor that looks at the server every minute.

```text
$ kmipkit server ping
it answers, over KMIP 2.1, in 2 ms
```

## `kmipkit server log MESSAGE`

Writes a message in the log of the server (*Log*): that a work begins, who does it and why, beside what the
server writes of each request. Where it goes, and who reads it, is for the server to say. Do not put a secret
in it.

```text
$ kmipkit server log "rotation of 2027 begins, ticket 4711"
logged: rotation of 2027 begins, ticket 4711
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
| `config check` | `{"ok": bool, "settings": {"host": {"value", "from": "flag"/"variable"/"file"}, ...}, "tls": {"version", "cipher_suite", "group"} (from 1.5.0 on), "server": (as info), "error": {"kind", "message", "hint"}}`; `tls` and `server` null with `--offline` |
| `info` | ``{"versions": ["2.1", ...], "version": "2.1", "vendor", "server_name", "product_name", "server_version", "operations": [...], "object_types": [...], "profile": "Cosmian KMS 5.30.0" or null, "profile_exact": bool, "all": with `--all`, an object with each thing said, by its name in KMIP (a list if it is said several times), "not_answered": with `--all`, the functions of Query without an answer}``; the last two, from 1.6.0 on, null without `--all` |
| `server ping` | `{"answers": true, "version", "milliseconds"}` |
| `server log` | `{"logged": the message}` |
| `fips-state` | `{"in_use", "openssl_version", "fips_by_default", "provider_loaded", "provider_name", "provider_version"}`; the last two null when it is not loaded |
