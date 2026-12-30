# What a server needs beyond KMIP

A [profile](../profiles.md) says what a product needs from its clients that KMIP does not say. `--profile` uses
one ([the connection](../cli.md#the-connection)); these commands say which there are, what is in each, whether the
file of one is right, and make that of a server nobody has measured.

All of it from 1.6.0 on.

## `kmipkit profile list`

The products the library has a profile for, with their versions, and that of `--profile-file` if it is given. It
needs no server: which one fits a server is said by [`kmipkit info`](server.md#kmipkit-info).

```text
$ kmipkit profile list --profile-file example.kmip-profile.yaml
Cosmian KMS  5.30.0
Utimaco ESKM  8.50.0, 8.54.9
keytend-kmip-server  0.10.0  (needs nothing beyond KMIP)
PyKMIP  0.11.0  (needs nothing beyond KMIP)
Example KMS  1.2.0, 1.3.0
```

## `kmipkit profile show NAME`

What a profile sets for a product at a version, `"PRODUCT VERSION"`, each thing with why: what the client does
because of it, what was seen, what KMIP says and what shows it. It needs no server.

```text
$ kmipkit profile show "Example KMS 1.3.0" --profile-file example.kmip-profile.yaml
Example KMS 1.3.0
measured: by hand
mask_names=number
  what: A mask is written as its number.
  why: It reads no names.
  KMIP: Both are valid.
  shown by: a test (2026-12-10)
```

One that sets nothing says `it needs nothing beyond KMIP`, and its `settings` are empty with `--json`: the server
was measured, and `--profile` with it changes nothing.

Each line `NAME=VALUE` is what [`--setting`](../cli.md#the-connection) takes, to try one without a profile.

## `kmipkit profile check FILE`

Looks at the file of a profile ([its format](../profiles/format.md)) without a server and without using it. It
says what is wrong, with its line; the exit status is then 3.

```text
$ kmipkit profile check example.kmip-profile.yaml
example.kmip-profile.yaml: valid
```

## `kmipkit probe [-- OPTION...]`

Measures a server: it tries each setting, and writes the profile of the server and a report. It is
[`kmipkit-probe`](../probe.md), the program of that name, inside `kmipkit` and with its connection: `--server`,
the variables and the options of TLS are those of every other command. What is of the probe alone goes after
`--`; `kmipkit probe -- --help` lists it, and there `--out FOLDER` is where the files go.

```bash
kmipkit probe --server lab -- --out probe/
```

> [!WARNING]
> **It makes objects of its own in the server**, to see what it does with them, and destroys them at the end:
> [what it leaves](../probe.md#what-it-leaves-on-the-server). Ctrl-C ends it after it has cleaned up. With
> `--dry-run` it makes nothing and only asks (the `--read-only` of the probe), and the settings that need an
> object are not measured.

- `--transport` and `--kmip-version` say the only ones to measure; without them it tries all. `--port` is the port of
  `--transport`: that of KMIP over TLS, or that of HTTPS. If the server has both, the other goes after `--`:
  `-- --https-port 9998`.
- What goes after `--` cannot have `--host`: the password and the certificates are for the server of the connection. Nor
  `--password`, `--device-password` or `--pkcs12-password`: a password is never an option, and `--password-file` and the
  others before `--` name the file that has it.
- `--profile`, `--setting` and `--retry` mean nothing here: it measures what they would say.
- `--policy`, `--trace`, `--json`, `--credential-file` and `--vendor-file` are wrong usage, as the probe has none of
  them. The passphrase of the key is taken only from `KMIPKIT_PROBE_KEY_PASSPHRASE`.
- The exit status is 0 if all was decided; 3 if something needs a person (the 2 of the program); and 1 if it
  failed, or could not clean up.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)). `probe` has none: its files are what
it gives.

| Command | Shape |
|---|---|
| `profile list` | `{"profiles": [{"product", "versions": [...], "vendor": the product whose [names](vendor.md) it uses, or null, "built_in": bool, "source": where it was measured}]}` |
| `profile show` | `{"product", "version", "vendor", "built_in", "source", "settings": [{"setting", "value", "since", "until": null if the last version needs it too, "note": {"date", "change", "reason", "standard", "evidence"}}]}` |
| `profile check` | As [`policy validate`](policy.md#json), of one file |
