# The command line: `kmipkit`

`kmipkit` is a program that manages keys on any KMIP server from a terminal
or a script. It makes, finds, rotates, revokes, destroys, exports and imports keys, certificates and
secrets, and reads and changes their attributes. It lists all there is, also as a CBOM. It encrypts and
decrypts files with [envelope encryption](envelope.md), and has the server encrypt, sign and make tokens
with its keys. It checks [crypto-agility](agility.md) policies, lists the keys that break them, rotates
the keys that are due, and serves the policies to other programs.
Its output is text for people, or JSON for scripts (`--json`).

It is the crate `kmipkit-cli`, written over the Rust library, from 1.1.0 on.
Anything it does, a program can do with the library in any language; the
tool is for the work an administrator or a CI job does by hand.

## Install

- **A program for your platform**: the [GitHub release](https://github.com/garaguv/KMIPKit/releases/latest) has
  `kmipkit-cli-X.Y.Z-<platform>.tar.gz` (`linux-x86_64`, `linux-aarch64`,
  `macos-arm64`, `macos-x86_64`) and `kmipkit-cli-X.Y.Z-windows-x86_64.zip`.
  Unpack it and put `kmipkit` in your `PATH`. On Linux it needs OpenSSL 3
  (RHEL 9, Debian 12, Ubuntu 22.04 and newer have it); on macOS and Windows
  OpenSSL is built in. How to check a download: [releases.md](releases.md).
  From 1.3.0 on, its folder `policies/` has the
  [policies for standards](agility/packs.md) (PCI DSS, NIST SP 800-57,
  CNSA 2.0, ENS), to copy and use one at a time.
- **With Rust** 1.94 or later and OpenSSL 3 with its headers:
  `cargo install --locked kmipkit-cli`.
- **From this repository**: `cargo build --release -p kmipkit-cli`, then
  `target/release/kmipkit`.

Completion of commands and options in your shell:

```bash
kmipkit completions bash > ~/.local/share/bash-completion/completions/kmipkit
kmipkit completions zsh  > ~/.kmipkit.zsh           # and `source ~/.kmipkit.zsh` in ~/.zshrc, after compinit
kmipkit completions fish > ~/.config/fish/completions/kmipkit.fish
kmipkit completions powershell >> $PROFILE
```

## First steps in five minutes

1. Say where the server is, and check it:

   ```bash
   export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=me.pem KMIP_KEY=me.key
   kmipkit config check
   ```

   ```text
   ca: ca.pem (variable)
   cert: me.pem (variable)
   host: kms.example.com (variable)
   ...
   connected.
   TLS: TLSv1.3, TLS_AES_256_GCM_SHA384, X25519MLKEM768
   server: the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
   KMIP versions: 2.1, 2.0 (this connection: 2.1)
   operations: Create, Create Key Pair, Register, ...
   profile: Cosmian KMS 5.30.0 (--profile "Cosmian KMS 5.30.0")
   ```

   If the server has a profile in KMIPKit, give it: `export
   KMIP_PROFILE="Cosmian KMS 5.30.0"`. Without one the tool speaks standard
   KMIP.

2. Make a key and use it:

   ```bash
   kmipkit key create --name reports --activate
   # 9a1d...  (Active)
   kmipkit encrypt q4.pdf --key-id 9a1d... --out q4.pdf.sealed --context q4
   kmipkit decrypt q4.pdf.sealed --key-id 9a1d... --out q4-again.pdf --context q4
   ```

3. Find it again and retire it:

   ```bash
   kmipkit key list --name reports
   kmipkit key revoke 9a1d... --reason cessation
   kmipkit key destroy 9a1d...
   ```

## The connection

Each setting comes from, in this order: a flag, a variable, the
configuration file. The first that says it wins. What the file says of a server
is for the `host` of that server alone ([below](#a-server-of-the-file-is-for-its-host)).

| Flag | Variable | In the file | What it is |
|---|---|---|---|
| `--host HOST` | `KMIP_HOST` | `host` | The server. Required. |
| `--port PORT` | `KMIP_PORT` | `port` | Default 5696, also over HTTPS, which Eviden KMS (formerly Cosmian KMS) has on 9998. |
| `--ca FILE` | `KMIP_CA` | `ca` | The CA certificates (PEM) the server is verified with. Default: the system's. |
| `--cert FILE`, `--key FILE` | `KMIP_CERT`, `KMIP_KEY` | `cert`, `key` | The client certificate and its key (PEM), together. |
| `--key-passphrase-file FILE` | `KMIP_KEY_PASSPHRASE_FILE` | `key-passphrase-file` | The file of the passphrase of the key, when it is encrypted. |
| `--pkcs12 FILE` | `KMIP_PKCS12` | `pkcs12` | The client certificate and its key in one PKCS#12 archive, instead of `cert` and `key`. |
| `--pkcs12-password-file FILE` | `KMIP_PKCS12_PASSWORD_FILE` | `pkcs12-password-file` | The file of the password of the archive. |
| `--server-name NAME` | `KMIP_SERVER_NAME` | `server-name` | The name the server's certificate is checked against, when it is not the host. |
| `--minimum-tls-version`, `--maximum-tls-version` | `KMIP_MINIMUM_TLS_VERSION`, `KMIP_MAXIMUM_TLS_VERSION` | `minimum-tls-version`, `maximum-tls-version` | `1.2` or `1.3`: the oldest TLS accepted (default 1.2) and the newest offered (default: the newest there is). |
| `--cipher-list LIST` | `KMIP_CIPHER_LIST` | `cipher-list` | The cipher suites of TLS 1.2. This and the next three are lists separated by colons, with the names of OpenSSL and its own by default ([lists of a policy](tls-recipes.md)). |
| `--cipher-suites LIST` | `KMIP_CIPHER_SUITES` | `cipher-suites` | Those of TLS 1.3. |
| `--groups LIST` | `KMIP_GROUPS` | `groups` | The key exchange groups, the first preferred. |
| `--signature-algorithms LIST` | `KMIP_SIGNATURE_ALGORITHMS` | `signature-algorithms` | The signature algorithms of the handshake. |
| `--crl-file FILE` | `KMIP_CRL_FILE` | `crl-file` | The [revocation lists](tls-recipes.md#revoked-certificates) (PEM) that the server's certificate and its chain are looked for in. Default: nothing is checked. Read for each connection. |
| `--allow-common-name` | `KMIP_ALLOW_COMMON_NAME` | `allow-common-name` | `true`: a certificate that has no host name in its *Subject Alternative Name* is taken by its *Common Name*. Default `false` ([where the name is looked for](tls-recipes.md#the-name-of-the-server)). From 2.0.0 on. |
| `--disable-tls-session-reuse` | `KMIP_DISABLE_TLS_SESSION_REUSE` | `disable-tls-session-reuse` | `true`: a whole TLS handshake for every connection. Default `false`: a later connection offers the server the [TLS session](tls-recipes.md#reusing-sessions) of an earlier one. From 1.6.0 on. |
| `--kmip-version X.Y` | `KMIP_VERSION` | `kmip-version` | 2.0, 2.1 or 3.0. Default: negotiated. |
| `--profile NAME` | `KMIP_PROFILE` | `profile` | The server's [profile](profiles.md), product and version: `"Cosmian KMS 5.30.0"`. Default: standard KMIP. |
| `--profile-file FILE` | `KMIP_PROFILE_FILE` | `profile-file` | A [profile file](profiles/format.md) to load first; `--profile` then names it. |
| `--vendor NAME` | `KMIP_VENDOR` | `vendor` | The [vendor](vendors.md) whose tags, values and operations are known by their names: `cosmian`, or that of the file below. Default: that of the profile. From 1.6.0 on. |
| `--vendor-file FILE` | `KMIP_VENDOR_FILE` | `vendor-file` | The [file](../vendors/README.md) of a vendor the library does not know; [`kmipkit vendor check`](cli/vendor.md) says what is wrong in it. From 1.6.0 on. |
| `--transport NAME` | `KMIP_TRANSPORT` | `transport` | `ttlv-tls` (default), `ttlv-https`, `json-https` or `xml-https`. |
| `--https-path PATH` | `KMIP_HTTPS_PATH` | `https-path` | The path of the requests over HTTPS. Default `/kmip`. |
| `--timeout SECONDS` | `KMIP_TIMEOUT` | `timeout` | The longest that connecting, a read or a write may take. Default 30, [that of the library](configuration.md#timeouts). |
| `--connect-timeout SECONDS` | `KMIP_CONNECT_TIMEOUT` | `connect-timeout` | The longest that connecting may take, when it is not `timeout`. |
| `--exchange-timeout SECONDS` | `KMIP_EXCHANGE_TIMEOUT` | `exchange-timeout` | The longest that a request and its whole answer may take. Default 120. |
| `--connection MODE` | `KMIP_CONNECTION` | `connection` | `persistent` (default), or `per-request`: a connection for each request, for a server that closes it after its answer. |
| `--username NAME` | `KMIP_USERNAME` | `username` | A user name sent with every request. |
| `--password-file FILE` | `KMIP_PASSWORD_FILE` | `password-file` | The file of its password. Without a user name it is an error. |
| `--device-serial-number TEXT` | `KMIP_DEVICE_SERIAL_NUMBER` | `device-serial-number` | The *Device* credential, for a server that knows its clients by it: the serial number. Any of its fields is enough to send it, with every request. |
| `--device-password-file FILE` | `KMIP_DEVICE_PASSWORD_FILE` | `device-password-file` | The file of its password. |
| `--device-identifier`, `--network-identifier`, `--machine-identifier`, `--media-identifier` | `KMIP_DEVICE_IDENTIFIER`, `KMIP_NETWORK_IDENTIFIER`, `KMIP_MACHINE_IDENTIFIER`, `KMIP_MEDIA_IDENTIFIER` | `device-identifier`, `network-identifier`, `machine-identifier`, `media-identifier` | Its other fields. |
| `--credential-file FILE` | `KMIP_CREDENTIAL_FILE` | `credential-file` | The file of a *Credential* of KMIP, of any type, or of several (an *Authentication*), in JSON, XML or TTLV, sent with every request: a one-time password, an attestation, or the ticket of [`kmipkit session login`](cli/administration.md#kmipkit-session-login). Only its owner may read it (`chmod 600`). From 1.6.0 on. |
| `--setting NAME=VALUE` | `KMIP_SETTING` | `setting` | One of the [settings of server compatibility](profiles.md), by its name in a [profile](profiles/format.md): `mask_names=number`; or `identifier_check=off`. It goes before what `--profile` says. The option may be given several times; the variable and the file separate them by commas. From 1.6.0 on. |
| `--retry TIMES[,SECONDS]` | `KMIP_RETRY` | `retry` | How many more times it is tried when the connection cannot be opened or is lost, after 1 second, 2, 4... and never more than 30; or with SECONDS as the first wait (`5,0`: without waiting). A request that may have changed something is not sent twice. Default: once, and only of a connection that was open; `0`: never. From 1.6.0 on. |
| `--insecure` | | `insecure: true` | Do not verify the server's certificate. For tests only. |

**The password** is never a flag and never in the configuration file: a flag
is seen by every user of the machine (`ps`), and a configuration file is
copied and shared. It comes from `KMIP_PASSWORD`, else from the password
file, which must be readable by its owner only (`chmod 600`; the tool refuses
it otherwise), else it is asked on the terminal, which does not show it as you type it. From 1.6.0 on, if the
terminal cannot hide it, it is not asked: the command stops with an error that names the variable and
the file. On Windows it is always so: use one of the two there. Without a terminal
and without those, no password is sent. If `--server NAME` names a server of the
configuration file that has its own `password-file`, a `KMIP_PASSWORD` or a `KMIP_PASSWORD_FILE` may be that of
another one, so with both the command stops and sends neither (from 1.6.0 on; the same for the
*Device* password, and for a `KMIP_CREDENTIAL_FILE` and a server that has its own `credential-file`). Unset the variable, or name the server with `KMIP_SERVER`: then the variable wins.

The other three secrets are the same, but nobody asks for them on the terminal: `KMIP_KEY_PASSPHRASE`,
`KMIP_PKCS12_PASSWORD` and `KMIP_DEVICE_PASSWORD`, else their files.

From 1.5.0 on: the key's passphrase and PKCS#12, the settings of TLS from `--minimum-tls-version` to
`--crl-file`, the path, the time limits, `--connection` and the device.

A wrong setting of TLS is said before anything is sent, by the name it was given with, `--crl-file` or
`KMIP_CRL_FILE`: a file that cannot be read or has something else, a passphrase that does not open the key, a
list with a name that OpenSSL does not have. From 1.5.0 on.

### The configuration file

`~/.config/kmipkit/config.yaml` (or `$XDG_CONFIG_HOME/kmipkit/config.yaml`;
`%APPDATA%\kmipkit\config.yaml` on Windows), or the file `--config FILE` or
`KMIP_CONFIG` names. It has named servers; `--server NAME` (or
`KMIP_SERVER`) picks one, and `default:` says which when none is named (without
that line, the one called `default`).

```yaml
# ~/.config/kmipkit/config.yaml
default: lab
servers:
  lab:
    host: localhost
    port: 5696
    ca: ~/kms/ca.pem
    cert: ~/kms/admin.pem
    key: ~/kms/admin.key
    profile: Cosmian KMS 5.30.0
  prod:
    host: kms.example.com
    transport: json-https
    username: ops
    password-file: ~/.config/kmipkit/prod.password
```

It is the YAML subset of the profiles, and no more: `key: value` lines,
two spaces deeper at each level, comments after `#`, values quoted or not (a
value with ` #` in it needs quotes); no tabs, lists or anchors. The keys are those of the table above. `~/` at the
start of a value is the home folder (the variable `HOME`: on Windows, where it is
usually not set, write the whole path). A key it does not know, or a
secret (`password:`), is an error with its line. Its JSON Schema,
[`kmipkit-cli.schema.json`](schemas/kmipkit-cli.schema.json), gives an
editor the keys and their meaning ([editors](editors.md)). From 1.3.0 on, the
[PKCS#11 module](pkcs11.md#configure) reads this file too, and `pool`,
`pool-wait`, `find-timeout` and `remember-labels` (the last two from 1.6.0 on), which are for it alone. `timeout` is of both: until 1.5.0 the command line did nothing with it.

#### A server of the file is for its host

From 1.6.0 on, everything written under a server (its password file, its certificates, its
`ca`, its `server-name`, `insecure: true`, its profile and its vendor...) is for its `host` and for no other. If
`--host` or `KMIP_HOST` says another host:

- The server of `default:` is left out whole. The connection is made of flags, variables and
  defaults, as with no file, and [`kmipkit config check`](cli/server.md#kmipkit-config-check) says so.
- A server named with `--server` or `KMIP_SERVER` is wrong usage (exit status 2), and the error says
  both hosts: nothing says which of the two was meant.

For a second host with the same settings, write it as a second server: until 1.5 `--host` was
enough. A server without `host` is for whichever `--host` or `KMIP_HOST` says: write one so only if all of
those hosts may have its password. Another `--port` is still the same host.

## The commands

`kmipkit COMMAND --help` shows any command with its options and an example, and
`kmipkit key --help` those that begin with `key`.
Every command takes the options of the connection, `--policy`, `--trusted`, `--trace`, `--json` and
`--help`.

| To | Commands | Page |
|---|---|---|
| Know the server and check the connection | `info`, `config check`, `server ping`, `server log`, `fips-state`, `completions` | [The server](cli/server.md) |
| Say what a server requires and gives by default, who uses it, and what it answers later | `constraints get`, `set`, `defaults get`, `set`, `session login`, `delegate`, `logout`, `user create`, `group create`, `credential create`, `async list`, `poll`, `cancel`, `process` | [Administration](cli/administration.md) |
| Receive what a server sends by itself | `listen` | [What a server sends](cli/listen.md) |
| Know what a server needs beyond KMIP | `profile list`, `show`, `check`, `probe` | [Profiles](cli/profile.md) |
| Make a key, take it out or bring it in | `key create`, `export`, `import`, `derive`, `byok` | [The keys themselves](cli/objects.md) |
| Find a key, use it from a day on, retire it | `key list`, `show`, `activate`, `check`, `lease`, `allocate`, `rotate`, `revoke`, `archive`, `recover`, `destroy`, `retire`, `obliterate` | [The life of a key](cli/key.md) |
| Read and change the attributes of an object | `attribute list`, `get`, `add`, `set`, `modify`, `delete`, `adjust` | [Attributes](cli/attribute.md) |
| Keep passwords and files, split a key, back an object up | `secret create`, `import`, `opaque import`, `split-key create`, `join`, `object backup`, `restore` | [Secrets and backups](cli/stored.md) |
| Bring a certificate in, look at it, have one issued, see which end and renew them | `certificate import`, `show`, `issue`, `validate`, `expiring`, `renew` | [Certificates](cli/certificate.md) |
| Encrypt files here, of any size | `encrypt`, `decrypt`, `rewrap`, `rewrap-all`, `inspect` | [Files](cli/envelope.md) |
| Have the server encrypt, sign or give random bytes | `crypto encrypt`, `decrypt`, `sign`, `verify`, `mac`, `mac-verify`, `hash`, `random`, `seed`, `encapsulate`, `decapsulate`, `reencrypt` | [Cryptography of the server](cli/crypto.md) |
| Sign tokens, and find a row by an encrypted value | `jwt sign`, `jwks`, `blind-index create-key`, `fingerprint` | [Tokens and fingerprints](cli/tokens.md) |
| Make the key of a tape, and find it by what the tape says | `tape attributes`, `create-key`, `find` | [The keys of tapes](cli/tape.md) |
| Move everything to another server | `transfer` | [Moving](cli/transfer.md) |
| Know what there is, what the policies say of it, and have the keys follow them | `inventory`, `policy validate`, `sign`, `verify`, `fetch`, `check`, `inventory`, `rotate`, `migrate`, `sign-dual`, `verify-dual` | [Policies](cli/policy.md) |
| Serve the policies to other programs | `policy server`, and `validate`, `deprecate`, `restore`, `status`, `check` after it | [The central server](cli/central.md) |
| Run a program with secrets of the KMS | `run` | [Running](cli/run.md) |
| See the names of a vendor, and check its file | `vendor list`, `show`, `check` | [The names of a vendor](cli/vendor.md) |
| Send any other operation of KMIP, or read a message | `send`, `message show`, `message convert` | [Any operation](cli/send.md) |

What the library does, row by row, and with which command: [the whole table](cli/coverage.md).

### Identifiers from the standard input

From 1.6.0 on, a command whose operand is `ID|-` is done for each line of the standard input
when it is given `-`, over one connection:

```bash
kmipkit key activate - < identifiers.txt
```

Each line is an identifier as it is, its spaces too; an empty line is ignored. One that fails, or that is wrong,
does not stop the others: the output says why, and the exit status is 1, whatever its place. It is 2 only if every one is
wrong usage: nothing was done. If the
server does not answer any more, the rest are not tried, and it says so. What asks for a `yes`
cannot ask there: it needs `--yes`, or `--dry-run`.

An object whose identifier is `-` is named in the same way: `echo - | kmipkit key show -`. Where the operand is
`FILE|-`, `-` is the standard input too, and a file called `-` is `./-`. Until 1.5, `-` was for the commands of keys
an identifier, and for `key import` a file.

### Trying it first: `--dry-run`

A command that changes something has `--dry-run` (from 1.6.0 on; before, only `transfer` and `policy
rotate`, which say what they would do with each key). It does what it does until the first request
that would change the server. That one is shown, without its secrets, and not sent. The exit status is 0.
What the policies of `--policy` refuse is refused here too, and so is what fails before that request. With
[identifiers from the standard input](#identifiers-from-the-standard-input), it is so for each.

```text
$ kmipkit key destroy 3f6c... --dry-run
not sent, as this is a dry run: Destroy
RequestMessage
  ...
      UniqueIdentifier: 3f6c...
```

It does not say what the server would answer. A command that needs that answer to go on, as one that
creates a key and then activates it, shows only its first request.

### What was said: `--trace`

`--trace` (from 1.6.0 on) writes on standard error each message sent and received, as text, for who has to
know what a server is asked and what it answers. Keys, data and passwords are written as
`(32 bytes, hidden)`; names and identifiers are there: look at it before you send it to somebody.

### `--policy FILE|DIR`: what the tool makes follows the policies

With `--policy`, any command sends its requests through the policies,
enforced: a `key create` the policies refuse is not sent, and fields they
fill in are added. `key create --recipe` makes the key a recipe says.

```text
$ kmipkit key create --length 128 --policy policies/payments.yaml
kmipkit: error (REFUSED): ... aes-256 ...
```

### `--trusted FILE`: only policies that a key signed

A [signed policy](agility/policy-format.md#signed-policies) is read as any other unless you say whose
signature you want: the signature is not looked at, and nothing says so. From 1.6.0 on, `--trusted FILE`
gives the public key (PEM) that has to have signed every policy, of `--policy` and of the [commands of
policies](cli/policy.md), the [central server](cli/central.md) too. Given several times, any of the keys will do: for
when the signing key changes. A policy that none signed, or that was changed since, is
refused: for `policy validate` it is a problem (exit status 3), for the others an error (1), with no
key made nor read, also with `--dry-run`.

```bash
kmipkit policy validate policies/ --trusted signing.pub.pem
kmipkit key create --name payments --policy policies/ --recipe payments-dek --trusted signing.pub.pem
```

`--policy-mode warn` (from 1.6.0 on) tries the policies on what you already do: what they do not allow is
said on standard error, with its rule, and the exit status is 3.

> [!WARNING]
> With `warn`, a request that the policies do not allow **is sent**
> ([what it does and does not](cli/policy.md#trying-a-policy---policy-mode)).

## JSON

With `--json`, a command prints one JSON document on standard output, and
an error as one on standard error. A key may be added to these shapes in a
later version; none is removed or changed (a MAJOR version would).

The shape of each is in the page of its command. These are of all:

| When | Shape |
|---|---|
| An error | `{"error": {"kind", "message", "hint"}}` on standard error |
| [Identifiers from the standard input](#identifiers-from-the-standard-input) | `{"results": [...]}`: of each one the document of the command, or `{"id", "error": {"kind", "message", "hint"}}` |
| [`--dry-run`](#trying-it-first---dry-run) | `{"dry_run": true, "requests": [{"operations": ["Destroy"], "message": the text of what was not sent}]}` |
| [`--policy-mode`](cli/policy.md#json), whichever it is | `"findings": [...]` in the document of the command, or beside `"error"` |

`kind` is the library's [kind of error](diagnostics.md) (`SERVER`,
`CONNECTION`...), or `usage` and `failed` for the tool's own.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. (`run`: once the program runs, the status is the program's.) |
| 1 | It failed: the server refused, the connection, a file, the standard output unless its reader went away (`\| head`) (in `rewrap-all`, at least one file; in `transfer`, an object not moved; in `certificate expiring`, a certificate that cannot be read, if none ends soon; in `policy migrate`, a key not migrated; in it and in `policy rotate`, a list of keys that is not complete; in `key rotate` and `policy rotate`, also a new key that is not *Active* or is not known to be, has not the name, is not as it has to be or has a problem with its dates). Or `not confirmed`. |
| 2 | The command line is wrong, or a confirmation was needed and the input is not a terminal (`--yes`). Nothing was done. |
| 3 | It ran and found something ([what, by command](#what-status-3-says)). |

### What status 3 says

| Command | What it found |
|---|---|
| `policy validate`, `policy server validate`, `vendor check`, `profile check` | A file with problems |
| `policy verify`, `policy fetch` | A policy that is not good, or not signed by a key you trust |
| `policy check` | A recipe that the KMS cannot do |
| `policy inventory` | Keys that break the policies |
| `policy verify-dual`, `crypto verify`, `crypto mac-verify` | A signature or a code that is not valid, or of which the server does not say it |
| `policy server status`, `policy server check` | A program or a policy that needs a person |
| `certificate expiring`, `certificate renew` | A certificate that ends soon; a new one with a problem |
| `certificate validate` | A chain that the server does not say is valid |
| `key check` | You may not use the key so |
| `tape find` | No key for the tape, or more than one |
| `object backup`, `object restore` | An attribute that is not in the file, or was left out |
| `async poll`, `async cancel` | No result yet; a request that was not cancelled in time |
| `probe` | A setting that a person has to decide |
| Any, with `--policy-mode warn` | A request that the policies do not allow, and was sent |

All but `policy validate`, `policy check`, `policy inventory`, `certificate expiring` and `certificate renew` are from
1.6.0 on.

## In scripts and CI

```bash
set -euo pipefail
export KMIP_HOST=kms.internal KMIP_CA=/etc/kms/ca.pem KMIP_CERT=/run/secrets/ci.pem KMIP_KEY=/run/secrets/ci.key
id=$(kmipkit key create --name "build-$GITHUB_RUN_ID" --activate --json | jq -r .id)
kmipkit encrypt artifact.tar --key-id "$id" --out artifact.tar.sealed --json > /dev/null

# A gate: fail the job when a key breaks the policies.
kmipkit policy validate policies/
kmipkit policy inventory policies/ --json > inventory.json || {
    status=$?   # 3: keys break the policies; any other: the tool failed
    [ "$status" -ne 3 ] || jq '.keys[] | select(.today == "refused")' inventory.json
    exit "$status"
}
```

Without a terminal the tool never asks: a destructive command needs `--yes`,
and a password comes from `KMIP_PASSWORD` or a password file.

## Safety

- **It asks before what cannot be undone, or changes a whole server**: `key revoke`, `destroy`, `retire`,
  `obliterate` and `allocate`; `attribute delete`; `policy rotate` and `migrate`; `object restore --replace`; `constraints set`
  and `defaults set`; `user`, `group` and `credential create`; `policy server deprecate`; and what `send` cannot tell is
  harmless. They say exactly what they will touch (each key, with its
  names and state) and ask for `yes` on a terminal. Elsewhere they need
  `--yes`, and without it they stop with status 2, having done nothing.
  `--dry-run` shows the request and does not send it.
- **No secret on the screen unless asked**: key material, plaintext, random bytes, tickets and tokens
  only with `--show`. The password is never printed, nor in `config check`.
- **Files only their owner reads**: what has a secret goes to `--out`, a new
  file with mode 600 on Unix, never over one that exists; only `encrypt` and
  `decrypt` write over theirs. On
  Windows they get the folder's permissions.
- **Nothing is left half written**: a file or a folder is there whole, or not at all. The table of `transfer`, the
  one file that is written over, is replaced once the new one is whole.
- **A list that may lack an object is not taken for all of them**: what looks for an object by its name, for the key of
  a tape or for the policies of a server asks for every page, and is an error if the server has more than it gives, or
  if that is not known.
- **No password on the command line or in the configuration file**
  ([above](#the-connection)).
- **What a server or a file says stays on its line**: an identifier, a name, an error or what is wrong in
  a policy, with a line break, is shown with `\n` in its place; a tab, any other control character and the line separators of Unicode are escaped too. A
  hint that is a command to paste has the identifier in it only if it is of letters, digits and `-_.:`;
  if not, it says `ID` (from 1.6.0 on, in every command). With `--json` each text is whole.
- **What the configuration file says of a server is for its host alone**
  ([above](#a-server-of-the-file-is-for-its-host)).
- **No color**, so `NO_COLOR` and pipes need nothing.
