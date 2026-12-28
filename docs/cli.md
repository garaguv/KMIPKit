# The command line: `kmipkit`

`kmipkit` is a program that manages keys on any KMIP server from a terminal
or a script. It makes, finds, shows, activates, revokes, destroys, rotates,
exports and imports keys. It lists all there is, also as a CBOM. It encrypts and decrypts files with
[envelope encryption](envelope.md). It checks [crypto-agility](agility.md)
policies, lists the keys that break them and rotates the keys that are due.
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
   kmipkit decrypt q4.pdf.sealed --out q4-again.pdf --context q4
   ```

3. Find it again and retire it:

   ```bash
   kmipkit key list --name reports
   kmipkit key revoke 9a1d... --reason cessation
   kmipkit key destroy 9a1d...
   ```

## The connection

Each setting comes from, in this order: a flag, a variable, the
configuration file. The first that says it wins.

| Flag | Variable | In the file | What it is |
|---|---|---|---|
| `--host HOST` | `KMIP_HOST` | `host` | The server. Required. |
| `--port PORT` | `KMIP_PORT` | `port` | Default 5696, also over HTTPS, which Cosmian KMS has on 9998. |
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
| `--kmip-version X.Y` | `KMIP_VERSION` | `kmip-version` | 2.0, 2.1 or 3.0. Default: negotiated. |
| `--profile NAME` | `KMIP_PROFILE` | `profile` | The server's [profile](profiles.md), product and version: `"Cosmian KMS 5.30.0"`. Default: standard KMIP. |
| `--profile-file FILE` | `KMIP_PROFILE_FILE` | `profile-file` | A [profile file](profiles/format.md) to load first; `--profile` then names it. |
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
| `--insecure` | | `insecure: true` | Do not verify the server's certificate. For tests only. |

**The password** is never a flag and never in the configuration file: a flag
is seen by every user of the machine (`ps`), and a configuration file is
copied and shared. It comes from `KMIP_PASSWORD`, else from the password
file, which must be readable by its owner only (`chmod 600`; the tool refuses
it otherwise), else it is asked on the terminal without echo (on Windows the
prompt echoes it: use the variable or the file there). Without a terminal
and without those, no password is sent.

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
`pool-wait` and `find-timeout` (from 1.6.0 on), which are for it alone. `timeout` is of both: until 1.5.0 the command line did nothing with it.

### `kmipkit config check`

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

## The commands

`kmipkit COMMAND --help` shows any command with its options and an example.
Every command takes the options of the connection, `--policy`, `--json` and
`--help`.

### `kmipkit info`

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

### `kmipkit key create`

Makes a key. AES 256 by default; `--algorithm RSA`, `EC`, `ECDSA`, `ECDH` or
`DSA` make a key pair. The other algorithms of pairs (`Ed25519`, `ML-DSA-65`) are made
with a recipe, and are wrong usage here (from 1.4.0 on). Options: `--name NAME`, `--algorithm NAME`,
`--length BITS` (256 for AES and EC, 3072 for RSA; for `DSA` say it, as the default of 256 is no DSA key; of an EC pair, 256, 384 and 521
are the curves P-256, P-384 and P-521, which are named in the request from 1.3.0 on), `--usage LIST`
(`encrypt`, `decrypt`, `sign`, `verify`, `wrap`, `unwrap`; default
`encrypt,decrypt`, and `sign` for a pair, whose public key gets the other
half: `verify`), `--group NAME` (its *Object Group*, which KMIP 3.0 does not have: over it, wrong), `--activate` (a key
is made *Pre-Active*). With `--policy` and `--recipe NAME`, the key is the
one the policy's recipe says, named `--name`.
Of a pair, the private key is called NAME and the public key NAME`-public`, because
a name is of one object in KMIP.

```text
$ kmipkit key create --name payments --activate
3f6c...  (Active)
$ kmipkit key create --name signer --algorithm EC --length 256
private key 77a0... and public key 77a1... (Pre-Active)
```

### `kmipkit key list`

The objects of the server (*Locate*), one line each: not only keys, but also
certificates, *Secret Data* and *Opaque Objects*. The type says which: look at it
before a script revokes or destroys what is listed. Each line has identifier, type,
algorithm and length, state, names. Filters: `--name NAME`, `--state NAME`
(`pre-active`, `active`, `deactivated`, `compromised`, `destroyed`...),
`--algorithm NAME`, `--group NAME` (not over KMIP 3.0); `--limit N` (default 100). If the server has
more than are shown, it says so on standard error; or that it may have more, if the
server gives the same page again and does not say how many there are.

```text
$ kmipkit key list --state active --algorithm aes
3f6c...  Symmetric Key  AES 256  Active  payments
```

### `kmipkit key show ID`

The attributes of one key, as `key list` shows them; with `--json`, its usage and
its *Object Group* too (`null` over KMIP 3.0, which has none). Never its material.

### `kmipkit key activate ID`

Makes a key *Active*.

### `kmipkit key revoke ID`

Revokes a key. `--reason` is required: `compromise`, `superseded`,
`cessation`, `affiliation-changed`, `privilege-withdrawn` or
`unspecified` (any *Revocation Reason Code* of KMIP by its name).
`--message TEXT` adds a message. It asks first (below, [Safety](#safety)), and
its answer says the state the key is left in.

> [!WARNING]
> **A revoked key is not activated again**, whatever the reason. It protects nothing new, and
> whether it still decrypts what it encrypted is for the server to say.

With `compromise` (or *CA Compromise*, *AA Compromise*) the key becomes
*Compromised*; with any other reason, *Deactivated*.
In KMIP 3.0 *Revoke* makes a key *Compromised* whatever the reason is, so
there, for any other reason, *Deactivate* is sent instead (from 1.2.0 on;
1.1.0 sent *Revoke*).

```text
$ kmipkit key revoke 3f6c... --reason superseded
This revokes the key 3f6c...  Symmetric Key  AES 256  Active  payments
Type yes to go on: yes
3f6c...: revoked (superseded), now Deactivated
```

### `kmipkit key destroy ID`

Destroys a key. A server destroys no *Active* key: revoke it first. It asks
first.

> [!WARNING]
> **It cannot be undone**: what only that key opens is lost for ever, backups included.

### `kmipkit key rotate ID`

Replaces a key with a new one of the same kind: *Re-key*, or *Re-key Key
Pair* given the private key of a pair. The old key stays, to decrypt what it
encrypted. To rotate by a policy's recipe, see `kmipkit policy rotate`.

```text
$ kmipkit key rotate 3f6c...
3f6c... is replaced by 8b02...
```

### `kmipkit key export ID`

Writes the key's material, as the server gives it (raw bytes for a
symmetric key), to a new file that only its owner can read: `--out FILE`.
It does not overwrite a file. To the terminal, in hexadecimal, only with
`--show`. The server must let the key leave it.

```text
$ kmipkit key export 3f6c... --out payments.key
3f6c...: 32 bytes written to payments.key (only you can read it)
```

### `kmipkit key byok ID`

From 1.3.0 on. Takes a key to a cloud (*bring your own key*): the server wraps it with the
public key the cloud gave, and the program writes the file that the cloud's own command line
imports. The key is never in clear here. [Its page](byok.md) has the commands of AWS, Azure
and Google before and after, and what the server has to support.

| Option | |
|---|---|
| `--cloud` | `aws`, `azure` or `google` |
| `--wrapping-key FILE` | The public key the cloud gave, PEM or DER |
| `--kek-id URL` | Only for `azure`, and needed there: the identifier (`kid`) of that key, with its version |
| `--out FILE` | The new file. One that exists is not overwritten |

```text
$ kmipkit key byok 3f6c... --cloud aws --wrapping-key WrappingPublicKey.bin --out EncryptedKeyMaterial.bin
3f6c...: wrapped for aws in EncryptedKeyMaterial.bin
```

### `kmipkit key import FILE`

Registers a symmetric key from a file of its raw bytes: `--algorithm`
(AES by default), `--name`, `--usage` (default `encrypt,decrypt`),
`--activate`. Its length is that of the file.

### `kmipkit inventory`

Every key of the server, for who has no policies and wants to know what is in
the KMS ([without policies](agility.md#without-policies)); from 1.4.0 on. Of each
key, what `key list` says and whether it resists a quantum computer. It reads
every page, and it changes nothing. A key that could not be read says why, in its
line. It takes an hour at most, from 1.6.0 on ([what happens then](agility.md#the-inventory)), as
`kmipkit policy inventory`, `kmipkit policy rotate` and `kmipkit certificate expiring` do.
It says nothing of policies: to compare the keys with them,
[`kmipkit policy inventory PATH`](#kmipkit-policy-inventory-path). The exit
status is 0 whatever keys there are, and 1 if they cannot be listed.

```text
$ kmipkit inventory
3f6c...  Symmetric Key  AES 256  Active  payments  quantum-safe: yes
51e2...  Private Key  RSA 2048  Active  legacy  quantum-safe: no
```

`--format` is that of [`policy inventory`](#kmipkit-policy-inventory-path):
`text`, `json`, `csv` or `cbom`. In the CSV the columns of the policies are
there, and empty. With `--certificates`, the CBOM has the certificates of the
server too ([what it says of each](agility.md#the-certificates-in-the-cbom)):

```bash
kmipkit inventory --format csv > keys.csv
kmipkit inventory --format cbom --certificates > cbom.json
```

### `kmipkit certificate expiring`

The certificates of the server that end soon, by the date inside each one
([Certificates](certificates.md)); from 1.3.0 on. `--within DAYS` says how soon: 30 if it is
not given. It changes nothing. The exit status is for a monitor: 3 if one ends
within that time or has ended; 1 if none does, but one could not be read or
the server did not list them all, which is not a no; 0 if every certificate
in use lasts longer.

```text
$ kmipkit certificate expiring --within 30
ends soon: 5b2e90  web  CN=web.example.com, O=Example  until Jan  1 09:30:00 2027 GMT
certificates: 12; that end within 30 days or have ended: 1; not known: 0
```

### `kmipkit certificate renew ID`

Has the server issue the certificate again: for the same key pair with
*Re-certify*, or for another with *Certify*, if `--public-key ID` names the
public key of a new pair of the server or `--request FILE` gives a PKCS#10
request of another key. The new one gets the names of the old one, which stays
in the server, neither revoked nor destroyed. `--offset SECONDS`: it is
*Active* in the server only after that time. If something is not as it should
be (a `problem:` line), the exit status is 3: look at it before you install
the certificate. Who has the names then depends on the operation. With
*Certify* they move last, and stay with the old one if the new one is in doubt:
not what it had to be, with no link to the public key asked for, or not valid
yet. With *Re-certify* the server moves them itself, before the new one can be
compared: it has them whatever the problem is
([more](certificates.md#what-it-does-in-this-order)). A server may not have *Re-certify* (PQCToday KMIP 0.17.0 does not):
[what to do then](certificates.md#a-server-that-cannot-renew).

```text
$ kmipkit certificate renew 5b2e90
5b2e90 is replaced by 88c1d4  web  CN=web.example.com, O=Example  until Jan 22 09:30:00 2028 GMT
```

### `kmipkit encrypt FILE`

Seals a file with [envelope encryption](envelope.md): the KMS key
`--key-id ID` encrypts a data key, the data key encrypts the file here.
`--out FILE` is written whole or not at all, and **replaces a file of that name**
without asking. `--context TEXT` binds the data
to a text that must be given again to open it (a file name, a tenant).
`--suite 2` (from 1.5.0 on) writes the [suite](envelope.md#the-two-suites) for programs that must use
approved cryptography; versions before 1.5.0 do not open it. The others
need no option: they read the suite from the file, and `rewrap` keeps it.

### `kmipkit decrypt FILE`

Opens a sealed file into `--out FILE`, which only its owner can read,
written only once the whole file is verified. It **replaces a file of that name**
without asking. To the terminal only with
`--show`, as it is: with `--json` too, and no `--out`, it is wrong usage (up to
1.3.0, `--json` did nothing there). With both `--out` and `--show`, only to the
file, and a line on standard error says so. With `--key-id ID` it opens only
what that key sealed; without, it opens with the key the file names. `--context` as when it was sealed.

### `kmipkit rewrap FILE`

Encrypts the data key of a sealed file for another KMS key, `--to ID`,
without decrypting the data: what to do after rotating a KMS key. In place,
or into `--out FILE`.

### `kmipkit rewrap-all PATH...`

After a rotation of the KMS key (from 1.2.0 on): moves every sealed file of
the PATHs to the new key `--to ID`, in place, without decrypting the data.
A folder is walked with its subfolders. The header of each file is read,
every time: a file already under `--to` is left alone; any other must be
under `--from ID`. If the run stops (Ctrl-C, a reboot, the KMS down), run the
same command again. The file it was at is still whole, under the old key or
the new one; a hidden `.NAME.kmipkit-....tmp` may stay beside it, which the
next run leaves out and you can delete. A file keeps its permissions, its
owner and its group; one whose owner or group you may not set fails and is
left as it was: run the command as root or as the owner of the files
([more](envelope.md#files)). An error that says that the file was replaced means
that it moved, and that only a power cut could undo it: the next run finds it done
or moves it again.

The exit status is 1 if anything may still be under the old key, and the
output says what:

- A file that failed (not sealed data, sealed with another key). The others
  still move.
- A link inside a folder, which is not followed. Give what it points to as a
  PATH too: a link into one of the PATHs is not counted. A link given as a
  PATH is followed.

```text
$ kmipkit rewrap-all invoices/ --from 3f6c... --to 8b02...
1520 rewrapped, 0 already under 8b02..., 1 failed, 1 links left out
invoices/notes.txt: (INTEGRITY) this is not sealed data KMIPKit can open: it does not start like sealed data
invoices/2025: a link, left out: give what it points to as a PATH too
```

The whole rotation, without stopping the programs that use the key:

1. `kmipkit key rotate OLD` makes the new key `NEW` (or `kmipkit policy
   rotate`, by a policy's recipe). `OLD` stays, so what it sealed still
   opens.
2. Programs seal with `NEW` and accept `OLD` (`Envelope::new(NEW).accept(OLD)`
   in Rust, [envelope.md](envelope.md#rotating-the-kms-key)).
3. `kmipkit rewrap-all PATH... --from OLD --to NEW`, with every folder that
   holds sealed files, again until its exit status is 0.
4. The same command once more proves that nothing is left. It must say `0
   rewrapped`, `0 failed` and `0 links left out`. If it rewrapped a file, a
   program still seals with `OLD`: go back to step 2.
5. `kmipkit key revoke OLD --reason superseded` takes `OLD` out of use: it
   becomes *Deactivated*, which KMIP lets decrypt but never encrypt. Programs
   stop accepting it.
6. Before `kmipkit key destroy OLD`, repeat step 4: a file put back from a
   backup since then is under `OLD` again.

> [!WARNING]
> **What `OLD` sealed never opens again once it is destroyed.** Backups are not rewrapped: keep
> `OLD` while you may need one.

### `kmipkit transfer NAME`

From 1.3.0 on. Moves the keys and other objects of a server to another, wrapped on the way, and says
what each became and what it lost. [Its page](transfer.md) has what is moved, how to put the wrapping
key in both servers and what does not work. Nothing is written in the old server.

`NAME` is a name you give the old server, and always the same one: it is how a later run knows what it
made. The old server is that of [the connection](#the-connection). The new one is a server of the
configuration file; no flag nor variable `KMIP_...` is for it, `KMIP_PASSWORD` neither: write its
`password-file`, or it is asked for.

| Option | |
|---|---|
| `--to-server NAME` | The new server, of the configuration file. Required |
| `--journal FILE` | Where it writes what it did, to go on after a stop. It has identifiers and no key. Required |
| `--dry-run` | Says what would happen to each object, and changes nothing |
| `--wrapping-key-from ID`, `--wrapping-key-to ID` | The AES key that wraps the others on the way, as each server names it |
| `--allow-clear-material` | Lets secret keys pass in clear through the memory of this program |
| `--register-only` | *Register* also if the new server has *Import* |
| `--only LIST` | Only these objects, by their old identifiers, separated by commas |
| `--check-use` | Uses each key once in both servers |
| `--table FILE` | The old and new identifiers, as CSV. A table of an earlier run is written over; another file is not. `--dry-run` does not write it |

```text
$ kmipkit transfer old-kms --server old --to-server new --journal old-kms.journal \
    --wrapping-key-from 3f6c... --wrapping-key-to 88ab... --table identifiers.csv
transfer from old-kms: 2 objects, 1 moved, 1 not moved

9a1d... -> 9a1d...: moved (Symmetric Key, payments)
  way: import, material wrapped
  the same in both: Object Type; Cryptographic Algorithm; Cryptographic Length; ...
...
```

The exit status is 1 if an object was not moved, or is not the same in both, or if it stopped before
the end; the report is printed all the same. Run it again to go on: after a connection
that was lost it goes on where it was; a source that gave a key in clear, or that does
not list all of its objects, stops it again until that is mended.

### `kmipkit inspect FILE`

What a sealed file says of itself, without a server: the KMS key (as the
file says it: verified only when it is opened) and its sizes.

```text
$ kmipkit inspect q4.pdf.sealed
q4.pdf.sealed: sealed with the KMS key 9a1d... (as the file says, not yet verified)
segments of 65536 bytes; 1049011 bytes sealed, 1048576 bytes of plaintext
```

### `kmipkit policy validate PATH`

Checks a [policy](agility/policy-format.md) file, or a folder of them,
without a server. Each problem with its file, line and column. A folder with
a `clients.yaml` is checked as the [central server](agility/central-server.md)
would publish it. Exit status 3 when there is a problem.

```text
$ kmipkit policy validate policies/
policies/payments.yaml:14:17: line 14, column 17: rules[0].deny: ...
```

With no policy yet, start from [one for a standard](agility/packs.md).

### `kmipkit policy check PATH`

Whether the KMS can make what each recipe of the policies asks
([Can the KMS do it](agility.md#can-the-kms-do-it)): `yes`, `no` or
`unknown`, with why. Exit status 3 when one is not `yes`.

### `kmipkit policy inventory PATH`

Every key of the server against the policies
([the inventory](agility.md#the-inventory)): under which policies it was
made, whether they allow it today, whether it is due to rotate. Exit status
3 when a key breaks them (a rule refuses it).

```text
$ kmipkit policy inventory policies/payments.yaml
3f6c...  payments  made under: in-force  today: allowed  due: no
51e2...  legacy  made under: unmarked  today: refused (Cryptographic Length 128 is not at least 256)  due: unknown
```

`--format` says how it is written (from 1.2.0 on): `text`, the default,
above; `json`, the same document as `--json`; `csv`, a header and a row per
key; `cbom`, a CycloneDX 1.6 CBOM in JSON. CSV and CBOM say, for each key,
whether it resists a quantum computer
([the formats](agility.md#the-inventory)). The CSV has no place to say that
the inventory is not complete: a warning on standard error does. On standard output the CSV rows
end with LF, not CRLF. The exit status is the same in every format.

```bash
kmipkit policy inventory policies/ --format csv > inventory.csv
kmipkit policy inventory policies/ --format cbom > cbom.json
```

With `--format cbom`, `--certificates` puts the certificates of the server in
the CBOM too ([what it says of each](agility.md#the-certificates-in-the-cbom));
from 1.4.0 on. With another format it is wrong usage. Without policies, the same
is [`kmipkit inventory`](#kmipkit-inventory).

### `kmipkit policy rotate PATH`

Rotates, by its recipe, every key that is due (its recipe's `rotate_every`
has passed). It says which first and asks; `--dry-run` only says.

```text
$ kmipkit policy rotate policies/ --dry-run
due: payments (3f6c...), recipe payments-dek
```

### `--policy FILE|DIR`: what the tool makes follows the policies

With `--policy`, any command sends its requests through the policies,
enforced: a `key create` the policies refuse is not sent, and fields they
fill in are added. `key create --recipe` makes the key a recipe says.

```text
$ kmipkit key create --length 128 --policy policies/payments.yaml
kmipkit: error (REFUSED): ... aes-256 ...
```

### `kmipkit vendor check FILE`

Checks the file with what a vendor's product adds to KMIP
([its format](../vendors/README.md)), without a server: for who makes a KMS and
[adds it to KMIPKit](vendors.md#adding-a-vendor), or loads it in a program. It says
all that is wrong at once, each with its line and an example of the right
thing. Exit status 3 when there is a problem.

```text
$ kmipkit vendor check vendor.yaml
vendor.yaml:5:14: tags[0].value: "420001" is not right; it must be six hexadecimal digits, from 540000 to 54FFFF: `value: "54A001"`
```

### `kmipkit run`

`kmipkit run -- PROGRAM [ARGUMENT...]` runs a program with secrets of the KMS in
its environment (from 1.3.0 on). A variable whose value is `kmip@name=NAME`, or
`kmip@ID`, gets the value of that object; the rest of the environment goes as it
is.

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=app.pem KMIP_KEY=app.key
DB_PASSWORD=kmip@name=database-password kmipkit run -- ./server --port 80
```

It reads a *Secret Data*, an *Opaque Object* or a certificate, as text
([what is accepted](config-secrets.md#what-it-may-be)). If one cannot be read, the
program does not run and the exit status is 1. After that, on Linux and macOS,
`kmipkit` *becomes* the program: the same process, with its signals and its exit
status. On Windows it waits for it and ends with its status. If no variable names
a secret, the program runs and the KMS is not asked. Write the `--`: without it,
the options of the program are taken for those of `kmipkit`.

**What an environment variable exposes.** It can be read by the same user and by
root while the program runs (`/proc/PID/environ`, `ps e`), every process the
program starts inherits it, and many tools print it: error pages, crash reports,
`env` in a script. It does not change until the program restarts. Prefer that the
program reads the secret [itself](config-secrets.md), or a file only it can read
(`kmipkit key export ID --out FILE`, for a *Secret Data* or a key; not for an
*Opaque Object* or a certificate); use this for a program you cannot change
that takes only variables. The variables `KMIP_...` go to the program too: for the
password of the connection, use `--password-file`.

### `kmipkit fips-state`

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
it](fips.md#asking-the-library). The exit status is 0 whatever the answer; a script looks at
`in_use` of `--json`.

### `kmipkit --version`

The version of the program, `kmipkit 1.5.1`, and nothing else. Also `-V`. From 1.4.0 on.

### `kmipkit completions SHELL`

A completion script for `bash`, `zsh`, `fish` or `powershell`
([Install](#install)).

## JSON

With `--json`, a command prints one JSON document on standard output, and
an error as one on standard error. A key may be added to these shapes in a
later version; none is removed or changed (a MAJOR version would).

| Command | Shape |
|---|---|
| `info` | `{"versions": ["2.1", ...], "version": "2.1", "vendor", "server_name", "product_name", "server_version", "operations": [...], "object_types": [...], "profile": "Cosmian KMS 5.30.0" or null, "profile_exact": bool}` |
| `config check` | `{"ok": bool, "settings": {"host": {"value", "from": "flag"/"variable"/"file"}, ...}, "tls": {"version", "cipher_suite", "group"} (from 1.5.0 on), "server": (as info), "error": {"kind", "message", "hint"}}` |
| `key create` | `{"id", "activated"}`, or for a pair `{"private_key", "public_key", "activated"}` |
| `key list` | `{"keys": [KEY, ...], "more": whether the server has more than these; also true when that is not known}`; a key whose attributes could not be read is `{"id", "error"}` |
| `key show` | `KEY`: `{"id", "type", "names": [...], "state", "algorithm", "length", "usage": [...], "group"}`, null where the server does not say |
| `key activate`, `key destroy` | `{"id", "state"}` |
| `key revoke` | `{"id", "revoked": true, "state"}`; `state` null if it could not be read |
| `key rotate` | `{"replaced", "id"}`, or for a pair `{"replaced", "private_key", "public_key"}` |
| `key export` | `{"id", "file", "bytes"}`, and `"key_hex"` with `--show` |
| `key byok` | `{"id", "cloud", "file", "bytes"}` |
| `key import` | `{"id", "activated"}` |
| `inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "quantum_safe": true/false/null, "error"}], "complete"}` |
| `certificate expiring` | `{"certificates": [CERTIFICATE, ...] (all of them), "complete", "within_days", "expiring": how many end within that time or have ended, "unknown": how many could not be read}` |
| `certificate renew` | `{"replaced", "id", "certificate": CERTIFICATE, "problems": ["...", ...]}`; exit status 3 if `problems` is not empty |
| `CERTIFICATE` | `{"id", "names", "state", "subject", "alternative_names", "issuer", "serial_number", "signature_algorithm", "key_algorithm", "key_length" (these three from 1.4.0 on), "not_before", "not_after" (seconds since 1970), "public_key", "replaced_by", "expiring": true/false/null, "error"}`, null where it is not known |
| `encrypt`, `decrypt` | `{"file", "out", "key"}`; `decrypt --show --json` without `--out` is wrong usage |
| `rewrap` | `{"file", "out", "from", "to"}` |
| `rewrap-all` | `{"to", "from", "rewrapped", "already", "failed": [{"file", "kind", "message"}], "links_left_out": [path]}`; exit status 1 if `failed` or `links_left_out` is not empty |
| `inspect` | `{"file", "key", "segment_size", "header_size", "sealed_size", "plaintext_size"}` |
| `fips-state` | `{"in_use", "openssl_version", "fips_by_default", "provider_loaded", "provider_name", "provider_version"}`; the last two null when it is not loaded |
| `transfer` | `{"source", "dry_run", "complete", "stopped": why it did not get to the end, or null, "notes": [...], "objects": [{"source_id", "target_id", "object_type", "name", "outcome": "moved"/"already_there"/"would_move"/"differs"/"not_moved", "reason", "way": "import"/"register", "material": "wrapped"/"as_stored"/"public"/"clear", "lost": [...], "compared": [...], "not_compared": [...]}]}`; exit status 1 if not `complete` |
| `policy validate` | `{"path", "valid", "problems": [{"file", "line", "column", "message"}]}`; `line` and `column` null for a problem with no place in the file; for a folder with a `clients.yaml`, `file` null too: `message` says which |
| `vendor check` | As `policy validate`, of one file |
| `policy check` | `{"policies": [...]}`: per policy the report of the crate's `KmsReport::to_json`, with `"policy"` |
| `policy inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "made_under": "in-force"/"other"/"unmarked"/"unknown", "recipe", "today": "allowed"/"refused"/"unknown", "why", "due", "error", "quantum_safe": true/false/null}], "complete", "broken"}` |
| `policy rotate` | `{"due": [{"id", "name", "recipe"}], "unnamed": ["id", ...] (due keys without a Name, which a recipe cannot rotate: exit status 1), "rotated": [{"name", "replaced", "id", "problems"} or {"name", "replaced", "error"}]}`; a key rotated with `problems` leaves exit status **0**: look at them before the new key is used |
| `run` | None: the output is the program's |
| an error | `{"error": {"kind", "message", "hint"}}` on standard error |

`kind` is the library's [kind of error](diagnostics.md) (`SERVER`,
`CONNECTION`...), or `usage` and `failed` for the tool's own.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. (`run`: once the program runs, the status is the program's.) |
| 1 | It failed: the server refused, the connection, a file (in `rewrap-all`, at least one file; in `transfer`, an object not moved; in `certificate expiring`, a certificate that cannot be read, if none ends soon). Or `not confirmed`. |
| 2 | The command line is wrong, or a confirmation was needed and the input is not a terminal (`--yes`). Nothing was done. |
| 3 | It ran and found something: a policy with problems (`policy validate`), a vendor's file with problems (`vendor check`), a recipe the KMS cannot do (`policy check`), keys that break the policies (`policy inventory`), a certificate that ends soon (`certificate expiring`), a new certificate with a problem (`certificate renew`). Not a rotated key with problems (`policy rotate`): that is 0. |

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

- **It asks before what cannot be undone**: `key revoke`, `key destroy` and
  `policy rotate` say exactly what they will touch (each key, with its
  names and state) and ask for `yes` on a terminal. Elsewhere they need
  `--yes`, and without it they stop with status 2, having done nothing.
- **No secret on the screen unless asked**: key material only with
  `key export --show`, plaintext only with `decrypt --show`. The password is
  never printed, nor in `config check`.
- **Files only their owner reads**: `key export` and `decrypt` write new
  files with mode 600 on Unix. `key export` does not overwrite one; `decrypt` and
  `encrypt` do. On
  Windows they get the folder's permissions.
- **No password on the command line or in the configuration file**
  ([above](#the-connection)).
- **No color**, so `NO_COLOR` and pipes need nothing.
