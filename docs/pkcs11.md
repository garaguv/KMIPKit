# PKCS#11

From 1.3.0 on. PKCS#11 is the interface through which programs use keys that are
in a device. The module of KMIPKit is such a device for them: a library that turns
its calls into KMIP. OpenSSL, nginx, SSH or Java use a key of the KMS by changing
their configuration and not their code. The private and the secret keys never leave
the KMS: each signature is a request.

A program of yours that can call a library does not need this: it needs
[the library](README.md), which has all of KMIP. Why the module is as it is:
[decision 0055](decisions/0055-pkcs11-module.md).

The same file is also a [provider of OpenSSL](#as-a-provider-of-openssl), from 1.4.0 on: a TLS
server in Python or Node.js has its key in the KMS with it, on Windows and macOS too.

## Install

Take the file of your platform from the
[release `v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1),
`kmipkit-pkcs11-1.6.1-<platform>.tar.gz` (`.zip` on Windows):

| Platform | The module |
|---|---|
| `linux-x86_64`, `linux-aarch64` | `libkmipkit_pkcs11.so`, for glibc 2.34 or later (RHEL 9, Debian 12, Ubuntu 22.04) |
| `macos-arm64`, `macos-x86_64` | `libkmipkit_pkcs11.dylib`, for macOS 11 or later |
| `windows-x86_64` | `kmipkit_pkcs11.dll` |

It is one file, with OpenSSL inside. On Windows it also needs the Visual C++ runtime
(`vcruntime140.dll`): if the module does not load, install Microsoft's *Visual C++
Redistributable*. Put the file anywhere: `/usr/local/lib` in what
follows. From a clone, `cargo build --release -p kmipkit-pkcs11` makes the same with
the OpenSSL of the system, and `--features vendored-openssl` with it inside.

### With the OpenSSL of the system

From 1.5.0 on, for Linux. A system that has to use the [FIPS provider](fips.md) of its OpenSSL
takes `kmipkit-pkcs11-<version>-linux-x86_64-system-openssl.tar.gz`, or `-linux-aarch64-system-openssl.tar.gz`,
of the same release. The file inside has the same name and does the same, but it uses the OpenSSL 3 that is
installed (`libssl.so.3`, 3.0 or later), with its configuration, its providers and its updates. It needs
glibc 2.34 or later. Without `ca` it trusts the authorities of the system.

| | With OpenSSL inside | `system-openssl` |
|---|---|---|
| Take it | Always, but for the next column | If the FIPS provider of the system has to be used |
| FIPS provider | Never uses it | Uses it if the system's configuration does |
| Updates of OpenSSL | With a release of the module | With the system's |
| `pkcs11-tool`, SSH, Java and others that load PKCS#11 modules | Yes | Yes |
| [`pkcs11-provider`](#openssl) of OpenSSL | Yes | No: the OpenSSL that calls the module is the one it uses, and it would look for the key of the connection in the module. Not tried |
| [As a provider of OpenSSL](#as-a-provider-of-openssl) | Yes, but not with `fips=yes` | The same |

- **As a provider of OpenSSL, neither file works with `fips=yes`.** With `default_properties = fips=yes`,
  OpenSSL takes only what a provider marks so, and the keys of the module are not: the program says that it
  cannot read the file with the address.
- **A program with an OpenSSL of its own may give it to this file**: the Node.js of nodejs.org does. The module
  then uses that one, and not the FIPS provider of the system.
- The module says whether the provider is on only in its log, with `KMIPKIT_LOG=info` ([below](#safety)). [What to check](fips.md#running-a-program-with-it)
  is the configuration that the program sees. If it asks for the provider and there is none, nothing
  works: the module does not go on without it.

[Decision 0074](decisions/0074-pkcs11-module-with-the-systems-openssl.md) says why there are two.

## Configure

The module reads the [configuration file of the command line](cli.md#the-configuration-file):
`~/.config/kmipkit/config.yaml`, or the one that `KMIP_CONFIG` names.

```yaml
# /etc/kmipkit/config.yaml
servers:
  default:
    host: kms.example.com
    ca: /etc/kmipkit/ca.pem
    cert: /etc/kmipkit/client.pem
    key: /etc/kmipkit/client.key
```

Each server of the file is a token, whose label is its name. The one that
`default:` names (without that line, the one called `default`) is the first slot,
and the others follow by name. If `default:` names none of them, the module does not
start. Every setting of the command line works here ([the table](cli.md#the-connection), third column):
`profile`, `transport`, `pkcs12` and the time limits too. The port is 5696 if
it is not said, also over HTTPS, which Eviden KMS (formerly Cosmian KMS) has on 9998. Four more
settings are only for the module:

| | Default | |
|---|---|---|
| `pool` | 8 | The most connections to that server at once. Another thread waits for one |
| `pool-wait` | 30 seconds without any coming back | Seconds that a thread waits for one, from 1.5.0 on. Then its call is `CKR_DEVICE_ERROR` |
| `find-timeout` | 86400, a day | Seconds that a whole search may take, from 1.6.0 on ([below](#how-long-a-search-may-take)). Then `C_FindObjectsInit` is `CKR_DEVICE_ERROR` |
| `remember-labels` | It asks each time | Seconds that it remembers which objects have a label, from 1.6.0 on ([below](#a-program-that-looks-its-key-up-each-time)) |

A program waits in its call to the module: with the time limits of the library, 30 seconds to
connect, `timeout`, and 120 for a whole answer, `exchange-timeout`. Give less if it cannot wait so long.

The certificates, the key and the files of the secrets (`password-file`, `key-passphrase-file`,
`pkcs12-password-file`, `device-password-file`, `credential-file`) are read once, when the module starts. The file of `crl-file`, the
[revocation lists](tls-recipes.md#revoked-certificates) (from 1.5.0 on), is read again for each
connection, so a new list needs no restart. The user the program runs as **then** has to be able to read
it: nginx starts as root and works as another.

The variables `KMIP_HOST`, `KMIP_CA` and the rest of the command line do nothing
here: only `KMIP_CONFIG` does. Without `ca`, the files with OpenSSL inside trust only what
`SSL_CERT_FILE` or `SSL_CERT_DIR` name, because the OpenSSL inside does not know
where the system has its authorities.

### How long a search may take

From 1.6.0 on. A search is many requests: the pages of a list, and up to four for each object that the module had not
seen. Each has the time limits above, and a KMS that answers each one in time may still never end its list.
`find-timeout` is for that: it is the time of the whole search, all of it in `C_FindObjectsInit`, and of the search for
the key when the module is [a provider of OpenSSL](#as-a-provider-of-openssl).

```yaml
# /etc/kmipkit/config.yaml, in the server
    find-timeout: 10
```

- **When it passes, the search is an error and gives nothing**: `CKR_DEVICE_ERROR`, and the log says that it was
  `find-timeout`. The part that it had read is not given. The objects that it had read are remembered, so
  the next search has fewer to read.
- **A search by a label is an error too if the KMS may have more objects with it** than it gives: it says so (*Located
  Items*), or gives the same ones again when it is asked for the next (*Offset Items*). A program takes the first that it
  is given, and another may have the label. Look the key up by its `CKA_ID` (`id=`) then. A search without a label gives what
  there is, and the log has a warning.
- **The default is above what a token that works takes.** The most that one can hold, some 850,000 pairs of EC keys, is read
  with four million requests: 70 minutes if each takes a millisecond, and 23 hours if it takes 20.
- **A program that looks for a few keys can have much less**, as a TLS server or SSH: with `object=web`, a search is some five
  requests. One that lists thousands of objects needs what they take.
- The wait for a connection counts, but what ends it is `pool-wait`: the search is then an error, also if it needed nothing more of the KMS. A request that is lost is sent once more, with the time that
  was left to it, so a search may end somewhat later than this says.
- A module or a `kmipkit` older than 1.6.0 refuses a file that has `find-timeout`.

### A program that looks its key up each time

Some programs look for the key by its label before each use, as [AWS's proxy for external key
stores](aws-external-key-store.md) does. Each search is a *Locate* to the KMS: half of what is asked of it.
With `remember-labels: 10`, the module asks once every ten seconds for each label, and in between gives
what the KMS said. Another module, or another process, remembers its own.

That *no* object has a label is not remembered: a key made now is found now. Nor is a search
without a label, by `CKA_ID` or for every object. `C_Logout` and `C_Finalize` forget the labels.
What it remembers takes up to 64 MiB: when it is full, the labels whose time ended are forgotten, and
then all, and the KMS is asked again.

> [!WARNING]
> **For that time, a program may use a key that it should not.** When the name is given to another key (a
> *Re-key* does it), or the key is revoked or destroyed, the label still finds the old one until the
> seconds end, and never longer. If the KMS still lets it be used, what is encrypted meanwhile is
> encrypted with it. So before you destroy a key whose name you gave to another, wait for more than that
> time, and look for what was encrypted in it. Give a few seconds. To stop a key at
> once, revoke it: that, the KMS looks at in each use.

### The PIN

When the KMS knows the client by its certificate alone, the token asks for no PIN,
and takes any from a program that always sends one.

If the server has `username` and no `password-file`, the token needs a PIN: it is the
password of that user, and it is checked with the KMS. Until then the token looks
empty. A wrong PIN is `CKR_PIN_INCORRECT` if the KMS answers *Authentication Not
Successful*, as KMIP says. One that answers something else gives another error, and
the log says what it answered. A `password-file` without `username` is an error. The PIN is never the password of a device: that one is
in `device-password-file`.

> **The PIN protects only what the KMS checks.** Eviden KMS 5.30.0 knows a client by
> its certificate and does not look at the password: there, any PIN opens the
> token, an empty one too. Try a wrong one before you count on it.

On a token that needs a PIN, `C_Logout` ends the operations and the searches of
objects that are on in every session of the token, but for the hashes, which are made
in the module. On one without a PIN they go on. PKCS#11 lets a module do either, and
tells programs to finish them before.

## The keys

| In the KMS | In PKCS#11 | It must |
|---|---|---|
| *Private Key*, RSA or EC (P-256, P-384, P-521) | `CKO_PRIVATE_KEY` | have a *Public Key Link*, as the pairs that a KMS makes have |
| *Public Key* of those | `CKO_PUBLIC_KEY` | |
| *Certificate*, X.509 | `CKO_CERTIFICATE` | |
| *Symmetric Key*, AES | `CKO_SECRET_KEY` | |

- **`CKA_LABEL`** is the *Name* of the object. It is what `object=` is in a
  `pkcs11:` address. An object with several is found by any of them.
- **`CKA_ID`** is the *Unique Identifier* of the private key, for the key, its public
  key and its certificate, so that a program finds the three with one. For an AES
  key it is its own. In a `pkcs11:` address, `id=` followed by it. With a label too, the object must have both: which
  objects have the label is asked of the KMS, or [remembered](#a-program-that-looks-its-key-up-each-time). KMIP 3.0 has two
  kinds of identifier, an *Identifier* and a *Reference*, and `CKA_ID` is the text of either: of one that the module has not seen
  yet, it asks for the first and, if there is none, for the second.
- A key must be *Active* to sign or encrypt. One that is *Deactivated* or
  *Compromised* only opens what it closed. Others are not shown, but for a public
  key, which verifies nothing until it is *Active*. If the KMS gives a *State* that
  cannot be read, the key is as one that is not *Active* yet, and the log says it.
- What a key may do is its *Cryptographic Usage Mask*.

Make a pair with the [command line](cli.md):

```sh
kmipkit key create --name web --algorithm RSA --length 2048 --activate
```

The private key is called `web`, and the public key `web-public`: in KMIP a name is of one
object, and Utimaco ESKM 8.54.9 holds to it.

Of an EC pair (`--algorithm EC`), 256, 384 and 521 bits are P-256, P-384 and P-521.
With another tool, name the curve: of the length alone, Eviden KMS 5.30.0 makes a key of
X25519, which the module does not show.

A program that wants a certificate next to its key, as Java does, needs it in the KMS
too. The example
[`register.rs`](../crates/kmipkit-pkcs11/examples/register.rs) registers a key that
you have and its certificate, linked, as `web`, `web-public` and `web-certificate`. For a certificate that is registered without
links, the module looks for the private key with the same public key.

A program that lists every object, as `--list-objects` and Java's `KeyStore` do, makes
the module read each one the first time, with up to four requests for each. With
thousands of objects, give the client a certificate that sees only its own.

The module makes, changes and destroys nothing: a program that asks for it gets
`CKR_FUNCTION_NOT_SUPPORTED`. The token remembers the objects it has seen until the
program ends. A key made later is found. One that was revoked is refused by the KMS
when it is used. Which of them has a label it asks each time, unless
[`remember-labels`](#a-program-that-looks-its-key-up-each-time) says otherwise. A signature is verified in the module, so when a verification begins the module asks the KMS for the *State* and
the *Cryptographic Usage Mask* that the public key has then, from 1.6.0 on: one that was destroyed, or may no
longer verify, does not. It is one request for each verification.

What the KMS lists and what the token remembers has a limit, against a server that never ends: 1,048,576 objects of a class, and
from 1.6.0 on 64 MiB of identifiers in a search, 512 MiB of objects in a token, and
[the time of a search](#how-long-a-search-may-take). More than that is
`CKR_DEVICE_ERROR`, and the log says which.

## Programs

These are the ones that are [tried](#how-it-is-tested), as they are written here,
with the versions of Debian 13. The module speaks to any other that uses the
[functions](#functions-and-mechanisms) below, but nobody has checked it.

Each program must see `KMIP_CONFIG` if the file is not in its home folder.

### pkcs11-tool

```sh
export KMIP_CONFIG=/etc/kmipkit/config.yaml
alias tool='pkcs11-tool --module /usr/local/lib/libkmipkit_pkcs11.so'
tool --list-objects
tool --sign --mechanism SHA256-RSA-PKCS --id 6b65792d31 --input-file data --output-file signature
tool --encrypt --mechanism AES-CBC-PAD --iv 000102030405060708090a0b0c0d0e0f \
  --id 6b65792d32 --input-file data --output-file sealed
```

The `ID` of each key is in the list. Give that one: the tool takes the first key it
finds if it has only a `--label`. It is part of OpenSC, and the way to see whether the
module works before you give it to another program.

Give `--encrypt` and `--decrypt` a file of less than 1 KiB. The tool sends a longer one
in parts and, as far as we know, has a buffer of 1 KiB for the last of the result. The
module gives the whole result there ([why](#functions-and-mechanisms)), so it answers
`CKR_BUFFER_TOO_SMALL`. With OpenSC 0.26.1, a file of 1000 bytes works and one of 1500 does not.

### OpenSSL

With OpenSSL 3 and its [provider for PKCS#11](https://github.com/latchset/pkcs11-provider)
(`pkcs11-provider` in Debian, Ubuntu and Fedora), this file says where both are:

```ini
# /etc/kmipkit/openssl.cnf
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/local/lib/libkmipkit_pkcs11.so
activate = 1
```

`openssl version -m` says the directory of `pkcs11.so`. A key is then an address:

```sh
export KMIP_CONFIG=/etc/kmipkit/config.yaml OPENSSL_CONF=/etc/kmipkit/openssl.cnf
openssl dgst -sha256 -sign 'pkcs11:token=default;object=web;type=private' -out signature data
openssl s_server -accept 8443 -cert web.pem -key 'pkcs11:token=default;object=web;type=private'
```

The module does not read `OPENSSL_CONF`: its own OpenSSL would look for the key of
its connection in itself. The one [with the OpenSSL of the system](#with-the-openssl-of-the-system)
does read it, and so is not for this use.

### As a provider of OpenSSL

From 1.4.0 on. OpenSSL 3 and 4 can load the module itself, with nothing between them. It is for a
program that reads the key of its TLS from a file: that file has then the address of the key.

```ini
# /etc/kmipkit/openssl.cnf
openssl_conf = openssl_init
nodejs_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
kmipkit = kmipkit_sect

[default_sect]
activate = 1

[kmipkit_sect]
module = /usr/local/lib/libkmipkit_pkcs11.so
activate = 1
keys = pkcs11:token=default;object=web;type=private
```

- **`default` goes first.** OpenSSL takes the first provider that has what it looks for, and
  this one only signs with keys of the KMS.
- **`keys` says which keys the program may use**, from 1.6.0 on: their addresses, with commas between
  them (a comma that is part of a name is `%2C`). Any other is refused, and the KMS is not asked. Without `keys` none may be
  used, so a configuration written for 1.4.0 or 1.5.0 needs it. An address of the list allows each address of a file that says the
  same as it, and perhaps more: `pkcs11:object=web` allows `pkcs11:token=default;object=web;type=private`. One with `object`
  does not allow one that has only `id`, though the key be the same.
- `nodejs_conf` is the name that Node.js looks for, and the others look for `openssl_conf`.
- On Windows, write the path with `/`: `C:/kmipkit/kmipkit_pkcs11.dll`.
- On macOS, a file that a browser downloaded is not loaded until you say so:
  `xattr -d com.apple.quarantine libkmipkit_pkcs11.dylib`.

> [!WARNING]
> `keys = *` allows every key that the KMS lets the client of the configuration use, as 1.4.0 and 1.5.0 did. The file
> of a key says which of them it is, so write `*` only if every file that the program reads is yours. The other
> provider, `pkcs11-provider`, has no such list.

The program needs two variables, `KMIP_CONFIG` and `OPENSSL_CONF`, with the paths of the two
files. The file of the key is that of [nginx](#nginx). This makes it without `openssl`:

```python
# Writes web.key, the file with the address.
import base64

uri = b"pkcs11:token=default;object=web;type=private"
name = b"PKCS#11 Provider URI v1.0"
inside = bytes([0x1A, len(name)]) + name + bytes([0x0C, len(uri)]) + uri
body = base64.encodebytes(bytes([0x30, len(inside)]) + inside).decode()
with open("web.key", "w") as file:
    file.write(f"-----BEGIN PKCS#11 PROVIDER URI-----\n{body}-----END PKCS#11 PROVIDER URI-----\n")
```

It is for an address of up to 98 characters. The address has `token` (without it, the first
slot: the server that `default` names), `object` or `id`, and `type=private`, and nothing else. It has to be of one key
alone. If the KMS wants a PIN, it goes in the configuration, as `password-file`.

It has RSA keys (PKCS#1 v1.5 and PSS) and EC keys on P-256, P-384 and P-521, for signing. A
hash, a padding or a salt that it does not sign with, or that a program gives in a type it does
not read, is an error: nothing is signed in another way than asked.

#### Which provider

| Program | The module itself | [`pkcs11-provider`](https://github.com/latchset/pkcs11-provider) and the module |
|---|---|---|
| Python, module `ssl` | Yes, on Linux, macOS and Windows | On Linux |
| Node.js | Yes, on Linux, macOS and Windows | On Linux |
| nginx | Yes | Yes |
| The command `openssl`, with a `pkcs11:` address | No | Yes |
| .NET (`OpenKeyFromProvider`) | No | Yes |

The command `openssl` does not read the file with the address through the module either (`-key web.key`).

One is enough: do not put both in the same `openssl.cnf`, since both read the same file. Only the module
itself has [`keys`](#as-a-provider-of-openssl).

### nginx

nginx takes the key of a file. The provider of OpenSSL, [either](#which-provider), reads one that has an
address instead of a key. Make it once, with the configuration of
[OpenSSL](#openssl):

```sh
cat > uri.cnf <<'END'
asn1 = SEQUENCE:key
[key]
kind = VISIBLESTRING:PKCS\#11 Provider URI v1.0
uri = UTF8String:pkcs11:token=default;object=web;type=private
END
openssl asn1parse -noout -genconf uri.cnf -out uri.der
{ echo '-----BEGIN PKCS#11 PROVIDER URI-----'
  openssl base64 -in uri.der
  echo '-----END PKCS#11 PROVIDER URI-----'; } > /etc/nginx/web.key
```

```nginx
# /etc/nginx/nginx.conf, at the top
env KMIP_CONFIG;
env OPENSSL_CONF;

# and in the server
ssl_certificate     /etc/nginx/web.pem;
ssl_certificate_key /etc/nginx/web.key;
```

nginx must start with the two variables: with systemd, in
`systemctl edit nginx`, `[Service]` and
`Environment=KMIP_CONFIG=/etc/kmipkit/config.yaml OPENSSL_CONF=/etc/kmipkit/openssl.cnf`.
The configuration and its certificates are read when nginx starts, as root, and the
workers go on with what was read: they do not need to be able to read them. After a
change, restart nginx.

With an RSA key, TLS 1.3 signs with PSS, and so does TLS 1.2 if the client can. A server that
cannot make the PSS of TLS, such as Utimaco ESKM 8.54.9
([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)), fails every such handshake.
Use an EC key there. If it must be RSA, let nginx sign only as TLS 1.2 did before:

```nginx
ssl_protocols TLSv1.2;
ssl_conf_command SignatureAlgorithms RSA+SHA256:RSA+SHA384:RSA+SHA512;
```

Each handshake that is not resumed is a signature of the KMS, and the worker of nginx
that asks for it waits and does nothing else meanwhile: not even for the connections it
already has. If the KMS does not answer, that is up to twice the `timeout` (which is
30 seconds by default) for each handshake. Give the server of the KMS a short one:

```yaml
# /etc/kmipkit/config.yaml, in the server
    timeout: 3
```

### Python, Node.js and .NET

The TLS of Python and Node.js is OpenSSL, on any system, and that of .NET on Linux. So they take a key
of the KMS as nginx does. What each needs is in its guide: [Python](python/platform-keys.md#tls), [Node.js](node/platform-keys.md#tls),
[.NET 9 or later](csharp/platform-keys.md#tls-on-linux).

### SSH

```sh
export KMIP_CONFIG=$HOME/.config/kmipkit/config.yaml
ssh-keygen -D /usr/local/lib/libkmipkit_pkcs11.so      # the public keys, for authorized_keys
ssh -o PKCS11Provider=/usr/local/lib/libkmipkit_pkcs11.so user@host
```

Or in `~/.ssh/config`, `PKCS11Provider /usr/local/lib/libkmipkit_pkcs11.so`. SSH takes
the RSA and EC keys and offers all of them, so a server that allows few attempts
may refuse before the right one: give the client a certificate of the KMS that sees
only its keys.

With the agent, which also signs files:

```sh
eval "$(ssh-agent -P '/usr/local/lib/*')"
ssh-add -s /usr/local/lib/libkmipkit_pkcs11.so         # any PIN, or none
ssh-keygen -Y sign -n file -f key.pub document         # key.pub: a line of ssh-keygen -D
```

If the token asks for a [PIN](#the-pin), use the agent: `ssh-add` gives the PIN before
it looks for the keys. `ssh-keygen -D` finds none until it has asked for the PIN, and it asks
only on a terminal or through `SSH_ASKPASS` (tried with OpenSSH 10.2). `ssh` without the
agent has not been tried with such a token.

SSH makes the hash itself and has it signed. A server that hashes it again cannot
serve it: Utimaco ESKM 8.54.9
([E5](interop/utimaco-eskm-8.54.9.md#e5-sign-with-digested-data-hashes-again)). The module notices, and fails instead of
giving a wrong signature. The programs that send the whole message, such as Java,
work with such a server. PSS works on that one only for a program that asks for the longest
salt, which Java does not ([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)).

### Java

The JDK has a provider for PKCS#11. With this file:

```ini
# /etc/kmipkit/java.cfg
name = KMS
library = /usr/local/lib/libkmipkit_pkcs11.so
slotListIndex = 0
```

```java
Provider kms = Security.getProvider("SunPKCS11").configure("/etc/kmipkit/java.cfg");
KeyStore keys = KeyStore.getInstance("PKCS11", kms);
keys.load(null, null);
PrivateKey key = (PrivateKey) keys.getKey("web-certificate", null);
Signature signer = Signature.getInstance("SHA256withRSA", kms);
```

An RSA or EC key is in the `KeyStore` only if its certificate is in the KMS, and its
alias there is the *Name* of the certificate.
[`Token.java`](../crates/kmipkit-pkcs11/tests/Token.java) is a whole program: it signs
with RSA (PKCS#1 v1.5 and PSS) and encrypts with AES (CBC and GCM). And
`jarsigner` signs code:

```sh
jarsigner -keystore NONE -storetype PKCS11 -storepass none \
  -addprovider SunPKCS11 -providerArg /etc/kmipkit/java.cfg application.jar web-certificate
```

### AWS KMS

AWS KMS can use a key that stays outside AWS, through a proxy that you run. The sample proxy that AWS publishes
speaks PKCS#11, and with this module the key is that of a KMIP server:
[an external key store of AWS KMS](aws-external-key-store.md).

## Functions and mechanisms

PKCS#11 2.40, which programs of version 3 use too. The module exports
`C_GetFunctionList` (and `OSSL_provider_init`, for [OpenSSL](#as-a-provider-of-openssl)), and the list has:

| | |
|---|---|
| General | `C_Initialize`, `C_Finalize`, `C_GetInfo`, `C_GetFunctionList` |
| Slots and tokens | `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList`, `C_GetMechanismInfo` |
| Sessions | `C_OpenSession`, `C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login`, `C_Logout` |
| Objects | `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal`, `C_GetAttributeValue` |
| Operations | `C_Sign*`, `C_Verify*`, `C_Encrypt*`, `C_Decrypt*`, `C_Digest*`, whole or in parts |
| Random numbers | `C_GenerateRandom`, from 1.5.0 on. `C_SeedRandom` is `CKR_RANDOM_SEED_NOT_SUPPORTED` |

Any other, `C_DigestKey` and the ones with `Recover` among them, answers
`CKR_FUNCTION_NOT_SUPPORTED`. (`C_GetFunctionStatus` and `C_CancelFunction`,
`CKR_FUNCTION_NOT_PARALLEL`, as the standard says.)

| Mechanism | For | Where |
|---|---|---|
| `CKM_RSA_PKCS`, `CKM_SHA256_RSA_PKCS`, `CKM_SHA384_RSA_PKCS`, `CKM_SHA512_RSA_PKCS` | Sign, verify | Signed in the KMS; verified in the module |
| `CKM_RSA_PKCS_PSS`, `CKM_SHA256_RSA_PKCS_PSS`, `CKM_SHA384_RSA_PKCS_PSS`, `CKM_SHA512_RSA_PKCS_PSS` | Sign, verify | The same |
| `CKM_ECDSA`, `CKM_ECDSA_SHA256`, `CKM_ECDSA_SHA384`, `CKM_ECDSA_SHA512` | Sign, verify | The same |
| `CKM_AES_CBC`, `CKM_AES_CBC_PAD`, `CKM_AES_GCM` | Encrypt, decrypt | In the KMS |
| `CKM_SHA256`, `CKM_SHA384`, `CKM_SHA512` | Digest | In the module |

Any other is `CKR_MECHANISM_INVALID`. `CKM_RSA_PKCS` signs the *DigestInfo* of
SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 and nothing else, since KMIP signs a
hash that it knows. That is what TLS 1.2, SSH and OpenSSL give it; anything else is
`CKR_DATA_INVALID`. For the same reason `CKM_ECDSA` takes only what is as long as one
of those hashes (20, 28, 32, 48 or 64 bytes), and `CKM_RSA_PKCS_PSS` only the length of
the hash in its parameters; another length is `CKR_DATA_LEN_RANGE`.

A key or parameters of PSS that OpenSSL refuses to verify with are an error when the operation
begins, from 1.5.0 on, and the KMS is not asked: `CKR_KEY_SIZE_RANGE` or `CKR_MECHANISM_PARAM_INVALID`. What
it refuses only later (a salt longer than the hash, or the hash of a *DigestInfo*) has the second code when the
operation ends. Without its FIPS provider, OpenSSL refuses none of the table. With it, version 3.6.3, it
refused RSA keys of less than 1024 bits and, installed with `-pedantic`, a salt longer than the hash. The provider of
a distribution may refuse more: the least RSA key that `C_GetMechanismInfo` gives, 1024 or 2048 bits, is
the least that the OpenSSL in use verifies.

**The random bytes of `C_GenerateRandom` are not of the KMS**: the OpenSSL that the module uses makes them, in the
program's machine. KMIP has an operation for it, *RNG Retrieve*, but not every server has the
operation, and it would be one more request for each IV. A program that has to use the
generator of the KMS asks for it with [the library](README.md).

An operation takes up to 15 MiB of data. What is encrypted or decrypted in parts is
kept until the last one, and comes out then.

## Safety

- **Each signature is verified** with the public key before a program gets it. One
  that is not right, from a server that understood something else, is
  `CKR_FUNCTION_FAILED`. So is what the KMS says it encrypted with an IV that is not
  the one of the program. If OpenSSL cannot check a signature here, that is
  `CKR_FUNCTION_FAILED` too, or the code of [what it refuses](#functions-and-mechanisms), and
  the log says so: it is not a fault of the KMS.
- **No secret in a log.** `KMIPKIT_LOG=info` says what fails and why, in the standard
  error or in the file of `KMIPKIT_LOG_FILE` ([logs](diagnostics.md#the-librarys-logs)).
  PKCS#11 has only numbers for errors, so look there first. When it starts it also says
  which OpenSSL it has and [whether its FIPS module is in use](fips.md#asking-the-library),
  from 1.5.0 on.
- **In a program with more rights than who runs it** (setuid) the module does not
  start: that person wrote `KMIP_CONFIG`.
- **As a provider of OpenSSL it signs only with the keys of [`keys`](#as-a-provider-of-openssl)**, from 1.6.0 on.
- **A child of a process** starts again, with connections of its own, as PKCS#11 says.
  When it calls `C_Initialize`, the module erases from the child's memory the
  configuration that the parent had read (the client's key and the password in it) and
  the data of the parent's unfinished operations, but for what another thread of the
  parent was using at the `fork`. It does **not** erase what the parent's connections
  keep, if it had made any: the client's key, and the password or the PIN. To close them
  in the child would close them for the parent. They stay there until the child ends or
  runs another program (`exec`); a child that must not have them has to do one of the two.
- **A request that was lost** with its connection is sent once more. A signature may
  then count twice for a key with a *Usage Limits*.
- **Who can read the client's key** of the configuration can use the keys the KMS
  gives that client. Protect it as you would the key itself, and give each program a
  client of its own.

## When something fails

| It says | Look at |
|---|---|
| `CKR_GENERAL_ERROR` when it starts | The configuration: `KMIPKIT_LOG=error` says the file and the line |
| `CKR_DEVICE_ERROR` | The connection: [`kmipkit config check`](cli/server.md#kmipkit-config-check) with the same file. In a search, also [its time](#how-long-a-search-may-take) and the other limits of [what the KMS lists](#the-keys): the log says which |
| No objects | `KMIPKIT_LOG=debug` says each one that is left out. Most often: no public key linked to the private one, a key that is not *Active*, a PIN that was not given |
| `CKR_KEY_FUNCTION_NOT_PERMITTED` | The *Cryptographic Usage Mask* or the *State* of the key, or what the KMS lets that client do |
| `CKR_KEY_SIZE_RANGE`, `CKR_MECHANISM_PARAM_INVALID` | What OpenSSL [refuses to verify](#functions-and-mechanisms), its FIPS provider above all |
| `CKR_FUNCTION_FAILED` | The log: the answer of the KMS, or that a signature could not be checked here. A server with habits of its own may need its [profile](profiles.md) |

The program prints the errors of the provider with those of its OpenSSL, as far as it prints them:

| It says | Look at |
|---|---|
| `DECODER routines::unsupported`, or `PEM lib` in Python | The module was not loaded, or the file is not one with an address: `OPENSSL_CONF`, the path in it, and `nodejs_conf` for Node.js |
| `KMS key failed` | What follows it, if the program prints it; if not, `KMIPKIT_LOG=error` says why. From 1.6.0 on, most often that the key is not in [`keys`](#as-a-provider-of-openssl) |

## What it does not have

Decryption with RSA, Ed25519, post-quantum signatures, other modes of AES, HMAC,
wrapping and deriving keys, making and destroying objects, the
interfaces of PKCS#11 3, and authentication for each use of a key. If a program needs
one, open an [issue](https://github.com/garaguv/KMIPKit/issues).

## How it is tested

```sh
cargo test -p kmipkit-pkcs11
```

Against the fake KMIP server of the repository, which signs and encrypts: every
mechanism, wrong and hostile arguments, threads and `fork`, through the functions
that a program in C calls. `tests/provider.rs` makes handshakes with the module as a provider, in the
Python, the Node.js and the OpenSSL that are there. `tests/programs.rs` runs the programs of this page with
these configurations; one that is not installed is skipped, and says so.
[`pkcs11-build.yml`](../.github/workflows/pkcs11-build.yml) builds the files as they
are released and tries them, on Linux with every program of this page, from the
packages of Debian 13, but for Node.js, which is that of nodejs.org, and .NET 10. The one with
[the OpenSSL of the system](#with-the-openssl-of-the-system) is tried there too, through its functions and
with `pkcs11-tool`, SSH and Java, as Debian is and with OpenSSL's FIPS provider alone.

[`tests/aws-xks/run.sh`](../crates/kmipkit-pkcs11/tests/aws-xks/run.sh) runs the tests of AWS's client for
[external key stores](aws-external-key-store.md) through its sample proxy, in
[`pkcs11.yml`](../.github/workflows/pkcs11.yml) too.

On 2026-12-26 a module linked to the system's OpenSSL 3.5.5 was tried on Linux x86-64 against the fake server, without the FIPS provider
and with that of OpenSSL 3.6.3, installed as usual and with `-pedantic`: its functions, SSH
(`ssh-keygen -D`, the agent), the `KeyStore` of Java and `jarsigner` work in the three. So do its functions with
OpenSSL 3.0.13, in Ubuntu 24.04.

On 2026-12-23 it was tried against Eviden KMS 5.30.0: every mechanism of signing and of AES,
with pairs made there and pairs registered with `register.rs`, and SSH and Java as this page says
(`ssh-keygen -D`, the agent, the `KeyStore`, `jarsigner`). The same day, against Utimaco ESKM 8.54.9, over
KMIP 2.1 and 3.0: what hashes the message (RSA PKCS#1 v1.5, ECDSA), AES, `ssh-keygen -D`, the
`KeyStore` and `jarsigner` work; what is given a hash does not, the agent of SSH among them,
nor PSS but with the longest salt.

On 2026-12-24 the released file of 1.3.0 for `linux-x86_64` was tried against Eviden KMS
5.30.0 with a token that asks for a PIN: `C_Login`, the agent of SSH and its signatures,
`ssh-keygen -D`, `keytool -list` and AES-GCM from Java work with it. A wrong PIN could not be tried,
since that server takes [any](#the-pin).

The same day and with the same file, `pkcs11-tool`, OpenSSL (`dgst`, `s_server`, and `req -x509` to make a
certificate) and nginx were tried against both servers as this page says, with the packages of
Debian 13 (OpenSC 0.26.1, OpenSSL 3.5, `pkcs11-provider` 1.0) and nginx 1.31.11, without a PIN:

| | Eviden KMS 5.30.0 | Utimaco ESKM 8.54.9 |
|---|---|---|
| `pkcs11-tool` | Works | Works but for PSS, which it asks for with the salt of the size of the hash |
| `openssl dgst -sign`, `openssl req -x509` | Work, RSA and EC | Work, RSA and EC |
| TLS 1.2 and 1.3 with an EC key, in `s_server` and nginx | Work | Work |
| TLS 1.2 and 1.3 with an RSA key | Work | Fail, for PSS. In nginx, TLS 1.2 with the two lines [above](#nginx) works |

On ESKM the EC keys were registered, since it makes none. No PIN has been tried there, nor
has any server refused one.

On 2026-12-24 too, TLS servers in Python 3.14, Node.js 26 and .NET 10, in Debian 13, were tried
against Eviden KMS 5.30.0 with an EC key and an RSA one, in TLS 1.2 and 1.3: all work, .NET with an
EC key only from 1.4.0 on. They have not been tried against ESKM.

On 2026-12-26 the module as a [provider of OpenSSL](#as-a-provider-of-openssl) was tried against
Eviden KMS 5.30.0, on Linux: Python 3.14 and Node.js 26 make handshakes of TLS 1.2 and 1.3 with an
RSA key and with keys on P-256, P-384 and P-521. Python makes them from several threads at once and
in a child of the process too. This has not been tried against ESKM either.

On 2026-12-27 the module with OpenSSL 4.0.4 inside, which is that of 1.5.1, was tried against the fake server on Linux
x86-64: its functions and, as a provider, handshakes of TLS 1.2 and 1.3 in Python 3.14 and in OpenSSL 3.5.5, and in
Node.js 26, whose OpenSSL is 3.5.9.
