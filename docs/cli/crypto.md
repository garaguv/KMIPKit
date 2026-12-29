# Cryptography done by the server

From 1.6.0 on. Here the server uses the key, which never leaves it: the data go to the server and what it
makes of them comes back. A command takes the identifier of the key and the file of the data; `-` is the
standard input.

> [!IMPORTANT]
> **To encrypt files, [`kmipkit encrypt`](envelope.md) is nearly always what you want.** It encrypts here, any
> size, and its file has all it needs to be opened. Use [`kmipkit crypto encrypt`](#kmipkit-crypto-encrypt-id-file-)
> for what another program decrypts with KMIP, or to try a key: the data travel to the server, and the IV and
> the tag have to be kept by you.

## How it is done

These options say the *Cryptographic Parameters* of a request. **Without them the server uses those of the
key, or its own**, which are not the same in every server: say them. Names are those of KMIP, without minding
case, spaces or hyphens.

| Option | |
|---|---|
| `--mode NAME` | The *Block Cipher Mode*: `gcm`, `cbc`, `ctr`. With GCM and CCM the tag has 16 bytes; and the server makes the IV, unless you give it with `--iv` |
| `--padding NAME` | The *Padding Method*: `oaep`, `pss`, `pkcs1-v1.5`, `pkcs5`. With `--hash`, OAEP and PSS use MGF1 with that same hash, and the salt of PSS is as long as it: what other programs expect |
| `--hash NAME` | The *Hashing Algorithm*: `sha-256`, `sha-384`, `sha3-256` |
| `--algorithm NAME` | The *Cryptographic Algorithm*: `hmac-sha256`, `ecdsa` |
| `--parameters FILE` | All of them, as an item *Cryptographic Parameters* in JSON, XML or TTLV: for what has no option of its own, as the length of a tag or the context of ML-DSA. The options above are added to those of the file |

```json
{"tag": "CryptographicParameters", "value": [
  {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
  {"tag": "RandomIV", "type": "Boolean", "value": true},
  {"tag": "TagLength", "type": "Integer", "value": 12}
]}
```

### Large files

The data go in one message, which every server limits. `--part-size BYTES` sends them in parts of that size,
one request each, and the server joins them; a server that does not take parts refuses the first, or the
command says so. The file is read as it is sent. What comes back is held in memory until it is whole, and
only then written: of data that are not good there is never a file.

To sign a large file without sending it, make its digest here and use `--digested`:

```bash
openssl dgst -sha256 -binary release.tar | kmipkit crypto sign 1f0c2a - --digested --hash sha-256 --out release.sig
```

## `kmipkit crypto encrypt ID FILE|-`

The server encrypts the data. To encrypt here a file of any size, which then has all it needs, use
[`kmipkit encrypt`](envelope.md#kmipkit-encrypt-file).

| Option | |
|---|---|
| `--out FILE` | The new file of the encrypted data. Required |
| `--iv HEX` | The IV, counter or nonce, in hexadecimal, if the server is not to make it |
| `--additional-data FILE` | What is authenticated and not encrypted (GCM, CCM). The same bytes have to be given to decrypt |
| `--mode`, `--padding`, `--hash`, `--algorithm`, `--parameters` | [How it is done](#how-it-is-done) |
| `--part-size BYTES` | [In parts](#large-files) |

```text
$ kmipkit crypto encrypt 3f6c... card.txt --mode gcm --out card.enc
3f6c...: 32 bytes encrypted in card.enc (only you can read it)
iv: 9f2c51d07a3be4c81d60a7f2
tag: 5d0be1f7a92c4418b36e0c7d1f5a2e93
```

**Keep the IV and the tag** with the file: neither is secret, and without them the data are not decrypted. If the mode
has a tag and the server gives none, or a shorter one than was asked for, it is an error and there is no file.

> [!WARNING]
> **Never give the same `--iv` twice with a key** in GCM, CCM or CTR: whoever has the two results learns about
> the data of both. Let the server make it.

## `kmipkit crypto decrypt ID FILE|-`

The server decrypts what it encrypted. A file of `kmipkit encrypt` is opened with
[`kmipkit decrypt`](envelope.md#kmipkit-decrypt-file), not with this.

| Option | |
|---|---|
| `--out FILE` | The new file of the data, which only you can read |
| `--show` | Prints them on the terminal as they are, instead of `--out`; with `--json`, in hexadecimal |
| `--iv HEX`, `--tag HEX` | Those that came when it was encrypted |
| `--additional-data FILE` | The same that was given then |
| `--mode`, `--padding`, `--hash`, `--algorithm`, `--parameters` | [The same as then](#how-it-is-done) |
| `--part-size BYTES` | [In parts](#large-files) |

One of `--out` and `--show` is needed, and it is said before the server is asked. If the tag is not that of
the data the server refuses, and there is no file.

```text
$ kmipkit crypto decrypt 3f6c... card.enc --mode gcm --iv 9f2c51d07a3be4c81d60a7f2 --tag 5d0be1f7a92c4418b36e0c7d1f5a2e93 --out card.txt
3f6c...: 32 bytes in card.txt (only you can read it)
```

## `kmipkit crypto sign ID FILE|-`

The server signs the data with the private key `ID`. The signature goes to `--out FILE` as bytes, which is
what other programs read, or to the terminal in hexadecimal.

| Option | |
|---|---|
| `--out FILE` | The new file of the signature |
| `--digested` | The file is the digest of the data, already made with `--hash`, and not the data |
| `--padding`, `--hash`, `--algorithm`, `--parameters` | [How it is done](#how-it-is-done) |
| `--part-size BYTES` | [In parts](#large-files) |

```text
$ kmipkit crypto sign 3f6c... release.tar --padding pss --hash sha-256 --out release.sig
3f6c...: 384 bytes in release.sig (only you can read it)
```

A signature of ECDSA is in the form the server gives, DER in most. To sign a token,
[`kmipkit jwt sign`](tokens.md#kmipkit-jwt-sign-id-file-) gives it as JWT wants it.

## `kmipkit crypto verify ID FILE|-`

The server says whether the signature of `--signature FILE` (bytes, required) is of those data, with the
public key `ID`. The other options are those of `crypto sign`, and have to be the same. **The exit status is 0
only if the server says that it is valid**, and 3 if it says anything else.

```text
$ kmipkit crypto verify 8b02... release.tar --signature release.sig --padding pss --hash sha-256
8b02...: Valid
```

## `kmipkit crypto mac ID FILE|-`

A message authentication code of the data (HMAC, CMAC) with the key `ID`: to `--out FILE` as bytes, or to the
terminal in hexadecimal. It takes `--algorithm`, `--hash`, `--parameters` and `--part-size`.

```text
$ kmipkit crypto mac 3f6c... order.json --algorithm hmac-sha256 --out order.mac
3f6c...: 32 bytes in order.mac (only you can read it)
```

## `kmipkit crypto mac-verify ID FILE|-`

Whether the code of `--mac FILE` (bytes, required) is of those data. The other options and the exit status
are as in `crypto mac` and `crypto verify`.

```text
$ kmipkit crypto mac-verify 3f6c... order.json --mac order.mac --algorithm hmac-sha256
3f6c...: Valid
```

## `kmipkit crypto hash FILE|-`

The server computes the digest of the data, with `--hash NAME` (SHA-256 by default): no key is used. It
prints it as `sha256sum` does, or writes its bytes to `--out FILE`. It takes `--part-size`. It is for whoever
needs that module to do it; otherwise do it here.

```text
$ kmipkit crypto hash release.tar
1c97304a1070925d15fb61b2b39989b5029a379b0cfaa6e562f78ea9428d52be  release.tar
```

## `kmipkit crypto random BYTES`

Random bytes of the server's generator: to a new file that only you can read (`--out FILE`), or in hexadecimal
to the terminal only with `--show`, since they may become a key. A server that gives another number of them
is an error. For a key that stays in the server, use [`kmipkit key create`](objects.md).

```text
$ kmipkit crypto random 32 --out seed.bin
random: 32 bytes in seed.bin (only you can read it)
```

## `kmipkit crypto seed FILE|-`

Gives the server's generator the bytes of the file as more seed. KMIP lets a server use some or none of them,
and that is no error: the command says how many it used. `--dry-run` sends nothing.

```text
$ kmipkit crypto seed entropy.bin
64 bytes given: the server used 64
```

## `kmipkit crypto encapsulate ID`

Makes a secret shared with the owner of a private key, from its public key `ID`: ML-KEM, for example. KMIP 3.0.
The secret stays in the server as a new object (*Secret Data*), whose identifier it prints. `--out FILE`, required,
is what the other side needs to have the same secret: it is not secret, send it as you like.

| Option | |
|---|---|
| `--out FILE` | The new file for the other side. Required |
| `--attribute NAME=VALUE` | An attribute of the secret, as many as you need: `VENDOR:NAME=VALUE` for one of a vendor, `@FILE` for an item. Without a *Cryptographic Usage Mask* some servers let it do nothing |
| `--parameters FILE` | The *Cryptographic Parameters*: which *KEM Algorithm*, if the key has more than one |
| `--dry-run` | Shows the request and sends nothing |

```text
$ kmipkit crypto encapsulate 8b02... --out for-the-peer.bin --attribute 'Cryptographic Usage Mask=Derive Key'
6e1a...: the shared secret, in the server
for-the-peer.bin: 1088 bytes for the owner of 8b02...
```

A shared secret is not a key to encrypt with: derive one from it (*Derive Key*).

## `kmipkit crypto decapsulate ID FILE|-`

The other side: from that file and the private key `ID`, the same secret, as a new object of this server. KMIP
3.0. It takes `--attribute`, `--parameters` and `--dry-run`. A file that was changed or is for another key gives
**another secret and no error**, as ML-KEM is made: that the two sides have the same shows when they use it.

```text
$ kmipkit crypto decapsulate 3f6c... from-the-peer.bin --attribute 'Cryptographic Usage Mask=Derive Key'
c47d...: the shared secret, in the server
```

## `kmipkit crypto reencrypt ID FILE|-`

What the old key `ID` encrypted, encrypted with the key in use of a recipe: after
[`kmipkit policy rotate`](policy.md) or a migration ([the guide](../agility.md)). For files of `kmipkit encrypt`
use [`kmipkit rewrap-all`](envelope.md#kmipkit-rewrap-all-path), which does not touch the data.

| Option | |
|---|---|
| `--policy FILE\|DIR` | The policies, as in any command. Required |
| `--recipe NAME`, `--name NAME` | The recipe, and the name of the key that follows it. Required |
| `--out FILE` | The new file. Required: the old one is not touched |
| `--mode`, `--iv`, `--tag`, `--additional-data`, `--padding`, `--hash`, `--algorithm`, `--parameters` | How the data are encrypted now, as in `crypto decrypt` |
| `--new-mode NAME`, `--new-parameters FILE` | How to encrypt them, if not in the same way |
| `--old-key ID` | A key whose data may be encrypted again, given once for each: `ID` has to be one of them. For what is refused without it |
| `--through-the-client` | Lets the data come here in clear and go back, for a server that does not decrypt and encrypt in one message. They are erased, and never written |

Without `--old-key`, the key `ID` has to be the one in use, or one that it replaced, as the links of the server say
(`policy rotate` and `policy migrate` make them), and the data have to have a tag of 12 bytes or more that the server
checks (GCM, CCM). With `--old-key`, the data may be of a key that no link leads to, or in a mode without a tag: that
they are what that key encrypted, you say it ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)).

With [`--policy-mode warn`](policy.md#trying-a-policy---policy-mode), what the policies do not allow of the key in
use is asked first, and then done and said, as everything else.

The result is decrypted and compared before it is written. If the key in use encrypted the data already, in
the same way, there is nothing to do and no file is made. The *additional data* stay the same.

```text
$ kmipkit crypto reencrypt 3f6c... card.enc --policy payments.yaml --recipe dek --name payments --mode gcm --iv 9f2c51d07a3be4c81d60a7f2 --tag 5d0be1f7a92c4418b36e0c7d1f5a2e93 --out card.new
8b02...: 32 bytes encrypted in card.new (only you can read it)
iv: 41d7f09be2a6c35870fe1b94
tag: c0a81d7be45f9236aa17d3f86b0e52c4
```

> [!WARNING]
> **Keep the new file, its IV and its tag before you let go of the old ones**, and the old key until the last of
> its data is moved: nothing here says when that is. In a mode without a tag (CBC, CTR) a wrong `--iv` gives
> other data and no error, and that is what is encrypted again.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)). Bytes are in hexadecimal; null
where there is none.

| Command | Shape |
|---|---|
| `crypto encrypt` | `{"id", "file", "bytes", "iv", "tag"}` |
| `crypto decrypt` | ``{"id", "file", "bytes", "data": only with `--show`}`` |
| `crypto sign` | `{"id", "signature", "file", "bytes"}` |
| `crypto mac` | `{"id", "mac", "file", "bytes"}` |
| `crypto verify`, `crypto mac-verify` | `{"id", "valid": true or false, "validity": "Valid", "Invalid" or "Unknown", as the server says}` |
| `crypto hash` | `{"algorithm", "hash", "file", "bytes"}` |
| `crypto random` | ``{"file", "bytes", "data": only with `--show`}`` |
| `crypto seed` | `{"bytes", "used"}` |
| `crypto encapsulate` | `{"id": the secret, "public_key", "file", "bytes"}` |
| `crypto decapsulate` | `{"id": the secret, "private_key"}` |
| `crypto reencrypt` | `{"id": the key it is encrypted with, "reencrypted": false if there was nothing to do, "file", "bytes", "iv", "tag"}` |
