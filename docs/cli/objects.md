# The keys themselves: made, exported, imported

The keys of the server, made, written to a file and read from one. Their life after that
is in [its page](key.md); what is not a key, and any object whole with its attributes, in
[that of secrets, split keys and backups](stored.md).

## `kmipkit key create`

Makes a key. AES 256 by default; an algorithm of pairs, such as `RSA`, `EC`, `Ed25519`, `X25519`, `ML-DSA-65`,
`SLH-DSA-SHA2-128s` or `ML-KEM-768`, makes a key pair (from 1.6.0 on; before, `RSA`, `EC`, `ECDSA`, `ECDH` and `DSA`,
and the others only with a recipe). Which of them there are depends on the server and on the version of KMIP: those
of post-quantum cryptography came with 3.0. A key is made *Pre-Active*, unless its *Activation Date* has passed or the
server does otherwise: the command says the state that the server gives.

| Option | |
|---|---|
| `--name NAME` | Its *Name*. Of a pair, the private key is NAME and the public one NAME`-public`, because a name is of one object in KMIP |
| `--algorithm NAME` | AES if it is not given |
| `--length BITS` | 256 for AES and EC, 3072 for RSA. `DSA`, `DH` and `GOST R 34.10-2012` need it (from 1.6.0 on). `ML-DSA-65` and its like have none: their name says it. Of an EC pair, 256, 384 and 521 are the curves P-256, P-384 and P-521, which are named in the request from 1.3.0 on |
| `--usage LIST` | `encrypt`, `decrypt`, `sign`, `verify`, `wrap`, `unwrap`, separated by commas. `encrypt,decrypt` by default; `sign` for a pair, whose public key gets the other half, `verify`; and *Key Agreement* for both keys of `X25519`, `ML-KEM-768` and their like |
| `--group NAME` | Its *Object Group*, which KMIP 3.0 does not have: with that version it is an error |
| `--attribute NAME=VALUE` | From 1.6.0 on. Any other attribute, as many times as needed, [written so](attribute.md#how-an-attribute-is-written). Of a pair, it is of both keys. One that the command gives by itself, such as the algorithm, the length or the usage, is the one given here; both here and with its own option is wrong usage |
| `--activate` | Makes it *Active* |
| `--recipe NAME` | With `--policy`: the key is the one the policy's recipe says, named `--name`. The recipe says all the rest, so `--algorithm`, `--length`, `--usage`, `--group` and `--attribute` do not go with it |
| `--dry-run` | Shows the request and does not send it |

```text
$ kmipkit key create --name payments --activate
3f6c...  (Active)
$ kmipkit key create --name signer --algorithm ed25519
private key 77a0... and public key 77a1... (Pre-Active)
$ kmipkit key create --name origin --attribute "cryptographic usage mask=derive key"
91d2...  (Pre-Active)
```

## `kmipkit key export ID`

Writes a key to a new file that only its owner can read: `--out FILE`. It does not overwrite a file. To the
terminal only with `--show`. The server must let the key leave it. From 1.6.0 on, any other object too: of a
certificate, a secret or an opaque object, its bytes.

| Option | |
|---|---|
| `--out FILE` | The new file |
| `--show` | Print it: in hexadecimal, or as PEM with `--key-format pem` |
| `--key-format NAME` | From 1.6.0 on. `pem`: PKCS#8 for a private key, X.509 (*SubjectPublicKeyInfo*) for a public one, and a certificate as it is. `der`: the same without PEM. Or a *Key Format Type* of KMIP, such as `raw`, `pkcs1`, `pkcs8`, `ecprivatekey` or `x509`. Without it, as the server has it: raw bytes for a symmetric key |
| `--wrapped-with ID` | From 1.6.0 on. The server wraps the key with this other one of its own, and it is never in clear here |
| `--wrap-mode NAME` | How an AES key wraps: `aes-key-wrap-padding` (RFC 5649, the default) or `nist-key-wrap` (RFC 3394). An RSA one, by its public key, uses OAEP with SHA-256 |

> [!WARNING]
> Without `--wrapped-with`, a private key, a symmetric one or a secret is in clear in the file: whoever reads it
> has the key, and the server no longer knows who uses it.

```text
$ kmipkit key export 3f6c... --out payments.key
3f6c...: 32 bytes written to payments.key (only you can read it)
$ kmipkit key export 77a1... --key-format pem --out signer.pub
77a1...: 113 bytes written to signer.pub (only you can read it)
$ kmipkit key export 3f6c... --wrapped-with 9c04... --out payments.wrapped
3f6c...: 40 bytes written to payments.wrapped (only you can read it)
```

What comes back is looked at before it is written: a server that was asked to wrap a key and gives it in clear, or
says that it did it with another key or in another way, is an error, and so is a key in another format than that of
`--key-format`. There is no file then.

## `kmipkit key byok ID`

From 1.3.0 on. Takes a key to a cloud (*bring your own key*): the server wraps it with the
public key the cloud gave, and the program writes the file that the cloud's own command line
imports. The key is never in clear here. [Its page](../byok.md) has the commands of AWS, Azure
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

## `kmipkit key import FILE`

Registers the key of a file, or of the standard input if it is `-`. Without more, a symmetric key from its raw
bytes.

| Option | |
|---|---|
| `--key-format NAME` | From 1.6.0 on. `pem` or `der`: a private or a public key, which the file says, as `openssl` writes them; it is sent in PKCS#8 or in X.509. Or a *Key Format Type* of KMIP, `pkcs1` for example, whose bytes are sent as they are. Default: `raw` |
| `--algorithm NAME` | AES by default for raw bytes. Of PEM and DER the file says it, but for the newest ones: then it is needed |
| `--length BITS` | From 1.6.0 on. That of the file if it is not given. Of raw bytes it has to be the one they have, but for DES and 3DES, whose bytes have parity |
| `--name NAME`, `--usage LIST`, `--attribute NAME=VALUE`, `--activate`, `--dry-run` | As in `key create`. The usage of a public key is `verify` by default. An algorithm or a length in `--attribute` that is not that of the key is wrong usage |
| `--passphrase-file FILE` | From 1.6.0 on. The passphrase of an encrypted private key, in a file that only its owner can read |
| `--wrapped-with ID`, `--wrap-mode NAME` | From 1.6.0 on. The key came wrapped by this one of the server, as `key export` writes it. The server keeps it so, and needs the other one to use it. If its length is not one of AES, `--length` says it |

```text
$ kmipkit key import signer.pem --key-format pem --name signer --activate
5e0b...: registered from signer.pem
$ kmipkit key import payments.wrapped --wrapped-with 9c04... --name payments
a7f1...: registered from payments.wrapped
```

A pair is two objects: import each key, and link them with `--attribute "public key link=ID"` if the server has to
know that they go together. The certificate of a key is registered with
[`kmipkit certificate import`](certificate.md#kmipkit-certificate-import-file), and a password or a seed with
[`kmipkit secret import`](stored.md#kmipkit-secret-import-file).

## `kmipkit key derive ID...`

From 1.6.0 on. The server makes a new key out of one it has (*Derive Key*), whose usage has to have *Derive Key*,
and no key leaves it. With the same origin, method and data, the key is always the same: from one key, one for each
customer or each year, which need no backup of their own. A few methods take several identifiers.

| Option | |
|---|---|
| `--method NAME` | `hkdf`, `pbkdf2`, `hmac`, `hash`, `nist800-108-c`, `encrypt`... Required. The server says which it has |
| `--data FILE` | The *Derivation Data*: what tells this key from the others |
| `--salt FILE`, `--iterations N` | `pbkdf2` needs both |
| `--hash NAME` | `sha-256`, `sha-512`... |
| `--mode NAME`, `--iv HEX` | Only of `encrypt`, whose key is the *Derivation Data* encrypted: the *Block Cipher Mode* (`cbc`, `ecb`...), if it is not the one the key says, and its IV |
| `--type NAME` | `symmetric-key`, the default, or `secret-data` |
| `--algorithm`, `--length`, `--name`, `--usage`, `--attribute`, `--activate`, `--dry-run` | Of the new key, as in `key create`. AES 256 by default |

```text
$ printf 'payments 2027' > info.txt
$ kmipkit key derive 91d2... --method hkdf --data info.txt --name payments-2027 --activate
c31e...  (Active)
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `key create` | `{"id", "activated"}`, or for a pair `{"private_key", "public_key", "activated"}` |
| `key export` | `{"id", "file", "bytes", "type", "format", "wrapped_with", "key_hex", "pem"}`: `type`, `format`, `wrapped_with` and `pem` from 1.6.0 on. `bytes` is the size of the file. `key_hex` is null without `--show` (before 1.6.0 it was not there), and so is `pem`, which needs `--key-format pem` too |
| `key byok` | `{"id", "cloud", "file", "bytes"}` |
| `key import` | `{"id", "activated", "type", "algorithm", "length"}`, the last three from 1.6.0 on |
| `key derive` | `{"id", "activated", "derived_from": [identifiers], "type"}` |
