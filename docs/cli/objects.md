# The keys themselves: made, exported, imported

The objects of the server, made, written to a file and read from one. Their life after that
is in [its page](key.md).

## `kmipkit key create`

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

## `kmipkit key export ID`

Writes the key's material, as the server gives it (raw bytes for a
symmetric key), to a new file that only its owner can read: `--out FILE`.
It does not overwrite a file. To the terminal, in hexadecimal, only with
`--show`. The server must let the key leave it.

```text
$ kmipkit key export 3f6c... --out payments.key
3f6c...: 32 bytes written to payments.key (only you can read it)
```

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

Registers a symmetric key from a file of its raw bytes: `--algorithm`
(AES by default), `--name`, `--usage` (default `encrypt,decrypt`),
`--activate`. Its length is that of the file.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `key create` | `{"id", "activated"}`, or for a pair `{"private_key", "public_key", "activated"}` |
| `key export` | `{"id", "file", "bytes"}`, and `"key_hex"` with `--show` |
| `key byok` | `{"id", "cloud", "file", "bytes"}` |
| `key import` | `{"id", "activated"}` |
