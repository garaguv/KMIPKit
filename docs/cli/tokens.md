# Tokens and fingerprints

From 1.6.0 on. Two things that programs ask of their keys and that are not operations of KMIP: JSON Web Tokens
signed by a key that stays in the server ([the guide](../jwt.md)), and the fingerprints that find a row by an
encrypted value ([the guide](../blind-index.md)).

## `kmipkit jwt sign ID FILE|-`

Signs the claims of a file, a JSON object, with the private key `ID`, and gives the whole token. The header is
made here: `alg` as the key says, `kid` as `jwt jwks` publishes it, and `typ`. The signature is checked with the
public key before the token is given. For a token of a script or of an administrator, or to try a receiver; a
program signs its own with the library.

| Option | |
|---|---|
| `--out FILE` | The new file of the token, which only you can read |
| `--show` | Prints it on the terminal, instead of `--out` |
| `--algorithm NAME` | For an RSA key, `RS256` (default), `RS384`, `RS512`, `PS256`, `PS384` or `PS512`; for Ed25519 and Ed448, `EdDSA` (default) or the name of the curve. [Which one](../jwt.md#which-algorithm) |
| `--public-key ID` | The public key of the pair, if the server does not say it of the private one |
| `--jws` | Signs the file as it is, whatever it has, as a JWS without `typ`. Without it, what is not a JSON object is refused |

```text
$ echo '{"sub":"backup","aud":"reports","exp":1798761600}' > claims.json
$ kmipkit jwt sign 3f6c... claims.json --out token.jwt
3f6c...: a token of ES256 in token.jwt (only you can read it)
```

> [!WARNING]
> **Who has the token can use it** until its `exp`, and nothing takes it back. Give it a short one. The claims are
> signed as they are, and are not checked: of a token without `exp`, which never ends, a line on standard error
> says so.

## `kmipkit jwt jwks ID...`

The JWK Set of the public keys `ID...`: what a program answers at `/.well-known/jwks.json`, so that others verify
its tokens. It has public keys only: a private or a symmetric key is refused. While a key is being changed, give
[the old one and the new one](../jwt.md#changing-the-key). `--algorithm` is that of `jwt sign`, and is asked of every
key: for keys of different kinds, leave it out.

```text
$ kmipkit jwt jwks 8b02... > jwks.json
$ cat jwks.json
{"keys":[{"crv":"P-256","kty":"EC","x":"DBox7qlpE4TL6hJ0BTBRC1v3fjeyw-lUiUr3X3OWUA8","y":"fXxH117APGrqQppVqf0nUIphte9ZHdhJS-2o4uQQtZU","alg":"ES256","use":"sig","kid":"rzbalZsLo3v-2_cM7mFLPYHLHLqDHE2Z_D9jxomD6l4"}]}
```

## `kmipkit blind-index create-key ID`

Makes the key of the fingerprints, 32 random bytes, and writes it to `--out FILE` (required, a new file) sealed by
the key `ID` of the server: only the server can open it. The library opens it as it is, in any language.

| Option, one of the two | |
|---|---|
| `--context TEXT` | The column the key is for, as the program names it: `customers.iban`. The key [opens for no other](../blind-index.md#of-one-column-or-of-any) |
| `--any-column` | A key that opens for any column: for one that several share, or that a program older than 1.6.0 reads |

```text
$ kmipkit blind-index create-key 3f6c... --context customers.iban --out index.key
index.key: the key of the fingerprints, sealed with 3f6c... (only you can read it)
```

> [!WARNING]
> **Make it once, and do not lose it.** With another key, or without it, no row is found until every fingerprint
> is [computed again](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key). When the key of the
> server is rotated, move it with [`kmipkit rewrap`](envelope.md#kmipkit-rewrap-file).

## `kmipkit blind-index fingerprint KEY-FILE FILE|-`

The fingerprint of each line of a file, with the key that `create-key` made: to look for a row by hand, or to
fill a column. The values are never an argument, where other users of the machine would see them.

| Option | |
|---|---|
| `--key-id ID` | The key of the server that sealed `KEY-FILE`. One that another key sealed is refused |
| `--any-key` | In place of `--key-id`: opens it with whatever key the file names, which is chosen by who can write the file ([as in `decrypt`](envelope.md#kmipkit-decrypt-file)) |
| `--context TEXT` | The column, as the program names it: `customers.iban`. Required. **With another, a key of any column finds nothing, and there is no error**; a key of one column does not open |
| `--whole` | The file is one value, with its line ends, and not one in each line |

The end of a line is not of the value. The rest is, and equal values have to be
[the same bytes](../blind-index.md#values-that-must-match-must-be-the-same-bytes): no space more, and the capitals
that the program uses.

```text
$ kmipkit blind-index fingerprint index.key values.txt --key-id 3f6c... --context customers.iban
0246b35e0c9314705c01c99f6af1f50306630ee3dff2a0cf900c8f0cb45b8c10
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `jwt sign` | ``{"id", "algorithm", "kid", "file", "token": only with `--show`}``; null where there is none |
| `jwt jwks` | The JWK Set itself, `{"keys": [...]}`, with `--json` or without |
| `blind-index create-key` | ``{"key": the key of the server, "context": the column, or null with `--any-column`, "file", "bytes"}`` |
| `blind-index fingerprint` | `{"context", "fingerprints": [one for each value, in order]}` |
