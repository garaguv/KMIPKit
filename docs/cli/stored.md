# Secrets, opaque objects, split keys and backups

From 1.6.0 on. What a server keeps besides keys and certificates: passwords and seeds, files it does not look
into, and the parts of a split key; and any object whole, with its attributes, written to a file and put back.

They are objects as the others: [`kmipkit key list`](key.md) finds them, `key show`, `key revoke` and
`key destroy` are for them too, and [`kmipkit key export`](objects.md#kmipkit-key-export-id) gives their bytes.
What makes something has `--dry-run`, which shows the request and does not send it, `--attribute NAME=VALUE`,
[as many times as needed](attribute.md#how-an-attribute-is-written), and, but for the parts of a key,
`--name NAME`, its *Name*, and `--activate`: an object is made *Pre-Active*.

## `kmipkit secret create`

The server makes a secret by itself, of random bytes (*Create*, of a *Secret Data*): a seed, or a password that no
person chose. `--length BITS` is its length, 256 if it is not given. Its usage is *Derive Key*, unless
`--attribute` says another; the length may be said there too, but not in both.

```text
$ kmipkit secret create --name session-seed --length 512
6d20...
```

## `kmipkit secret import FILE`

Keeps in the server the password or the seed of a file, or of the standard input if it is `-` (*Register*).
`--type` says which it is: `password`, the default, or `seed`. It is kept byte for byte: a line end at the end of
the file is of the secret too, so write it without one. The secret is never an argument of the command, which
others could see in the list of processes.

```text
$ printf %s "$DB_PASSWORD" | kmipkit secret import - --name db-password --activate
b81f...  (Active)
```

[`kmipkit run`](run.md) then gives it to a program without a file.

## `kmipkit opaque import FILE`

Keeps any other file in the server, which does not look into it (*Register*, of an *Opaque Object*): a license, a
keystore, a configuration with secrets. `--type NUMBER` is its *Opaque Data Type*: KMIP defines none, and each
program chooses one from `0x80000000` on. The default is `0x80123456`; `0x80000001` is that of the
[policies](policy.md#kmipkit-policy-fetch-name) of KMIPKit. A server has a limit for the size of a
message, and it is not the place for large files: for those, [`kmipkit encrypt`](envelope.md).

```text
$ kmipkit opaque import license.dat --name license
e402...
```

## `kmipkit split-key create`

The server splits a key in parts, each an object of its own (*Create Split Key*): with as many as the threshold the
key is had again, and with fewer nothing is known of it. With `split-key create ID`, a key it has; without an
identifier, a new one, AES 256 unless `--algorithm` and `--length` say another.

| Option | |
|---|---|
| `--parts N` | In how many. Required |
| `--threshold N` | How many are enough, 2 at least. Required |
| `--method NAME` | The *Split Key Method*. By default `xor` if all the parts are needed, and `polynomial-sharing-gf-2-8` if not |
| `--algorithm`, `--length`, `--usage` | Of the key. Of one the server has, they are read from it |
| `--attribute`, `--dry-run` | As above. The attributes are of every part, so give no name: it is of one object |

```text
$ kmipkit split-key create 3f6c... --parts 3 --threshold 2
3a11...
3a12...
3a13...
```

The key that was split stays as it was. If the parts are to be the only way to it, export each for who will keep
it, join them once to see that they are right, and then [destroy the key](key.md) and the parts of the server.

## `kmipkit split-key join ID...`

The server makes a key of its parts, which stay (*Join Split Key*). Name as many as its threshold, or more.
`--type` is what they are of: `symmetric-key`, the default, `private-key` or `secret-data`. A server may ask for
the `--algorithm` and the `--length` of the key.

```text
$ kmipkit split-key join 3a11... 3a13... --name payments --activate
f09a...  (Active)
```

## `kmipkit object backup ID`

Writes an object whole, with all its attributes, to a new file that only its owner can read (*Export*).

| Option | |
|---|---|
| `--out FILE` | The new file. Required |
| `--wrapped-with ID` | The server wraps the key of the object with this other one, which whoever restores it needs |
| `--wrap-mode NAME` | How: as in [`key export`](objects.md#kmipkit-key-export-id). If the server says that it did it in another way, there is no file |
| `--as json\|xml\|ttlv` | The encoding of the file. `ttlv` if it is not given |

> [!WARNING]
> Without `--wrapped-with`, the key or the secret is in clear in the file. And keep the wrapping key somewhere
> else too: if it is lost with the server, no backup made with it can be opened.

```text
$ kmipkit object backup 3f6c... --wrapped-with 9c04... --out payments.backup
3f6c...: Symmetric Key written to payments.backup (only you can read it), wrapped with 9c04...
```

The file is a message of KMIP with the *Import* that puts the object back, so that other programs read it too;
[`kmipkit message show`](send.md) tells what is in it without its secrets. If the server gave an attribute that is
not as KMIP defines it, it is not in the file: it is told, and the exit status is 3. To take many objects to another
server, [`kmipkit transfer`](transfer.md) does it with a journal.

## `kmipkit object restore FILE`

Puts the object of a backup in a server, with its identifier and its attributes (*Import*).

| Option | |
|---|---|
| `--wrapped-with ID` | The wrapping key, when in this server it has another identifier than in the one of the backup |
| `--replace` | If the server has an object with that identifier, put this one in its place. Asks first |
| `--yes` | Do not ask |
| `--dry-run` | Show the request and do not send it |

Without `--replace`, whatever the file says, an object that is there is not touched: the server refuses. A key that is wrapped in the file,
the server unwraps with the other one before it keeps it. An attribute that the version of KMIP of the server does not
have is left out: it is told, and the exit status is 3.

> [!WARNING]
> `--replace` cannot be undone: the object that the server had with that identifier is lost, and with it what only
> that key could open, if it was another. Make a backup of it before.

```text
$ kmipkit object restore payments.backup
3f6c...: Symmetric Key restored from payments.backup
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `secret create`, `secret import`, `opaque import` | `{"id", "activated"}` |
| `split-key create` | `{"split": the key, or null if it is new, "parts": [identifiers], "threshold", "method"}` |
| `split-key join` | `{"id", "activated", "joined": [identifiers of the parts]}` |
| `object backup` | `{"id", "type", "file", "wrapped": true if the key is not in clear in the file, "attributes": how many, "left_out": [their names]}` |
| `object restore` | `{"id", "type", "was": its identifier in the file, "left_out": [the names of the attributes]}` |
