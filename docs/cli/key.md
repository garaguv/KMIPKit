# The life of a key

How the objects of the server are found, shown, activated, revoked, rotated and destroyed.
To make one, or to take it out, see [its page](objects.md).

## `kmipkit key list`

The objects of the server (*Locate*), one line each: not only keys, but also
certificates, *Secret Data* and *Opaque Objects*. The type says which: look at it
before a script revokes or destroys what is listed. Each line has identifier, type,
algorithm and length, state, names. Filters: `--name NAME`, `--state NAME`
(`pre-active`, `active`, `deactivated`, `compromised`, `destroyed`...),
`--algorithm NAME`, `--group NAME` (not over KMIP 3.0); `--limit N` (default 100). If the server has
more than are shown, it says so on standard error; or that it may have more, if the
server gives the same page again and does not say how many there are. Identifiers
of more than 64 MiB in all are an error (from 1.6.0 on): no option changes that number, and
a lower `--limit` asks for fewer.

```text
$ kmipkit key list --state active --algorithm aes
3f6c...  Symmetric Key  AES 256  Active  payments
```

## `kmipkit key show ID`

The attributes of one key, as `key list` shows them; with `--json`, its usage and
its *Object Group* too (`null` over KMIP 3.0, which has none). Never its material.

## `kmipkit key activate ID`

Makes a key *Active*.

## `kmipkit key revoke ID`

Revokes a key. `--reason` is required: `compromise`, `superseded`,
`cessation`, `affiliation-changed`, `privilege-withdrawn` or
`unspecified` (any *Revocation Reason Code* of KMIP by its name).
`--message TEXT` adds a message. It asks first (below, [Safety](../cli.md#safety)), and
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

## `kmipkit key destroy ID`

Destroys a key. A server destroys no *Active* key: revoke it first. It asks
first.

> [!WARNING]
> **It cannot be undone**: what only that key opens is lost for ever, backups included.

## `kmipkit key rotate ID`

Replaces a key with a new one of the same kind: *Re-key*, or *Re-key Key
Pair* given the private key of a pair. The old key stays, to decrypt what it
encrypted. To rotate by a policy's recipe, see `kmipkit policy rotate`.

```text
$ kmipkit key rotate 3f6c...
3f6c... is replaced by 8b02...
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `key list` | `{"keys": [KEY, ...], "more": whether the server has more than these; also true when that is not known}`; a key whose attributes could not be read is `{"id", "error"}` |
| `key show` | `KEY`: `{"id", "type", "names": [...], "state", "algorithm", "length", "usage": [...], "group"}`, null where the server does not say |
| `key activate`, `key destroy` | `{"id", "state"}` |
| `key revoke` | `{"id", "revoked": true, "state"}`; `state` null if it could not be read |
| `key rotate` | `{"replaced", "id"}`, or for a pair `{"replaced", "private_key", "public_key"}` |
