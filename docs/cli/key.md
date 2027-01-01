# The life of a key

How the objects of the server are found, shown, activated, checked, leased, archived, revoked, rotated
and destroyed. To make one, or to take it out, see [its page](objects.md); to read or change one of its
attributes, [that of the attributes](attribute.md).

From 1.6.0 on: `key retire`, `obliterate`, `archive`, `recover`, `check`, `lease` and `allocate`;
`--compromised-at` of `key revoke`; and `--type`, `--since`, `--until`, `--archived`, `--attribute`,
`--offset` and `--ids` of `key list`.

## `kmipkit key list`

The objects of the server (*Locate*), one line each: not only keys, but also
certificates, *Secret Data* and *Opaque Objects*. The type says which: look at it
before a script revokes or destroys what is listed. Each line has identifier, type,
algorithm and length, state, names. If the server has more than are shown, it says so on standard
error; or that it may have more, if the server gives the same page again and does not say how many
there are. Identifiers of more than 64 MiB in all are an error: no option changes that number, and a lower
`--limit` asks for fewer.

| Option | |
|---|---|
| `--name NAME`, `--algorithm NAME` | Only those with it |
| `--state NAME` | `pre-active`, `active`, `deactivated`, `compromised`, `destroyed`... |
| `--group NAME` | Only those of this *Object Group*, which KMIP 3.0 does not have |
| `--type NAME` | `symmetric-key`, `private-key`, `public-key`, `certificate`, `secret-data`, `opaque-object`... |
| `--since DATE`, `--until DATE` | Those made between the two (*Initial Date*), both included: `2027-01-31`, `2027-01-31T12:00:00Z` or `now`. A day alone is its first moment, in UTC |
| `--attribute NAME=VALUE` | Only those with this attribute, [written as in `attribute add`](attribute.md#how-an-attribute-is-written); several times for several |
| `--archived` | Only the archived ones, which are not listed without it |
| `--limit N`, `--offset N` | At most N (default 100), and without the first N |
| `--ids` | Only the identifiers, one in each line, without asking for the attributes of each. If one is not a line of text (it is empty, or has a line break, a tab or another control character) it is an error: `--json` gives them all |

What is given is asked of the server, all at once: an object is listed if it has all of it.

```text
$ kmipkit key list --state active --algorithm aes
3f6c...  Symmetric Key  AES 256  Active  payments
```

`--ids` is for another command, which takes `-` in the place of an identifier and does what it does for
each. This activates all that were made since a day and are not active yet:

```bash
kmipkit key list --state pre-active --since 2027-01-31 --ids | kmipkit key activate -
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
`--message TEXT` adds a message; with a compromise, `--compromised-at DATE` says when it happened
(*Compromise Occurrence Date*), if it is known. It asks first (below, [Safety](../cli.md#safety)), and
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

Replaces an *Active* key with a new one of the same kind, which takes its name: *Re-key*, or *Re-key Key
Pair* given the private key of a pair. The old key stays, to decrypt what it
encrypted. From 2.0.0 on it does what
[rotating a key in one call](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call) says: a key that is not
*Active*, or that was replaced already, is refused before anything changes, and the new one is left *Active*. What is
not as it should be once it is made is in lines that begin with `problem:`. The exit status is then 1 if the new key is
not *Active*, or is not known to be (of a pair, either of the two), has not the name, is not as the old one or has dates that have passed: **there is a new key all the same**,
so look at it, and do not rotate again. It is 0 if only something else could not be read. In a scheduled task give the
identifier of the key that is in use, which changes each time: the one of a replaced key is refused. To rotate by a
policy's recipe, see `kmipkit policy rotate`.

```text
$ kmipkit key rotate 3f6c...
3f6c... is replaced by 8b02...
```

## `kmipkit key retire ID`

Takes a key out of use whatever its state is: if it is *Active* it is revoked, as
[`key revoke`](#kmipkit-key-revoke-id) does (with its `--reason`, which is required, and `--message`), and
then it is destroyed. If something fails, what was done before stays done.

> [!WARNING]
> **It cannot be undone**: it destroys the key, and what only that key opens is lost for ever, backups
> included. It asks first; `--dry-run` shows the first of its requests that changes something, and sends
> none.

```text
$ kmipkit key retire 3f6c... --reason cessation --yes
3f6c...: retired, now Destroyed
```

## `kmipkit key obliterate ID`

Removes an object and all that the server knows of it (*Obliterate*, only in KMIP 3.0). A destroyed key
leaves its attributes, so that it is known that there was one; an obliterated one leaves nothing, and its
identifier is free again.

> [!WARNING]
> **It cannot be undone, and nothing says that it was there**: not its name, nor when it was destroyed. If
> you have to account for your keys, `key destroy` is what you want. It asks first.

```text
$ kmipkit key obliterate 3f6c... --yes
3f6c...: obliterated
```

## `kmipkit key archive ID`

Tells the server that, for you, it may archive the object (*Archive*). When it does, and where, is for the
server to say: so the answer is not that it is archived. `key list --archived` lists those that are.

```text
$ kmipkit key archive 3f6c...
3f6c...: the server may archive it
```

## `kmipkit key recover ID`

Brings an archived object back (*Recover*), so that it can be used again. It may take the server long: if it
is more than `--exchange-timeout`, ask for it with [`kmipkit send`](send.md) and `--asynchronous`.

```text
$ kmipkit key recover 3f6c...
3f6c...: recovered
```

## `kmipkit key check ID`

Asks the server whether you may use a key so, without using it (*Check*): `--usage LIST` for what
(`encrypt`, `decrypt`, `sign`, `verify`, `wrap`, `unwrap`), `--count N` for how many units of its *Usage
Limits*, `--lease SECONDS` for how long. One of them, at least. If you may not, the exit status is 3 and it
says what is denied.

```text
$ kmipkit key check 3f6c... --usage encrypt,sign --count 1000
3f6c...: not allowed: Sign, Encrypt
```

What is denied is as the server says it: it may give back all the uses asked for, and not only the one that is
not allowed.

## `kmipkit key lease ID`

Obtains a lease (*Obtain Lease*): for how long you may use the copy of a key that you have, before you ask
again. It also says when the object last changed: if that is later than when you read its attributes, read
them again.

```text
$ kmipkit key lease 3f6c...
3f6c...: yours for 3600 seconds; last changed 2027-01-15T08:00:00+00:00
```

## `kmipkit key allocate ID`

Takes `--count N` units of the *Usage Limits* of a key for you (*Get Usage Allocation*), to protect data with
your copy of it. The unit is that of its limits: bytes, blocks, objects or operations. The server counts them
as used, whether you use them or not. To know first whether there are as many, `key check --count N`.

> [!WARNING]
> **The units do not come back**: KMIP has no operation to return them, and when none is left the key protects
> nothing more. It asks first; `--dry-run` shows the request and takes none.

```text
$ kmipkit key allocate 3f6c... --count 1000
This takes 1000 units of the Usage Limits of the key 3f6c...  Symmetric Key  AES 256  Active  payments
They do not come back, used or not.
Type yes to go on: yes
3f6c...: 1000 allocated
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `key list` | `{"keys": [KEY, ...], "more": whether the server has more than these; also true when that is not known}`, with `--ids` `{"ids": [...], "more"}`; a key whose attributes could not be read is `{"id", "error"}` |
| `key show` | `KEY`: `{"id", "type", "names": [...], "state", "algorithm", "length", "usage": [...], "group"}`, null where the server does not say |
| `key activate`, `key destroy` | `{"id", "state"}` |
| `key revoke` | `{"id", "revoked": true, "state"}`; `state` null if it could not be read |
| `key rotate` | `{"replaced", "id", "problems": [...]}`, or for a pair `{"replaced", "private_key", "public_key", "problems"}` |
| `key retire` | `{"id", "retired": true, "state"}`; `state` null if it could not be read |
| `key obliterate` | `{"id", "obliterated": true}` |
| `key archive` | `{"id", "may_archive": true}` |
| `key recover` | `{"id", "recovered": true}` |
| `key check` | `{"id", "allowed", "denied_usage": [...], "denied_count", "denied_lease_seconds"}`; null, and an empty list, for what is not denied |
| `key lease` | `{"id", "lease_seconds": 0 is without a limit, "last_change"}` |
| `key allocate` | `{"id", "allocated"}` |
