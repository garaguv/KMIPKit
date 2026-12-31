# The administration of a server

What a server is told of itself and of who uses it: what it requires of its objects, what it gives them, the tickets
of a session, its users, and the requests it answers later.

All of it from 1.6.0 on. Not every server has these operations, and some let only an administrator use them:
[`kmipkit info`](server.md#kmipkit-info) says which it has. KMIP 2.0 has no *Set Constraints*, *Get Constraints*, *Set
Defaults*, *Query Asynchronous Requests* nor *Process*; and users, groups and credentials are only of KMIP 3.0.

## `kmipkit constraints get`

The values that the server requires of the attributes of its objects (*Get Constraints*): a line for each, with the
types of object it is for. With `--out FILE`, also in a new file, in the JSON of KMIP, that `constraints set` takes.

```text
$ kmipkit constraints get --out constraints.json
Symmetric Key  Cryptographic Length: 256
written to constraints.json (only you can read it)
```

## `kmipkit constraints set FILE`

Replaces the constraints (*Set Constraints*) with the *Constraints* of a file, in JSON, XML or TTLV, or of the standard
input with `-`. With `--none` instead of a file, the server is left without any. The usual way is to keep those there
are with `constraints get --out`, change that file, and give it back.

```text
$ kmipkit constraints set constraints.json --yes
the constraints of the server are now:
Symmetric Key  Cryptographic Length: 256
```

> [!WARNING]
> **It changes the whole server, for everybody.** All the constraints there are go away and the new ones take their
> place; from then on the server may refuse what other programs ask for, which worked before. Keep first those there
> are (`constraints get --out before.json`): the same command with that file puts them back. It shows those it has now
> and those it would have, and asks; `--dry-run` sends nothing.

## `kmipkit defaults get`

The attributes that the server gives to a new object when who makes it does not say them. KMIP has no operation to ask
for them: they are in the answer to *Query*. A line for each, and `--out FILE` as in `constraints get`.

```text
$ kmipkit defaults get
Symmetric Key  Cryptographic Length: 192; Contact Information: security@example.com
```

## `kmipkit defaults set FILE`

Replaces the defaults (*Set Defaults*) with the *Defaults Information* of a file, or of the standard input with `-`; with
`--none`, the server is left without any.

```text
$ kmipkit defaults set --none --yes
the defaults of the server are now:
none
```

> [!WARNING]
> **It changes the whole server, for everybody.** The keys that other programs make from then on are made in another
> way: shorter, or with another use, if that is what the new defaults say, and nobody tells those programs. Keep first
> those there are (`defaults get --out before.json`). It shows both and asks; `--dry-run` sends nothing.

## `kmipkit session login`

Asks for a ticket (*Login*), with which you authenticate from then on in place of your password: it lasts for a time
(`--lease SECONDS`) or for a number of requests (`--requests N`), as the server allows. It goes to a new file that only
you can read (`--out FILE`), or to the terminal with `--show`. One of the two is needed.

```text
$ kmipkit session login --username ana --lease 3600 --out ticket.json
a ticket (Login) in ticket.json (only you can read it): kmipkit --credential-file ticket.json
$ kmipkit key list --credential-file ticket.json
```

The file is a *Credential* of KMIP in JSON, which [`--credential-file`](../cli.md#the-connection) takes. Who has it is you
until it ends: end it with `session logout` when you are done.

## `kmipkit session delegate`

Asks for a ticket to give to somebody else (*Delegated Login*), who can do with it only what you say.

| Option | |
|---|---|
| `--operations LIST` | The operations of KMIP it is good for, separated by commas: `get,"get attributes"`. Required |
| `--objects LIST` | Only on these objects: their identifiers, separated by commas |
| `--group NAME` | Only on the objects of this group; in KMIP 3.0, by its identifier |
| `--lease SECONDS`, `--requests N` | How long it lasts, and for how many requests |
| `--out FILE`, `--show` | As in `session login` |

```text
$ kmipkit session delegate --operations get --objects 3f6c... --requests 1 --out for-ana.json
a ticket (Login) in for-ana.json (only you can read it): kmipkit --credential-file for-ana.json
```

> [!WARNING]
> **Who has the file has those rights**, whoever it is, until it ends. Without `--objects` and `--group` it is good for
> any object that you can use. Several rights in one ticket, or *Usage Limits*, go with
> [`kmipkit send`](send.md).

## `kmipkit session logout FILE`

Ends the ticket of a file (*Logout*): it is good for nothing more. The file is left where it is. With `-` it is read from
the standard input.

```text
$ kmipkit session logout ticket.json
ticket.json: its ticket is good for nothing more
```

## `kmipkit credential create FILE`

Keeps in the server what a user will authenticate with (*Create Credential*), and gives its identifier, for
`user create`. What the file has is said by `--type`: `password`, a text, without the end of its line; `certificate`, in PEM
or DER. Without `--type` it is a credential object of KMIP (*Device Credential*, *One Time Password Credential*, *Hashed
Password Credential*...) in JSON, XML or TTLV. `-` is the standard input. `--name NAME` and `--attribute NAME=VALUE`, several
times, are the attributes it is made with.

```text
$ kmipkit credential create ana.password --type password --name ana-password --yes
7b21c0...
```

> [!WARNING]
> **It is a way into the server**: who knows that password, or has the key of that certificate, is the user it is given
> to. It asks first. The password is never on the command line, where every user of the machine sees it.

## `kmipkit user create`

Makes a user (*Create User*): `--name NAME`, `--credential ID` with what it authenticates, `--group ID` it is in, and
`--attribute NAME=VALUE` for any other.

```text
$ kmipkit user create --name ana --credential 7b21c0... --yes
c93d11...
```

> [!WARNING]
> **From then on somebody else can use the server**, with the rights that the server gives to a new user, or to that
> group. Look at which they are before. It asks first; `--dry-run` sends nothing.

## `kmipkit group create`

Makes a group of users (*Create Group*): `--name NAME` and `--attribute NAME=VALUE`.

```text
$ kmipkit group create --name operators --yes
51a0fe...
```

> [!WARNING]
> **It is of the whole server**: what the server lets a group do holds for all who are put in it. It asks first.

## `kmipkit async list`

The requests that the server has not finished (*Query Asynchronous Requests*): those that a client let it answer later, as
[`kmipkit send --asynchronous`](send.md) does. Each line has its correlation value, the operation, how far it is and when
it was asked for. `--operations LIST` gives only those of some operations; `--ids`, only the correlation values, for a command
that takes `-`.

```text
$ kmipkit async list
01ff  Decrypt  Submitted  2027-01-15T08:00:00+00:00
```

## `kmipkit async poll VALUE`

Asks for the result of one, by its correlation value (*Poll*). While there is none the exit status is 3; when there is, it is
told without its secrets, and `--out FILE` writes it whole to a new file that only you can read, or `--show` prints it: the
*Response Payload* of the operation that was asked for, in the JSON of KMIP. A server may give a result only once: ask for it with
`--out` if you need what is secret in it. With `--wait SECONDS` it asks again until there is one, or that time ends.

```bash
kmipkit async poll 01ff --wait 60 --out answer.json
```

If the operation failed, it is the error of `async poll`.

## `kmipkit async cancel VALUE`

Asks the server not to go on with one (*Cancel*), and says what came of it: `Canceled`; or `Completed`, `Unable to Cancel`,
`Failed` or `Unavailable`, with the exit status 3. With `-`, those of the standard input:

```text
$ kmipkit async list --ids | kmipkit async cancel -
01ff: Canceled
```

## `kmipkit async process VALUE`

Asks the server to do one now (*Process*), so that the next `async poll` has its result and does not say that it is not
finished.

```text
$ kmipkit async process 01ff
01ff: async poll has its result
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `constraints get` | `{"constraints": [RULE, ...], "file": that of --out, or null}` |
| `constraints set` | `{"constraints": [RULE, ...]}`: those the server has now |
| `defaults get`, `defaults set` | The same, with `defaults` in place of `constraints` |
| `RULE` | `{"object_types": [...]: none is any, "groups": [...], "attributes": [{"name", "value"}]}` |
| `session login`, `session delegate` | `{"ticket_type", "file", "credential": the *Credential* in the JSON of KMIP, only with --show, or null}` |
| `session logout` | `{"file", "logged_out": true}` |
| `credential create`, `user create`, `group create` | `{"id"}` |
| `async list` | `{"requests": [{"id": its correlation value, "operation", "stage", "submitted"}]}`; with `--ids`, `{"ids": [...]}` |
| `async poll` | `{"id", "pending": bool, "payload": the *Response Payload* in the JSON of KMIP, only with --show, or null, "hidden": false with --show, "file"}` |
| `async cancel` | `{"id", "canceled": bool, "result": what the server says}` |
| `async process` | `{"id", "processed": true}` |
