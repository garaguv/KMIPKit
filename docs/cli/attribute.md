# The attributes of an object

From 1.6.0 on. An object of the server has attributes: its *Name*, its *State*, its dates, what it may be used
for, and those that a vendor or you add. These commands read and change them one by one; to see the usual ones
of a key in a line, [`kmipkit key show`](key.md#kmipkit-key-show-id).

An `ID` may be `-`: the command is then done for each identifier of the standard input, one in each line, as
`kmipkit key list --ids` gives them. What changes something has `--dry-run`, which shows the request and does
not send it. Many attributes only the server sets, such as *State* or *Digest*: it refuses the others that
try.

## How an attribute is written

| | |
|---|---|
| `NAME=VALUE` | One of KMIP by its name, without minding case, spaces or hyphens: `name=payments`, `"activation date=2027-01-31"`, `cryptographic-usage-mask=encrypt,decrypt`, `rotate-interval=86400` |
| `LINK=ID` | A link to another object, by the kind of it: `"replacement object link=8b02..."` |
| `VENDOR:NAME=VALUE` | One of a vendor, or of yours: `example:tier=gold`. Its value is a text |
| `@FILE` | The attribute as an item of KMIP in JSON, XML or TTLV: for one with several fields, or for one of a vendor whose value is not a text |

A date is `2027-01-31` (its first moment, in UTC), `2027-01-31T12:00:00Z`; bytes are `0x` and
hexadecimal; and the values of an enumeration or of a mask, their names in KMIP.

```text
$ cat limits.json
{"tag": "UsageLimits", "value": [
  {"tag": "UsageLimitsTotal", "type": "LongInteger", "value": 1000},
  {"tag": "UsageLimitsCount", "type": "LongInteger", "value": 1000},
  {"tag": "UsageLimitsUnit", "type": "Enumeration", "value": "Byte"}
]}
$ kmipkit attribute set 3f6c... @limits.json
3f6c...  Usage Limits: {"Usage Limits Count":1000,"Usage Limits Total":1000,"Usage Limits Unit":"Byte"}
```

Each of these commands takes one attribute, so that none is done by halves. The `--attribute` of the commands that
make an object is written in the same way, and there the file may have several (an *Attributes*).

## `kmipkit attribute list ID`

The names of the attributes an object has, without their values (*Get Attribute List*).

```text
$ kmipkit attribute list 3f6c...
3f6c...  Object Type, State, Cryptographic Algorithm, Cryptographic Length, Name, example:tier
```

## `kmipkit attribute get ID NAME...`

The attributes with their values (*Get Attributes*): those named, or all if none is. Each is a line, and one
that has several values, several lines. What the object does not have is not there, and that is no error.

```text
$ kmipkit attribute get 3f6c... state name example:tier
3f6c...  State: Active
3f6c...  Name: payments
3f6c...  example:tier: gold
```

An attribute that is not as KMIP defines it does not hide the others: it is shown at the end, and marked so.

## `kmipkit attribute add ID NAME=VALUE`

Gives an object an attribute that it does not have, or one more value of one that can have several, such as
*Name* (*Add Attribute*). It changes none of the values there are.

```text
$ kmipkit attribute add 3f6c... name=payments-2027
3f6c...  Name: payments-2027
```

## `kmipkit attribute set ID NAME=VALUE`

Gives an attribute this value, whether it had one or not (*Set Attribute*). If it has several, a server
refuses it: say which with `attribute modify`.

```text
$ kmipkit attribute set 3f6c... example:tier=gold
3f6c...  example:tier: gold
```

## `kmipkit attribute modify ID NAME=VALUE`

Changes the value of an attribute that the object already has (*Modify Attribute*). If it has several,
`--current NAME=VALUE` says which.

```text
$ kmipkit attribute modify 3f6c... name=payments-2028 --current name=payments-2027
3f6c...  Name: payments-2028
```

## `kmipkit attribute delete ID NAME`

Removes an attribute, with all its values (*Delete Attribute*). With `NAME=VALUE` in the place of `NAME`, only
that value. It asks first (`--yes` does not), and `--dry-run` shows the request and does not send it.

> [!WARNING]
> What it takes away cannot be read again, and without a value it takes all those of the attribute. Look at them
> before, with `attribute get`.

```text
$ kmipkit attribute delete 3f6c... name=payments-2028 --yes
3f6c...  Name: payments-2028 deleted
$ kmipkit attribute delete 3f6c... example:tier --yes
3f6c...  example:tier: deleted
```

## `kmipkit attribute adjust ID NAME`

Adds to a number in the server, without reading it first, so that two who do it at once both count (*Adjust
Attribute*). `--by N` says how much, 1 without it; a negative number takes away. `--negate` changes the sign
of a number, or true for false. A date is moved by seconds. `--as TYPE` says what `--by` is when the name of the
attribute does not, as in one of a vendor, which otherwise takes an Integer, or a Long Integer if it does not fit:
`integer`, `long-integer`, `big-integer`, `interval`, `date-time` or `date-time-extended`, which counts microseconds.

```text
$ kmipkit attribute adjust 3f6c... "rotate interval" --by 86400
3f6c...  Rotate Interval: 86400 more
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)). The value of an attribute is a
number, a text, true or false, a date as `2027-01-31T12:00:00+00:00`, the name of a value of an enumeration, a
list with those of a mask, bytes in hexadecimal; and of one with several fields, an object with them by their
names.

| Command | Shape |
|---|---|
| `attribute list` | `{"id", "attributes": [their names]}` |
| `attribute get` | `{"id", "attributes": [{"name", "value"}, ...], "unreadable": [{"name", "value"}, ...]}`; the second, those that are not as KMIP defines them |
| `attribute add`, `attribute set`, `attribute modify` | `{"id", "name", "value"}`, of the attribute that was given |
| `attribute delete` | `{"id", "name", "value"}`; `value` null if all of them were deleted |
| `attribute adjust` | `{"id", "name", "by", "negated"}`; `by` null with `--negate`, and a text if it needs more than 64 bits |
