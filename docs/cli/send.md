# Any operation of KMIP, and the messages themselves

From 1.6.0 on. `kmipkit send` is the door to all of KMIP: what no other command does, or not with the
field you need, is written in a file and sent. `kmipkit message` reads and converts such files, and the
answers, without a server.

Look first in [the commands](../cli.md#the-commands): one of its own checks what you give it, says what it
did and needs no file.

## `kmipkit send FILE|-`

Sends what the file asks for, in JSON, XML or TTLV: its first byte says which. `-` is the standard
input. What the file has says how it is sent:

| The file is | What is sent |
|---|---|
| A *Request Payload*, with `--operation NAME` | That operation, with those fields |
| A *Batch Item* | The operation it says |
| A *Request Message* without *Request Header* | All its operations, in one message (a batch) |
| A *Request Message* with its *Request Header* | The message as it is: not even the user of the connection is added |

In the first three the connection writes the header, with its version of KMIP and its credentials.

| Option | |
|---|---|
| `--operation NAME\|NUMBER` | An operation of KMIP by its name, one of a vendor by its name (with `--vendor`), or any by its number: `0x80000001` |
| `--on-error stop\|continue\|undo` | What the server does with the rest of a batch when one fails. The default of KMIP is `stop` |
| `--asynchronous optional\|mandatory` | The server may answer later, or has to. The answer is then a correlation value: ask for the result with *Poll*, sent the same way |
| `--as json\|xml\|ttlv` | The encoding of what `--out` and `--show` write. Default: that of the file |
| `--out FILE` | Writes the answer whole to a new file that only its owner can read |
| `--show` | Prints it whole on the terminal; TTLV in hexadecimal |
| `--yes`, `--dry-run` | [Below](#what-asks) |

```text
$ cat payload.json
{"tag": "RequestPayload", "value": [
  {"tag": "UniqueIdentifier", "type": "TextString", "value": "3f6c..."},
  {"tag": "UsageLimitsCount", "type": "LongInteger", "value": 100}
]}
$ kmipkit send payload.json --operation Check
Check: Success
ResponsePayload
  UniqueIdentifier: 3f6c...
```

The answer of a *Get*, a *Decrypt* or an *Export* has a key or data: they are told as `(32 bytes, hidden)`
unless you ask for the whole answer with `--out` or `--show`. What these write of a *Request Payload* is the
*Response Payload*, and of the rest, the *Response Message*.

If the one operation asked for is refused, it is an error, as in any command. Of several, each says its
own result, and the exit status is 1 if one failed. It is 1 too, with the reason on standard error, if the answer is not one
of KMIP, has another number of results than operations were asked for, or a status that KMIP does not have.

**What names an object has another type in KMIP 3.0**: `Identifier` in the place of `TextString`, for the
*Unique Identifier* and the links. The file is sent with the types you write, and a server refuses the wrong
one (`kmipkit info` says the version of the connection).

The names are those of the [KMIP Profiles](../kmip.md) for JSON and XML: `UniqueIdentifier`,
`CryptographicAlgorithm`. To see how a request is written, look at one that works: `--trace` on any
command, or `--dry-run`.

### What asks

`send` asks before anything but what only reads, uses a key or makes a new object. So it asks for a
*Destroy*, an *Activate*, an *Add Attribute*, and for every operation of a vendor, since nobody here knows what it does. Without a terminal it
needs `--yes`. `--dry-run` shows the message, whatever it is, and does not send it: only the connection asks for the
versions of the server, unless `--kmip-version` says it.

> [!WARNING]
> **It sends what you write.** *Set Defaults*, *Set Constraints*, *Set Endpoint Role* and *Re-Provision* change
> the server or the connection for everybody who uses them, and *Re-Provision* may leave your own credential
> without use. Try it first with `--dry-run`.

A file that is no message at all is sent too, after a yes: it is for who tests what a server does with it.

## `kmipkit message show FILE|-`

A message, or any item of KMIP, as text for a person: from a file in JSON, XML or TTLV, without its
secrets and without a server. With `--vendor` it says what is of a vendor by its name.

```text
$ kmipkit message show answer.ttlv
ResponsePayload
  ObjectType: SymmetricKey
  UniqueIdentifier: 3f6c...
  ...
        KeyMaterial: (32 bytes, hidden)
```

## `kmipkit message convert FILE|-`

The same item in another encoding, `--as json`, `xml` or `ttlv`: to a new file that only its owner can read
(`--out FILE`), or to the terminal with `--show`, as it may have keys.

```bash
kmipkit message convert request.xml --as ttlv --out request.ttlv
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `send` | ``{"answers": [{"operation", "status", "reason", "message", "correlation_value": in hexadecimal, of an answer that comes later, "payload": the Response Payload in the JSON of KMIP, only with `--show`}], "hidden": false with `--show`, "file", "bytes": of `--out`}``; null where there is none |
| `message show` | `{"file", "encoding": "json"/"xml"/"ttlv", "text"}` |
| `message convert` | ``{"file", "out", "encoding", "bytes", "text": with `--show`}``; null where there is none |
