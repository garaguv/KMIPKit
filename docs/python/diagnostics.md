# Diagnostics

How to find out why something does not work, in the order that usually
finds it soonest: the exception and its hint, the request checked and seen
before sending it, a trace of every exchange, the library's own logs, the
message as it arrived, and an answer that could not be read. The same tools in every language are described in
[diagnostics.md](../diagnostics.md); the first failures people meet, with
their messages, are in [troubleshooting](troubleshooting.md).

## The exception and its hint

Every `KmipError` says where it comes from, the server (`KMIP server: `)
or the library (`KMIPKit: `), what happened and, most of the time, what may
fix it ([exceptions](errors.md#what-a-kmiperror-says)). Read the hint
first: it names the setting or the method to look at, with its Python name.
`error.detail` has what is technical: OpenSSL's errors, what the operating
system said.

## Checking and previewing a request

`validate_request` makes every check `send` makes and sends nothing:
whether each field and value exists in the KMIP version of the connection,
whether the request can be written. `preview_request` gives the whole
message as text, with its Byte Strings and passwords hidden:

<!-- python-example: bindings/python/tests/guide.py#preview -->
```python
request = operations.CreateRequest(
    object_type=ObjectType.SYMMETRIC_KEY,
    attributes=Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .add_name("backups"),
)
client.validate_request(request)  # raises what send would, sends nothing
print(client.preview_request(request))
```

<!-- python-output: guide#preview -->
```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

What the version of the connection does not have is refused with
`is_not_in_version`, before anything is sent:

<!-- python-example: bindings/python/tests/guide.py#not-in-version -->
```python
by_name = operations.GetRequest(unique_identifier=Id.name("backups"))
try:
    client.validate_request(by_name)
except KmipError as refused:
    print(refused)
    print("nothing was sent:", refused.nothing_was_sent, refused.is_not_in_version)
```

<!-- python-output: guide#not-in-version -->
```text
KMIPKit: the request cannot be sent: a Name Reference does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client.version` says, agreed with the server when connecting; what the request uses belongs to another.
nothing was sent: True True
```

Both work without a server, over a transport that sends nothing
([requests](requests.md#without-a-server)), and `AsyncPool` has both as
coroutines.

## Tracing every exchange

`Options(trace=function)`, or `client.set_trace(function)` later, gives the
function (its type is `kmipkit.Trace`: `Callable[[Event], None]`) an `Event`
as each thing happens. The function decides where the events go. To the standard
`logging`, for example, with the messages at `DEBUG` and the rest at
`WARNING`:

<!-- python-example: bindings/python/tests/guide.py#logging -->
```python
logging.basicConfig(stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
log = logging.getLogger("kms")
log.setLevel(logging.DEBUG)

def trace(event: Event) -> None:
    # Messages and calls at DEBUG; reconnections, retries and failures
    # at WARNING. The text has no key material in it.
    if event.kind in (EventKind.REQUEST, EventKind.RESPONSE, EventKind.CALL):
        log.debug("%s", event.text)
    else:
        log.warning("%s", event.text)

traced = dataclasses.replace(options, trace=trace)
with Client(traced) as client, contextlib.suppress(ServerError):  # the trace tells it
    client.get("no-such-key")
```

<!-- python-output: guide#logging -->
```text
DEBUG kms kmip: request
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Get
    RequestPayload
      UniqueIdentifier: no-such-key

DEBUG kms kmip: response after 548.289us
ResponseMessage
  ResponseHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    TimeStamp: 2001-01-01T00:00:00+00:00
    BatchCount: 1
  BatchItem
    Operation: Get
    ResultStatus: OperationFailed
    ResultReason: ItemNotFound
    ResultMessage: no object no-such-key

WARNING kms kmip: failed: KMIP server: Get refused (Item Not Found): "no object no-such-key"
kmip: hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
DEBUG kms kmip: call Get took 1.608295ms: SERVER (Item Not Found)
```

| `event.kind` | When | Also in the event |
|---|---|---|
| `EventKind.REQUEST` | A message is about to be sent. | `message`: the message as text |
| `EventKind.RESPONSE` | A message arrived. | `message`; `elapsed_us`: how long the server took |
| `EventKind.RECONNECTING` | The connection is opened again. | `host`, `port` |
| `EventKind.RETRYING` | A request is sent again after the connection failed, or connecting is tried again (`connect_retry`). | `attempt`, `attempts`, `error` |
| `EventKind.FAILED` | A call failed. | `error`, `hint` |
| `EventKind.CALL` | A call ended, after its `FAILED` if it failed: what metrics are made of ([metrics and traces](telemetry.md)). From 1.2.0 on. | `operation`, `duration_us`, `error_kind`, `result_reason` (a text, `Item Not Found`; that of a `KmipError` is a number); `nothing_was_sent` (from 1.6.0 on), of a call that was cancelled, whether it is certain that nothing of it was sent |
| `EventKind.POOL_WAITED` | A call waited for a connection of a pool that had every one in use. From 1.2.0 on. | `duration_us` |

`event.text` is the event in one line, then the message if there is one:
what the examples above write.

- **What a trace never shows**: every Byte String and Big Integer (keys,
  plaintext, ciphertext, IVs, signatures) is shown by its size only, and a
  secret of a credential that is a text or a number (a password) as
  `(hidden)`. So is a vendor's text or number, which KMIP does not say what it
  is, from 1.6.0 on. Tags, enumeration values, numbers, dates,
  names and identifiers are shown; if those are sensitive for the program,
  filter the events.
- The function runs on the thread that made the call, or on the thread of
  an `AsyncPool` ([concurrency](concurrency.md#which-thread-runs-your-functions)).
  It should be quick: the request waits for it.
- An exception it raises does not reach the call, which goes on: it is logged
  at `ERROR` on `kmipkit`, as `a trace failed; the call goes on`, and Python
  reports it through `sys.unraisablehook` too (by default, printed to standard
  error).
- `set_trace(None)` stops tracing. A pool's clients have the pool's trace;
  `set_trace` on a lent client lasts until it is given back. `set_trace` of
  an `AsyncPool` holds for the requests sent from then on; those sent before
  may still call the old function until they are answered.

A trace is the program's, for one client, as events it can read field by
field. What the library does, for every client at once and as lines for a
person, is in its logs.

## The library's logs

The library can say what it does: connections opened and closed, pools,
profiles, listeners, each request and response in short, each message
without its secrets. The logs are off by default, and cost nothing then.

**Without touching the program**, `KMIPKIT_LOG` turns them on, to the
standard error, or to the file `KMIPKIT_LOG_FILE` names (appended to, and
readable by its owner only):

```bash
KMIPKIT_LOG=debug python my_program.py
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log python my_program.py
```

From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

**From the program**, `kmipkit.enable_logging(level)` gives the lines to
Python's `logging`, and the program's configuration of it decides where
they go:

<!-- python-example: bindings/python/tests/guide.py#library-logs -->
```python
import kmipkit

logging.basicConfig(stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
kmipkit.enable_logging(logging.INFO)  # or logging.DEBUG, kmipkit.TRACE

with Client(options) as client, contextlib.suppress(KmipServerError):
    client.get("no-such-key")

kmipkit.disable_logging()
```

<!-- python-output: guide#library-logs -->
```text
INFO kmipkit.client conn=36 call=- connected to localhost:35975 over TLS in TTLV, KMIP 2.1
ERROR kmipkit.client conn=36 call=3 call failed (server error, SERVER): KMIP server: Get refused (Item Not Found): "no object no-such-key"; hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
INFO kmipkit.client conn=36 call=- connection closed
```

| `KMIPKIT_LOG` | `enable_logging` | What it adds |
|---|---|---|
| `error` | `logging.ERROR` | Each call that failed: its message, where it comes from, its kind and its hint. |
| `warn` | `logging.WARNING` | What the library tolerated or adjusted: a request sent again, a connection opened again, an answer it read past. |
| `info` | `logging.INFO` | Connections opened and closed, pools, profiles, listeners. |
| `debug` | `logging.DEBUG` | Each request and response in short, the settings in force, the technical detail of each failure. |
| `trace` | `kmipkit.TRACE` (5) | Each message as text without its secrets, and the steps of TLS and of the transport. |

- `enable_logging` takes a level of `logging` or its name (`"debug"`,
  `"trace"`), `logging.DEBUG` if none is given. `disable_logging()` turns
  the logs off; `logging_level()` is the level in force, or `None`.
  `kmipkit.constants.LogLevel` has the numbers the native library gives the
  levels, which no function of the package takes.
- Each part of the library has its logger: `kmipkit.client`,
  `kmipkit.transport`, `kmipkit.pool`, `kmipkit.profiles`,
  `kmipkit.listener` and `kmipkit.ffi`, all under `kmipkit`, which has a
  `NullHandler`: in a program that does not configure `logging`, the lines
  go nowhere. `enable_logging` also sets the level of the logger `kmipkit`,
  so the lines pass when the program's other logs are at `WARNING`;
  `disable_logging` puts back the one it had.
- What the program sets wins over the environment. A value of
  `KMIPKIT_LOG` that is not a level leaves the logs off, and one line on
  the standard error says so. The environment is read once, when the
  native library is first used: not at all if `enable_logging` comes first.
- Every line starts with `conn=N call=M`: the connection and the call it is
  about, so that the lines of one request can be told from those of
  another in a pool.
- A line never carries a secret: keys, passwords, plaintext and ciphertext
  are left out, as in a trace. It does carry host names, names and
  identifiers of objects: the logs are for developing and diagnosing, and
  a program in production leaves them off or at `error`.
- The lines come on whatever thread is in the call. An exception a handler
  raises goes where `logging` sends it and does not reach the call. Do not
  use the library from a handler: the call it is about is still going on.
  Only `enable_logging` and `disable_logging` may be called there; the lines
  other threads are writing are then not waited for. Anywhere else, they
  return once no line is being written for what was set before, so do not
  call them holding a lock a handler needs. `AsyncPool.close` raises
  `RuntimeError` there: the line may be on the thread of the pool, for which
  it waits.
- The logs end on their own when the interpreter does; turning them on after
  that (a function of `atexit`, a daemon thread) does nothing.

The same in every language: [the library's logs](../diagnostics.md#the-librarys-logs).

## The raw message

Every response keeps the message it was read from, byte for byte:
`raw_ttlv`, `raw_json` or `raw_xml`, whichever the connection uses (and
`BatchResults` the same). Unlike a trace, this has everything in it, key
material included, and it is ordinary `bytes` of Python
([secrets](safety.md#secrets)). To read a message by eye:

```python
from kmipkit import Item
from kmipkit.constants import Encoding, KeyFormatType

got = client.get(key, key_format_type=KeyFormatType.RAW)
if got.raw_ttlv is not None:
    message = Item.decode(got.raw_ttlv, Encoding.TTLV)
    print(message.describe())                         # Byte Strings hidden
    print(message.encode(Encoding.XML).decode())      # everything, in KMIP's XML
```

A response the library refuses to read raises `InvalidResponse` and has no
response object: the trace has it, since each message is traced before it
is read, as long as it is KMIP in its encoding. JSON or XML that is not
KMIP (`the server's answer is not KMIP in JSON: ...`) gives no response event:
the error says where and what was found, and over TTLV the same request
may be read ([diagnostics](../diagnostics.md#the-raw-message)). `client.send_raw(request)` returns the payload of a response as an
item without reading it, for a server that answers what KMIP does not say:
every attribute is in it, whatever `unreadable_attributes` says.
`await pool.send_raw(request)` of an `AsyncPool` does the same without
blocking. An answer that cannot be read at all, the raw send included, is
seen with `keep_unread_answer` ([below](#an-answer-that-cannot-be-read)).

## An answer that cannot be read

The [shared page](../diagnostics.md#an-answer-that-cannot-be-read) says what is kept, what is not, and why it is off by default.

When the answer arrives whole but is not TTLV that can be read, or not KMIP
in JSON or XML, there is no response, no event of it in the trace, and
`send_raw` fails the same way: nobody sees what the server sent. Tell the
client to keep its start, on the connection (`Options`), on one call
(`Call`) or on a batch (`Batch`), with `keep_unread_answer`, the most bytes
to keep ([settings](settings.md#keeping-an-answer-that-cannot-be-read)).
The `InvalidResponse` then has them in `unread_answer`
([exceptions](errors.md#an-answer-that-cannot-be-read)):

<!-- python-example: bindings/python/tests/guide.py#unread-answer -->
```python
# While diagnosing: keep up to 64 bytes of an answer that cannot be read.
try:
    client.discover_versions(call=Call(keep_unread_answer=64))
except InvalidResponse as error:
    print(error.message)
    answer = error.unread_answer
    if answer is not None:  # it can hold secrets: not for a log
        print(answer)  # only the encoding and the sizes
        print(answer.text)
```

<!-- python-output: guide#unread-answer -->
```text
KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
UnreadAnswer(encoding=JSON, length=93, kept=64, data=<redacted>)
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"Tex
[truncated: 64 of 93 bytes kept]
```

`text` is the answer for a person, with a last line that says how much was
kept; TTLV is in hexadecimal there, and `data` is the bytes as they came.
It also applies to the agreement on the version when the client connects
with `negotiation=Negotiation.ONLY_REFUSALS`: the error of `Client(...)`
keeps it.

It is off by default, and only for diagnosing: the answer can hold a key, a
password or data. Nothing prints it unless the program does: the message,
the hint, the detail, `str` and `repr` of the error, the `repr` of the
`UnreadAnswer`, the trace and the logs do not have it. Do not log `data` or `text` where others
read, and turn the setting off again (`Call(keep_unread_answer=0)` turns
it off for one call on a connection that keeps it).

## The versions in use

```python
import kmipkit

print(kmipkit.__version__, kmipkit.library_version())  # the package, the native library
```

`kmipkit.abi_version()` is the binary interface of the native library
loaded (`2`), the number that must match the package's
([releases](../releases.md#the-abi-of-the-c-library)), and
`kmipkit.openssl_version()` (from 1.1.0 on) the OpenSSL it runs with
([OpenSSL](../releases.md#openssl-in-the-prebuilt-libraries)).
`kmipkit.__file__` is where the package was imported from, and
`kmipkit.library_path()` (from 1.3.0 on) the native library it loaded
([how the library is found](install.md#how-the-library-is-found)); only its
name when the system's loader found it, since it does not say where.

## Whether the FIPS module is in use

From 1.5.0 on, `kmipkit.fips_state()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module.

```python
import kmipkit

state = kmipkit.fips_state()
print("FIPS module in use:", state.in_use, state.openssl_version)
if state.provider_loaded:
    print(state.provider_name, state.provider_version)  # OpenSSL FIPS Provider 3.5.9
```

It gives a `FipsState`, whose `in_use` is both `fips_by_default` and `provider_loaded`.
It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
