# Safety: closing, native code, values and secrets

What a reviewer asks of a Python package that calls native code: when its
objects end, what crosses into C and how it is checked, and where secrets
go. The same questions for the library itself are answered in
[secrets.md](../secrets.md) and the [C guide](../c-abi.md).

| To know | Read |
|---|---|
| When connections end, and what closing waits for | [Closing](#closing) |
| What runs in native code, and what can crash the process | [Native code](#native-code) |
| What is refused before it crosses to C | [Values](#values) |
| What a server can make the library do | [What a faulty or malicious server can do](#what-a-faulty-or-malicious-server-can-do) |
| What is erased, what `repr` shows, what a log or traceback can show | [Secrets](#secrets) |

## Closing

`Client`, `Pool`, `AsyncPool`, `AsyncClient`, `Listener`, `Incoming` and `Connection`
hold a native object: a connection, its TLS state, a thread. So do an `Envelope` and a
`BlindIndex`: the keys they keep, which `close()` erases. Each is a context
manager and has `close()`:

```python
from kmipkit import Client, Pool

with Client(options) as client:       # closed at the end of the block, whatever happens
    client.discover_versions()

pool = Pool(options, 4)
try:
    ...
finally:
    pool.close()                      # the same, by hand
```

- `close()` stops new calls at once (they raise `ValueError: the client is
  closed`), waits for the calls in progress on other threads, and frees the
  native object. Closing again does nothing; `closed` says whether it is
  closed, on a `Client` and, from 1.3.0 on, on a `Pool`, an `AsyncPool`, a
  `Listener`, a `Connection` and an `Envelope`; a `BlindIndex` has no `closed`.
- A `Listener` first interrupts an `accept` that waits, in any thread
  (that `accept` raises `ListenerClosed` within a few milliseconds), so
  closing it does not wait for a server to connect
  ([stopping](server-requests.md#more-than-one-server-and-stopping)). A
  `Connection` ends the `serve` in progress the same way: it raises
  `ConnectionFailure`, once the handler's method that is running returns.
- A `Pool` closes the clients it lent (each after the call it is in) before
  itself. An `AsyncPool` closes those it lent, and waits for every request in flight
  ([concurrency](concurrency.md#asyncio-the-asynchronous-pool)). An `AsyncClient`
  waits for nothing: its requests in flight end, and then its connection goes back.
- An object nobody closed is closed when the garbage collector takes it,
  by a `weakref.finalize`, and at the exit of the interpreter. That
  finalizer waits at most a second for a call in progress (a daemon thread
  may still be in one at exit); after that the native object is left to
  the end of the process rather than freed under the call. Closing
  explicitly is what guarantees that a connection ends when the program
  says. An `AsyncPool` is kept alive by its requests in flight and is
  freed on a thread of its own
  ([an `AsyncPool` nobody closed](concurrency.md#an-asyncpool-nobody-closed)).
- The native object is freed once, however many threads close it at the
  same time, and each `close()` returns when it is done. A closed object
  no longer keeps the trace, the hook or the transport it was given.
- A function the library is calling (a trace, a request hook, a
  transport, a handler) cannot close the object that is calling it, nor the
  `Pool` that lent it: `RuntimeError`. A handler can close its `Connection`,
  which ends when the handler's method returns. The `close` of a transport may call
  its client's: it does nothing more.
- Items, `Attributes` and responses hold no connection: they are freed by
  the garbage collector like any object, with nothing to close.

## Native code

Every call goes through `ctypes` to the C interface of the library
(`kmipkit_c`), declared function by function from a table generated with
the C header ([internals](internals.md)). The library is Rust: a panic
inside it is caught at the C boundary, not a crash. A call that returns
a status raises `InternalError`; the few that return a value without a
status (the count of idle connections, reading a field) give the empty
value (0, `None`, no bytes) instead, and a request the asynchronous pool
lost raises `InternalError` from its awaitable. A panic is a defect of
the library: report it. What can still end the process is what ends any process with
native code: a library that is not the one the package was generated for
(refused when it is loaded, if its ABI is another or a function is
missing; not detected if a
signature changed with the same name: the version numbers of the package
and the library are meant to move together), and a defect in the package
or the library.

What holds a native object cannot be pickled, since a copy would be an
address that means nothing once the original is gone or in another
process: an `Item`, an `Attributes`, a response that holds one, `Client`,
`Pool` and the others refuse with `TypeError`. `copy.copy` copies an `Item`,
but not a `Client` nor what is closed as one. To
move an item between processes, send `item.encode(Encoding.TTLV)` and
`Item.decode` it there. Exceptions pickle correctly.

## Values

Every value is checked in Python, before it crosses into C, against the C
type of the field it goes to; what does not fit is a `TypeError` or a
`ValueError` naming the field, never a number silently cut short or a text
silently cut at a zero byte (`Recorder` is [the transport that sends nothing](requests.md#without-a-server)):

<!-- python-example: bindings/python/tests/guide.py#values -->
```python
client = Client.over(Recorder(), Version.V2_1)
mistakes: list[Callable[[], object]] = [
    lambda: Client(Options(host="kms.example.com", port=70000)),
    lambda: Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 2**40),
    lambda: Item.boolean(Tag.SENSITIVE, "no"),  # type: ignore[arg-type]
    lambda: Item.bytes(Tag.KEY_MATERIAL, 32),  # type: ignore[arg-type]
    lambda: Attributes().add_text(Tag.OBJECT_GROUP, "a\0b"),
    lambda: client.get(unique_identifier=7),  # type: ignore[arg-type]
]
for mistake in mistakes:
    try:
        mistake()
    except (TypeError, ValueError) as error:
        print(f"{type(error).__name__}: {error}")
client.close()
```

<!-- python-output: guide#values -->
```text
ValueError: Options.port must be from 0 to 65535, not 70000
ValueError: an Integer must be from -2147483648 to 2147483647, not 1099511627776
TypeError: a Boolean is True or False, not str
TypeError: a Byte String is bytes, bytearray or memoryview, not int
ValueError: a Text String cannot hold a zero byte
TypeError: GetRequest.unique_identifier is a str or an Id, not int
```

| Value | Accepted | Refused |
|---|---|---|
| A number | an `int` (an `IntEnum` is one) within the range of its C type | a `bool`, a `float`, out of range |
| A boolean | `True` or `False` | anything else, `0` and `1` too |
| A text | a `str` without a zero byte; that of an `Item` can have one | `bytes`, a zero byte, half a surrogate pair (a `ValueError` that names the field and has nothing of the text) |
| Bytes | `bytes`, `bytearray`, `memoryview` (contiguous) | `str`, a list of numbers |
| A path | a `str` or an `os.PathLike` | `bytes` |
| An identifier | a `str` or an `Id` | a number |

What the library then checks (that a value exists in the version of the
connection, that a request can be written) raises `InvalidRequest` before
anything is sent ([diagnostics](diagnostics.md#checking-and-previewing-a-request)).
mypy finds most of the type mistakes earlier ([types](requests.md#types)).

## What a faulty or malicious server can do

Everything read from the network is read by the Rust library, not by
Python, and is bounded and parsed into errors:

- A response larger than 16 MiB or nested deeper than 64 levels is refused
  before memory is set aside for it, and one with more than 262,144 items
  before they are kept (`Options.max_message_size`, `Options.max_depth` and
  `Options.max_message_items` change the three; `ListenerOptions` has the first
  two for what a listener reads; no depth above 128 is accepted, so that a
  message cannot overflow the stack that reads it).
- A response that is not valid KMIP is an `InvalidResponse`, never skipped
  over in silence; a panic of the library on what it reads would be an
  `InternalError`, not a crash ([native code](#native-code)).
- The server's certificate is verified, and its name, unless the program
  turns that off (`insecure_skip_verification`).

The parsers are fuzzed; what that covers and what it does not is in
[security.md](../evaluating/security.md#what-is-read-from-the-network).
Nothing received is unpickled, evaluated or turned into Python objects by
name, and nothing is loaded or run: the package copies what the library
read into its dataclasses, `Item`s, `int`s, `str`s and `bytes`. What the
server wrote in its *Result Message* is kept as the server wrote it, and
the server's requests to a listener reach a `Handler` the same way.

## Secrets

### What is erased

Bytes given to the library are copied once into a C buffer, without another
copy in Python, and handed over; when a field can hold a secret (key
material, *Data*, `key_pem`, `pkcs12`, passwords inside items), that buffer
is overwritten with zeros when the call returns. The library erases its own
copies of every secret when it is done with them, as in every language
([secrets.md](../secrets.md#what-is-erased-and-when)).

Comparing two items and checking a request with a hook make no other copy
that stays: the hook's `Item` is read from the library's memory, and what a
`Fill` sends is written there.

What is in Python's memory is the program's, and Python cannot erase it:

| Python holds | Erased? |
|---|---|
| The `bytes` a program passes (`data=b"..."`) | No: an immutable `bytes` cannot be overwritten. Pass a `bytearray` and zero it after the call (`buffer[:] = bytes(len(buffer))`) to leave no copy of the package's. |
| A `str`: `password`, `pkcs12_password`, `Item.text` | No: neither the `str` nor its UTF-8 copy can be erased. |
| What a response returns as `bytes` (`DecryptResponse.data`, `key_bytes()`, `get_bytes()`) | No: a new `bytes` object, the program's. The library's copy is erased. |
| An `Item` (a key in `GetResponse.object`) | Yes: its value lives in the library's memory, erased when the item is collected. Reading it with `get_bytes` or `key_bytes` makes a Python copy. |
| `raw_ttlv`, `raw_json`, `raw_xml` of a response | No: `bytes`, with everything in the message, key material included. |
| The request a transport of the program's own is handed (`Transport.exchange(request)`, `AsyncTransport.exchange(request)`, [own transport](connecting.md#custom-transports)) | No: a `bytes` copied from the library's buffer for the call, with everything in the message, key material included. Neither the package nor the transport can overwrite it; it goes when the collector takes it. What `exchange` returns is the program's too; the package erases only the copy it hands to the library. Java, C# and Go erase their copy of the request when `exchange` returns ([secrets.md](../secrets.md#what-is-not-erased)). |
| `KmipError.unread_answer` (`data` and `text`), only with `keep_unread_answer` | No: `bytes` and a `str`, copied from the error of the library, which erases its own copy when it is freed. They can hold anything the answer had, a key or a password included ([diagnosing](diagnostics.md#an-answer-that-cannot-be-read)). |

### What `repr` shows

The fields that can hold a secret are left out of the `repr` of the
dataclasses (settings, requests and responses), `https_path` is shown without
its query, and an item shows its
value as `describe()` does, without a Byte String or a Big Integer (a key,
a digest), which it shows by its size, nor a password:

<!-- python-example: bindings/python/tests/guide.py#repr -->
```python
settings = Options(
    host="kms.example.com",
    username="backup-job",
    password="correct horse",
    pkcs12=b"...the archive...",
    pkcs12_password="battery staple",
)
print(settings)
```

<!-- python-output: guide#repr -->
```text
Options(host='kms.example.com', port=None, ca_file=None, ca_files=(), ca_pem=None, certificate_file=None, key_file=None, certificate_pem=None, server_name=None, insecure_skip_verification=False, cipher_list=None, cipher_suites=None, groups=None, minimum_tls_version=0, maximum_tls_version=0, https=False, https_path=None, encoding=0, versions=(), timeout_ms=None, connect_timeout_ms=None, exchange_timeout_ms=None, max_message_size=0, max_depth=0, pool_wait_ms=None, username='backup-job', vendors=(), extension_names=0, enumeration_names=0, unreadable_attributes=0, tag_names=0, mask_names=0, json_numbers=0, json_date_times=0, structure_types=0, xml_namespace=0, text_reading=0, keep_unread_answer=None, identifier_check=0, negotiation=0, profile=None, retry=None, connect_retry=None, connection=0, trace=None, request_hook=None, header_fields=None, signature_algorithms=None, crl_file=None, crl_files=(), crl_pem=None, version=None, max_message_items=0, disable_tls_session_reuse=False, require_subject_alt_name=False)
```

<!-- python-example: bindings/python/tests/guide.py#repr-response -->
```python
got = client.get(identifier, key_format_type=KeyFormatType.RAW)
print(got)
print(got.object.describe())
```

<!-- python-output: guide#repr-response -->
```text
GetResponse(object_type=2, unique_identifier='fake-2', object=<Item SymmetricKey={KeyBlock={KeyFormatType=Raw, KeyValue={KeyMaterial=(32 bytes, hidden)}, CryptographicAlgorithm=AES, CryptographicLength=256}}>)
SymmetricKey
  KeyBlock
    KeyFormatType: Raw
    KeyValue
      KeyMaterial: (32 bytes, hidden)
    CryptographicAlgorithm: AES
    CryptographicLength: 256
```

`Attributes` shows its attributes the same way. `describe()`, a trace and
a preview show every Byte String and Big Integer by its size only, and
passwords and a vendor's texts and numbers not at all
([diagnostics](diagnostics.md#tracing-every-exchange)). A
text stays on its line: a line break or another control character is
written escaped (`\n`), so that a text cannot pass for another item. The
raw messages are not in any `repr`.

### In tracebacks and logs

- A `KmipError` holds no key material: the library's messages name tags,
  values of enumerations and identifiers; the server's *Result Message* is
  what the server wrote ([exceptions](errors.md#in-a-traceback-and-in-a-log)).
  The exception is `unread_answer`, the start of an answer that could not
  be read: `None` unless `keep_unread_answer` asks for it (it is off by
  default), and shown by no `str`, `repr`, hint or trace; the
  `UnreadAnswer` shows only its encoding and sizes. A program that prints
  its `text` or `data` prints what the server sent, secrets included: keep
  it for diagnosing, not for a log others read.
- `detail` (OpenSSL's errors, the system's) and the
  [library's logs](diagnostics.md#the-librarys-logs), at any level, have no
  key, password or data in them. The logs do name hosts, objects and
  their identifiers: keep their file as the program's other logs.
- A standard traceback shows source lines, not the values of variables.
  Tools that do show locals (`traceback.TracebackException(...,
  capture_locals=True)`, some error-reporting services, a debugger) show
  them through `repr`, so the rules above hold for the package's objects;
  a program's own `bytes` of a key are shown as they are.
- Of its own, the package logs only a handler's unexpected exception
  ([answering the server](server-requests.md#what-a-handler-does)), with
  its traceback.
- `raw_ttlv` and the others, and anything decoded from them with
  `encode(Encoding.XML)`, are not for a log.
