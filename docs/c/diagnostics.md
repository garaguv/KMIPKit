# Diagnostics: seeing what happens

Part of the [C guide](../c-abi.md). The tools are the same in every
language and are explained once in [diagnostics.md](../diagnostics.md);
this page is how each is used from C.

| To find out | Use |
|---|---|
| What sort of failure it is | The status ([errors](errors.md#every-status)) |
| What may fix it | `kmip_error_hint` ([errors](errors.md#what-an-error-says)) |
| Whether a request is valid, and what would be sent, without a server answering | [`kmip_request_validate`, `kmip_request_preview`](#checking-and-previewing-a-request) |
| What was sent and what came back | [A trace](#tracing-every-exchange) |
| The exact bytes the server sent | [`raw_ttlv`, `raw_json`, `raw_xml`](#the-raw-message) |
| What a server answered that the library does not read | [`kmip_send_raw`](#the-payload-as-the-server-wrote-it) |
| What a server answered that cannot be read at all (not TTLV, JSON or XML that is not KMIP) | [`keep_unread_answer`, `kmip_error_unread_answer`](#an-answer-that-cannot-be-read-at-all) |
| What a number of KMIP means | [`kmip_value_name` and the like](#names-for-numbers) |
| What the library itself did: connections, pools, profiles, each request in short | [Its logs](#the-librarys-logs): `kmip_log_set`, or `KMIPKIT_LOG` without touching the program |

The errors met first when starting, with what each looks like and its
cure, are in [troubleshooting](troubleshooting.md).
[`diagnostics.c`](../../crates/kmipkit-ffi/examples/diagnostics.c) uses
these tools against a server.

## Checking and previewing a request

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#preview -->
```c
/* Can it be sent on this connection? Nothing is sent to find out. */
kmip_status status =
    kmip_request_validate(client, KMIP_OPERATION_CREATE, &request, NULL, &error);
/* The message, as it would travel. */
char *text = NULL;
if (status == KMIP_STATUS_OK) {
    status = kmip_request_preview(client, KMIP_OPERATION_CREATE, &request, NULL, &text,
                                  &error);
}
if (status == KMIP_STATUS_OK) {
    fputs(text, stdout); /* it ends with a new line */
    kmip_string_free(text);
}
```

<!-- c-output: guide#preview -->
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

Both take what `kmip_send_with` takes: the client, the number of the
operation, the request and a `kmip_call` or null.

`kmip_request_validate` makes, without sending anything, every check that
needs no server: the request can be written in the KMIP version of the
connection, uses nothing of a vendor that the declared product lacks, and
fits in a message. Sending makes the same checks, so validating first is
never required. It does not know what a particular server supports
([what it checks and what it does not](../diagnostics.md#checking-and-previewing-a-request)).

`kmip_request_preview` gives the whole message as text, credentials
included, without its secrets. The text is the caller's, to free with
`kmip_string_free`.

Both need a client, and so a connection, because the checks depend on the
KMIP version agreed with the server. A pool for threads has both too (from 1.4.0
on, [pools](pools.md)) and opens no connection: before the first one, the request
is checked for the newest version the options allow.

## Tracing every exchange

A function of the program that the client calls as each thing happens:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#trace -->
```c
static void on_event(void *user, const kmip_event *event)
{
    FILE *log = user;
    /* The whole event as text, with no secret in it: what a log wants. */
    fprintf(log, "%s\n", event->text);
    /* Or its parts, for a program that counts or measures. */
    if (event->kind == KMIP_EVENT_RESPONSE && event->elapsed_us > 1000000) {
        fprintf(log, "slow: the server took %llu us\n", (unsigned long long)event->elapsed_us);
    }
}
```

It is set where the client is made:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#trace-set -->
```c
options.trace = on_event;
options.trace_user = log; /* given back to `on_event` as `user` */
```

or on a client that already exists, with
`kmip_client_set_trace(client, on_event, log, &error)`; a null function
there removes the trace. `kmip_async_pool_set_trace` does it on an
asynchronous pool ([changing the pool](pools.md#changing-the-pool)).

The text of a request, as `event->text` has it, and the message of its
response, as `event->message` has it (against the test server, a *Get* of a
key):

<!-- c-output: guide#trace-text -->
```text
kmip: request
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Get
    RequestPayload
      UniqueIdentifier: fake-1

ResponseMessage
  ResponseHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    TimeStamp: 2001-01-01T00:00:00+00:00
    BatchCount: 1
  BatchItem
    Operation: Get
    ResultStatus: Success
    ResponsePayload
      ObjectType: SymmetricKey
      UniqueIdentifier: fake-1
      SymmetricKey
        KeyBlock
          KeyFormatType: Raw
          KeyValue
            KeyMaterial: (32 bytes, hidden)
          CryptographicAlgorithm: AES
          CryptographicLength: 256

```

The `text` of a response is its first line, `kmip: response after` and how
long the server took, followed by that message. The key material is
shown as its size only.

### What an event has

| Field of `kmip_event` | Meaning | Set for |
|---|---|---|
| `size` | `sizeof(kmip_event)` of the library that made it: a field added in a later release is there only if `size` reaches it. | All. |
| `kind` | Which event it is: the table below. | All. |
| `text` | The whole event as text for a log. Its first line says what happened; a message follows on the next lines, and a hint on a line of its own. | All. |
| `message` | The message sent or received, as text, secrets hidden. | `KMIP_EVENT_REQUEST`, `KMIP_EVENT_RESPONSE` |
| `elapsed_us` | How long the server took, in microseconds. | `KMIP_EVENT_RESPONSE` |
| `host`, `port` | Where the client connects again. | `KMIP_EVENT_RECONNECTING` |
| `attempt`, `attempts` | Which attempt this is, and how many there may be. | `KMIP_EVENT_RETRYING` |
| `error` | The error, as text. | `KMIP_EVENT_RETRYING`, `KMIP_EVENT_FAILED` |
| `hint` | What may fix it, or null. | `KMIP_EVENT_FAILED` |
| `operation` | The operation of the call, as KMIP names it; `Batch` for a batch. From 1.2.0 on. | `KMIP_EVENT_CALL` |
| `duration_us` | How long the whole call took, or how long it waited for a connection, in microseconds. From 1.2.0 on. | `KMIP_EVENT_CALL`, `KMIP_EVENT_POOL_WAITED` |
| `error_kind` | The kind of error (`KMIP_STATUS_*`) the call failed with; 0 if it succeeded. From 1.2.0 on. | `KMIP_EVENT_CALL` |
| `result_reason` | The server's *Result Reason* as KMIP names it (`Item Not Found`), or null. From 1.2.0 on. | `KMIP_EVENT_CALL` |
| `call_user` | The request of an asynchronous pool the event is of: the `user` given with its completion function. Null in the events of a client. From 1.4.0 on. | All, in an asynchronous pool. |
| `nothing_was_sent` | Of a call that was cancelled (`error_kind` is `KMIP_STATUS_CANCELLED`), whether it is certain that nothing of it was sent. False: the server may have done it. In every other event it is false, and says nothing. From 1.6.0 on. | `KMIP_EVENT_CALL` |

A field that is not set for an event is null or 0.

| `kind` | When |
|---|---|
| `KMIP_EVENT_REQUEST` | A request message is about to be sent. |
| `KMIP_EVENT_RESPONSE` | A response message arrived, before it is interpreted. Only one that is KMIP in its encoding: for JSON or XML that is not KMIP, or TTLV that is not valid, there is only `KMIP_EVENT_FAILED`. |
| `KMIP_EVENT_RECONNECTING` | The connection was lost and is being opened again. |
| `KMIP_EVENT_RETRYING` | A request is being sent again, or connecting is being tried again (`connect_retry`). |
| `KMIP_EVENT_FAILED` | A request failed. |
| `KMIP_EVENT_CALL` | A call ended, once per call, after its `KMIP_EVENT_FAILED` if it failed: what metrics are made of ([metrics and traces](telemetry.md)). From 1.2.0 on. From 1.4.0 on, also a request of an asynchronous pool that was cancelled under way (`kmip_async_pool_cancel`), with `error_kind` `KMIP_STATUS_CANCELLED`. |
| `KMIP_EVENT_POOL_WAITED` | A call waited for a connection of a pool that had every one in use. From 1.2.0 on. |

A program built for an older library ignores a `kind` it does not know.

### The rules of a trace function

- **The event is lent.** It and its texts live only during the call: copy
  what is to be kept.
- **It runs on the thread that made the request**, inside that request.
  With a pool, that is any of the threads that use the pool, perhaps
  several at once; with an asynchronous pool, the pool's own thread. A
  function that writes to something shared protects it.
- **It must not use the client it traces.** The client is in the middle
  of a request.
- **`trace_user` must stay valid** for as long as the client, or the
  pool, that was given it; one replaced on an asynchronous pool, until the
  requests sent before have completed.

A trace is the program's, for one client: it sees every exchange of that
client and nothing else. The library's own lines, for every client at
once, are [its logs](#the-librarys-logs).

### What a trace never shows

Every Byte String and Big Integer is replaced by its size
(`(32 bytes, hidden)`): keys, plaintext, ciphertext, IVs, signatures and
digests are all hidden. A password, or another secret that is a text or a
number, is replaced by `(hidden)`, without its size, and so is, from 1.6.0 on, a
vendor's text or number, which KMIP does not say what it is. Names and identifiers
are shown
([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

## The raw message

Every response has three fields more than those of KMIP: `raw_ttlv`,
`raw_json` and `raw_xml`. The one of the encoding the connection uses has
the message the response was read from, byte for byte; the other two are
empty. This one does have the secrets in it. It is the response's, and is
erased and freed by `kmip_response_free`.

## The payload as the server wrote it

`kmip_send_raw` sends a request like `kmip_send_with` does and gives the
payload of the response as an item, without the library reading it into a
structure. It is for a server that answers something the library refuses
(`KMIP_STATUS_INVALID_RESPONSE`), to see what it was. Nothing is set apart
or rewritten: with `KMIP_UNREADABLE_ATTRIBUTES_KEEP` in the call, the
connection or its profile, the attributes a typed response would put in
`unread_attributes` are still where the server put them
([profiles](../profiles.md#what-a-raw-send-gives)). It reads the message
as `kmip_send_with` does until the payload: JSON or XML that is not KMIP
(`the server's answer is not KMIP in JSON: ...`) fails here too, and over TTLV
(`encoding` left at 0) the same request may be read
([diagnostics](../diagnostics.md#the-raw-message)), or
`keep_unread_answer` keeps the answer in the error
([below](#an-answer-that-cannot-be-read-at-all)). The identifier check
runs on a raw send too: a payload about another object than the request
named is `KMIP_STATUS_INVALID_RESPONSE`, unless `identifier_check` is
`KMIP_IDENTIFIER_CHECK_OFF` in the call or the connection
([options](options.md#a-response-about-another-object)).

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#raw -->
```c
kmip_get_request get = KMIP_GET_REQUEST_INIT;
get.unique_identifier.text = id;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK) {
    /* The message as it arrived, byte for byte: this one has the key in it. */
    printf("%zu bytes of TTLV\n", got.raw_ttlv.len);
}
kmip_response_free(&got);

/* The payload as the server wrote it, without the library reading it. */
kmip_item *payload = NULL;
if (kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error) ==
    KMIP_STATUS_OK) {
    char *described = kmip_item_describe(payload, NULL);
    fputs(described, stdout);
    kmip_string_free(described);
    kmip_item_free(payload);
}
```

<!-- c-output: guide#raw -->
```text
280 bytes of TTLV
ResponsePayload
  ObjectType: SymmetricKey
  UniqueIdentifier: fake-3
  SymmetricKey
    KeyBlock
      KeyFormatType: Raw
      KeyValue
        KeyMaterial: (32 bytes, hidden)
      CryptographicAlgorithm: AES
      CryptographicLength: 256
```

`kmip_item_describe` gives any item as the same text a trace has, secrets
hidden, one item per line (a line break in a text is written `\n`,
[diagnostics](../diagnostics.md#what-a-trace-never-shows)); `kmip_item_encode` gives it in TTLV, JSON or XML with everything
in it ([items and the three encodings](messages.md#items-and-the-three-encodings)).
The item is the caller's, to free with `kmip_item_free`; it is a
*Response Payload* with no fields if the server sent no payload.

Through an asynchronous pool, `kmip_async_send_raw` does the same without
waiting, with the same guarantee: the completion's `response` is the
payload, a `const kmip_item *` lent for the call, with nothing set apart
whatever `unreadable_attributes` says; `kmip_item_clone` keeps it.

```c
static void on_payload(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    (void)user;
    if (status == KMIP_STATUS_OK) {
        char *described = kmip_item_describe((const kmip_item *)response, NULL);
        fputs(described, stdout);
        kmip_string_free(described);
    } else {
        fprintf(stderr, "%s\n", kmip_error_message(error));
    }
}

static kmip_status get_raw(const kmip_async_pool *pool, const kmip_get_request *get)
{
    kmip_error *error = NULL;
    kmip_status status =
        kmip_async_send_raw(pool, KMIP_OPERATION_GET, get, NULL, on_payload, NULL, &error);
    kmip_error_free(error);
    return status;
}
```

## An answer that cannot be read at all

The [shared page](../diagnostics.md#an-answer-that-cannot-be-read) says what is kept, what is not, and why it is off by default.

TTLV that is not valid, or JSON or XML that is not KMIP, gives no item: the
trace has only the failure, and a raw send fails the same way. Tell the
connection (`kmip_options.keep_unread_answer`) or the call
(`kmip_call.keep_unread_answer`) how many bytes to keep, and read them from
the error: `kmip_error_unread_answer` (the bytes as they arrived),
`kmip_error_unread_answer_length` (the whole answer),
`kmip_error_unread_encoding`, and `kmip_error_unread_answer_text`
(text, TTLV in hexadecimal, with a last line
`[truncated: 12 of 93 bytes kept]` when only the start was kept). The
example and the values are in [errors](errors.md#an-answer-that-cannot-be-read)
and [options](options.md#keeping-an-answer-that-cannot-be-read).

It is off by default: the answer can hold keys and passwords, and neither
the message, the hint nor the trace shows it. Keep it while diagnosing,
and do not write it to a log others read.

## Names for numbers

A field of a response is a number. These functions give the text KMIP
has for it; each returns text that is the library's and lasts as long as
the program, or null for a number it does not know (a vendor's, or one
of a newer KMIP).

| Function | Gives | Example |
|---|---|---|
| `kmip_value_name(tag, value)` | The name of a value of the enumeration that the field with that tag holds. | `kmip_value_name(KMIP_TAG_STATE, 2)` is `"Active"` |
| `kmip_value_name(KMIP_TAG_OPERATION, operation)` | The name of an operation: the tag says which enumeration. | `"Create Key Pair"` |
| `kmip_tag_name(tag)` | The name of a tag. | `"Unique Identifier"` |
| `kmip_status_name(status)` | The name of a status of the library. | `"TIMEOUT"` |
| `kmip_version_name(version)` | A KMIP version (`kmip_client_version`, `KMIP_VERSION_*`, `kmip_item_get_protocol_version`) as people write it; also one the library does not speak. | `"2.1"` |
| `kmip_mask_describe(tag, mask)` | The bits of a mask, by name; a bit KMIP does not define is written as its number. The text is the caller's, to free with `kmip_string_free`. | `"Encrypt \| Decrypt"` |
| `kmip_tag_in_version(tag, version)` | Whether a KMIP version defines a tag. | `false` for `KMIP_TAG_PROTECTION_STORAGE_MASK` and `KMIP_VERSION_2_0` |

## The library's logs

The library can say what it does, as lines of text: connections opened
and closed, pools, profiles, listeners, each request and response in
short, each message without its secrets. They are off by default, and
cost nothing then. Two ways turn them on.

**Without touching the program**, from the environment, which the library
reads once, when it is first used:

```sh
KMIPKIT_LOG=debug ./my-program                                # to the standard error
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log ./my-program   # appended to a file
```

The level is `off`, `error`, `warn`, `info`, `debug` or `trace`, in any
case. A value that is not one leaves the logs off and says so in one line
on the standard error. The file is appended to, never truncated, and made
readable by its owner only (mode 0600 on Unix); if it cannot be opened,
the lines go to the standard error, and one line says why.
`kmip_abi_version` and `kmip_library_version` do not read the environment;
every other function does, the first time.
From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

**From the program**, with `kmip_log_set`: the level (`KMIP_LOG_OFF` to
`KMIP_LOG_TRACE`), and a `kmip_log_function` that receives each line, or
null for the standard error. What the program says wins over the
environment, and if `kmip_log_set` is called before anything else the
environment is not read: its file is not opened. `kmip_log_level` says the
level in force.

```c
static void to_my_log(void *context, uint32_t level, const char *target, const char *text)
{
    FILE *log = context;
    /* `level` is KMIP_LOG_ERROR to KMIP_LOG_TRACE; `target` says which part
     * of the library wrote it ("kmipkit::client"...). */
    fprintf(log, "[%u] %s: %s\n", level, target, text);
}

static void logs_on(FILE *log)
{
    kmip_log_set(KMIP_LOG_DEBUG, to_my_log, log);
}

static void logs_off(void)
{
    /* When this returns, `to_my_log` is no longer called. */
    kmip_log_set(KMIP_LOG_OFF, NULL, NULL);
}
```

The rules of the function: it is called from any thread, also from
several at once, so what it writes to is protected; it must return; its
texts are lent for the call only. A line the function itself makes the
library write is dropped, not sent back to it. `kmip_log_set` does not call
it: its first line is of what the library does next.

**When `context` can be freed:**

| `kmip_log_set` is called | What it waits for | The `context` given before |
|---|---|---|
| From outside the function | The calls of the functions it replaces, and of those replaced from inside. Never those of the function it sets. | Can be freed when it returns. |
| From inside the function, by one thread or by several at once | Nothing. | Is not given to a new call, but calls of other threads, and this one, may still be using it: it can be freed once a later `kmip_log_set`, called from outside, returns. |

As it waits for calls of the function, do not call it holding a lock the
function takes.

| Constant | `KMIPKIT_LOG` | What it adds |
|---|---|---|
| `KMIP_LOG_OFF` | `off` | Nothing: the default. |
| `KMIP_LOG_ERROR` | `error` | Each call that failed: its message, where it comes from, its kind and its hint. |
| `KMIP_LOG_WARN` | `warn` | What the library tolerated or adjusted: a request sent again, a connection opened again, an answer it read past. |
| `KMIP_LOG_INFO` | `info` | Connections opened and closed, pools, profiles, listeners. |
| `KMIP_LOG_DEBUG` | `debug` | Each request and response in short, the settings in force, the technical detail of each failure. |
| `KMIP_LOG_TRACE` | `trace` | Each message as text without its secrets, and the steps of TLS and of the transport. |

The targets, and what each level writes, are the same in every language
([the library's logs](../diagnostics.md#the-librarys-logs)). Every line
starts with `conn=N call=M`: the connection and the call it is about, so
that the lines of one request can be told from those of another on a
pool. A line never carries a secret: keys, passwords, plaintext and
ciphertext are left out, as in a trace. It does carry host names,
identifiers of objects and names: the logs are for developing and
diagnosing a program, and one in production leaves them off or at
`KMIP_LOG_ERROR`.

A trace and the logs are two things. A trace is the program's, for one
client, as events it can read field by field; the logs are the
library's, for all of it, as lines for a person.
`tests/c/logs.c` checks the logs from C, from the environment and from
code, from several threads, at each level, and that no secret reaches
them; `tests/logs.rs`, the rules above.

## Which library is loaded

`kmip_library_version()` is the version of the library the program runs
with (`"1.6.1"`), and `kmip_abi_version()` the number of its binary
interface (`2`). The header has no version of its own; it has the ABI it
describes, `KMIP_ABI_VERSION`. A program that compares the two at start
finds a library it cannot use before its first call
([the ABI](../releases.md#the-abi-of-the-c-library),
[stability](stability.md)). `kmip_openssl_version()` (from 1.1.0 on) is
the OpenSSL it runs with, as OpenSSL names itself (`"OpenSSL 3.5.5 27 Jan
2026"`): the system's or the one built in, to know whether an advisory of
OpenSSL concerns the program
([OpenSSL](../releases.md#openssl-in-the-prebuilt-libraries)).

## Whether the FIPS module is in use

From 1.5.0 on, `kmip_copy_fips_state()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module. Each place may be null; the two texts are freed with
`kmip_string_free`.

```c
bool by_default, loaded;
char *name, *version;
bool in_use = kmip_copy_fips_state(&by_default, &loaded, &name, &version);
printf("FIPS module in use: %s, %s\n", in_use ? "yes" : "no", kmip_openssl_version());
if (loaded)
    printf("%s %s\n", name ? name : "?", version ? version : "?"); /* OpenSSL FIPS Provider 3.5.9 */
kmip_string_free(name);
kmip_string_free(version);
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
