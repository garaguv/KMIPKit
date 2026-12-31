# Errors and statuses

Part of the [C guide](../c-abi.md). Every function that can fail returns
a `kmip_status`: 0, `KMIP_STATUS_OK`, when it worked, and otherwise the
kind of failure. The details are in a `kmip_error`, which the function
gives through its last argument.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_get_response response = KMIP_GET_RESPONSE_INIT;
kmip_status status = kmip_get(client, &request, &response, &error);
if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    kmip_error_free(error);
    error = NULL;
}
kmip_response_free(&response);
```

Three rules:

- **The status is the answer to "did it work".** The error only adds
  detail. A program that wants none passes null as the last argument.
- **On failure nothing else is written.** The response is as it was
  before the call, so freeing it is harmless and reading it is a mistake.
- **The error is the caller's**, to free with `kmip_error_free`. Set the
  pointer to null before using it again: a second failure overwrites the
  pointer without freeing what it pointed to
  ([memory](memory.md#what-an-error-owns)).

## Every status

The numbers 1 to 15 are the kinds of error of the library, the same in
every language ([error kinds](../diagnostics.md#error-kinds)
says what to do about each). 100, 101 and 102 are the header's own.

| Number | Status | What happened | Was anything sent? |
|---|---|---|---|
| 0 | `KMIP_STATUS_OK` | The call worked. | |
| 1 | `KMIP_STATUS_CONFIGURATION` | A setting cannot be used: a certificate or key that cannot be read, a cipher list that is refused, a host that is not a name or an address alone (`kms.example.com:5696`). From an [envelope](envelope.md): a setting out of its bounds, a KMS key it does not accept, a file or a stream it cannot read or write. | No for a setting. Perhaps for a key, an [envelope](envelope.md), a cloud or a [transfer](transfer.md), which may fail after their first request, as when a signature cannot be checked here: `kmip_error_nothing_was_sent` is false of them, whenever it came (true before 1.6.0). |
| 2 | `KMIP_STATUS_CONNECTION` | The connection could not be opened, or was lost. | Perhaps. |
| 3 | `KMIP_STATUS_TIMEOUT` | The server did not answer in the time allowed (`timeout_ms` for each read and write, `exchange_timeout_ms` for a whole exchange). From `kmip_listener_accept`: no server connected in the accept timeout (`accept_timeout_ms`, 5 minutes by default); the listener is still usable, accept again. | Perhaps (nothing, from `kmip_listener_accept`, or if it was the connection or its TLS handshake that took too long: `kmip_error_nothing_was_sent`). |
| 4 | `KMIP_STATUS_TLS` | The TLS handshake failed. From `kmip_listener_accept`: of one server that connected; the listener is still usable, accept again. | No. |
| 5 | `KMIP_STATUS_INVALID_REQUEST` | The request is not one KMIP allows in the connection's version, is too large, cannot be written in the connection's XML (a control character in a text), or uses what the declared product lacks. | No. |
| 6 | `KMIP_STATUS_INVALID_RESPONSE` | What the server answered is not a valid KMIP response: not valid TTLV, not KMIP in the connection's JSON or XML (a name KMIP does not define, an answer in another KMIP version), or a field the version does not have; or it is about another object than the one the request named (`identifier_check`, [options](options.md#a-response-about-another-object)). | Yes: the server may have done it. |
| 7 | `KMIP_STATUS_SERVER` | The server refused or failed. The error has its *Result Status*, *Result Reason* and *Result Message*. | Yes. |
| 8 | `KMIP_STATUS_PENDING` | The server is doing it asynchronously. Not a failure ([batches](batches.md#asynchronous-operations)). | Yes. |
| 9 | `KMIP_STATUS_NOT_PERFORMED` | A request of a batch the server skipped because an earlier one failed. | Yes, and not done. |
| 10 | `KMIP_STATUS_POOL_TIMEOUT` | Every connection of the pool was in use for as long as `pool_wait_ms` says. | No. |
| 11 | `KMIP_STATUS_NO_COMMON_VERSION` | The server speaks none of the client's KMIP versions. | Only *Discover Versions*. |
| 12 | `KMIP_STATUS_HTTP` | The HTTPS request was not answered with a KMIP message. | Perhaps. |
| 13 | `KMIP_STATUS_LISTENER_CLOSED` | `kmip_listener_accept` on a listener that was closed (`kmip_listener_close`, or `kmip_listener_free` from another thread), before or while it waited. Not a failure: the end of accepting. | No. |
| 14 | `KMIP_STATUS_REFUSED` | The request hook (`kmip_options.request_hook`) refused the request (`kmip_verdict_refuse`), or gave back one that changes what the program wrote; its reason is in the message ([checking requests](request-hook.md)). | No, but for a call that sends several requests (`kmip_retire`, `kmip_envelope_rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `kmip_error_nothing_was_sent` says (from 1.6.0 on). |
| 15 | `KMIP_STATUS_INTEGRITY` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing. |
| 16 | `KMIP_STATUS_PLAN_CHANGED` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read. |
| 100 | `KMIP_STATUS_INVALID_ARGUMENT` | The program gave the function something it cannot use: a null pointer where one is required, a structure without its `_INIT`, text that is not UTF-8, a number that names nothing. | No. Every argument is checked before anything is sent, the places for the answer too (a null or `{0}` response, a null `payload` or `results`): `kmip_error_nothing_was_sent` is true, and the server did nothing. |
| 101 | `KMIP_STATUS_INTERNAL` | A defect of the library: it panicked. The panic does not cross into the program ([what a function returns then](safety.md#what-a-program-can-make-the-library-do)). Or the system gave no thread for [a probe](probe.md). | Not known; nothing, if there was no thread (`kmip_error_nothing_was_sent`). |
| 102 | `KMIP_STATUS_CANCELLED` | The program cancelled the request with `kmip_async_pool_cancel` ([pools](pools.md#cancelling-a-request)). No time ran out: that is `KMIP_STATUS_TIMEOUT`. From 1.4.0 on. | Perhaps; `kmip_error_nothing_was_sent` says if nothing of it had been sent. |

`kmip_status_name` gives the name of a status without its prefix
(`"TIMEOUT"`), or null for a number that is not one.

**The numbers are part of the interface**
([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)):
a kind keeps its number, a new kind gets the next one, and zero is never
an error. A program written today can meet a status it does not know:
treat it as a failure about which nothing is known.

## What an error says

| Function | Gives | When there is none |
|---|---|---|
| `kmip_error_status` | The status the failed call returned. | |
| `kmip_error_message` | What happened, in English, starting with where it comes from: `KMIP server: ` or `KMIPKit: ` ([below](#where-an-error-comes-from)). | |
| `kmip_error_origin` | Where it comes from: `KMIP_ORIGIN_SERVER` or `KMIP_ORIGIN_LIBRARY`. | 0 |
| `kmip_error_hint` | What may fix it. | Null. |
| `kmip_error_detail` | The technical detail, apart from the message: what OpenSSL or the operating system said, where in the server's answer the problem is. | Null. |
| `kmip_error_nothing_was_sent` | Whether it is certain that the server received nothing. False once a call that sends several requests (`kmip_retire`, `kmip_envelope_rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). | |
| `kmip_error_is_connection_failure` | Whether the connection is what failed, and connecting again may help. | |
| `kmip_error_is_not_in_version` | Whether the request was refused because it uses something the KMIP version of the connection does not have. | |
| `kmip_error_closed_here` | Whether the connection of a listener ended because this program closed it (`kmip_connection_close`), and was not lost. From 1.5.0 on. | |
| `kmip_error_result_status` | The *Result Status* of the server's answer: `KMIP_RESULT_STATUS_OPERATION_FAILED`, `KMIP_RESULT_STATUS_OPERATION_PENDING` (a `KMIP_STATUS_PENDING`)... | 0 |
| `kmip_error_result_reason` | Its *Result Reason*: `KMIP_RESULT_REASON_ITEM_NOT_FOUND`... | 0 |
| `kmip_error_result_message` | Its *Result Message*: the server's own words. | Null. |
| `kmip_error_correlation_value` | The *Asynchronous Correlation Value* of a `KMIP_STATUS_PENDING`: what to give to Poll. | Empty. |
| `kmip_error_unread_answer` | The start of an answer that arrived whole and could not be read (a `KMIP_STATUS_INVALID_RESPONSE` for TTLV that is not valid, or JSON or XML that is not KMIP), exactly as the server sent it: only if the call was told to keep it (`keep_unread_answer`, [below](#an-answer-that-cannot-be-read)). It can hold secrets. | Empty, `data` null. |
| `kmip_error_unread_answer_length` | The length of that whole answer: more than the `len` of the bytes if only their start was kept. | 0 |
| `kmip_error_has_unread_answer` | Whether an answer arrived whole and could not be read, kept or not. From 1.6.0 on. | `false` |
| `kmip_error_unread_encoding` | The encoding it arrived in, kept or not: `KMIP_ENCODING_*`. From 1.6.0 on. | 0 (`KMIP_ENCODING_TTLV`): `kmip_error_has_unread_answer` tells whether there was one |
| `kmip_error_unread_answer_encoding` | The same, only if it was kept. | 0 (`KMIP_ENCODING_TTLV`) |
| `kmip_error_unread_answer_text` | The same answer as text for a person: JSON and XML as they are, TTLV in hexadecimal, and a last line `[truncated: 12 of 93 bytes kept]` if only its start was kept. It can hold secrets. | Null. |
| `kmip_error_get_values` | What the error knows as values, a `kmip_error_values` ([below](#the-details-that-are-values)). From 1.4.0 on. | Null. |
| `kmip_error_problem_count`, `kmip_error_problem_at` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. Each is a `kmip_load_problem`. | 0, and null. |
| `kmip_error_sent` | A `kmip_sent`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. Null if the server did not refuse it, or if the library did not write it. From 1.6.0 on. | Null. |
| `kmip_error_clone` | A copy, to keep an error that is only lent. | |
| `kmip_error_free` | Frees it. | |

Every one of them accepts a null error and answers as "there is none".
The texts are the error's: they last until it is freed.

### Where an error comes from

Every error comes from one of two places, and the first thing a program
handling it wants to know is which:

- **The server** (`KMIP_ORIGIN_SERVER`): it answered in KMIP, and its
  answer is not a success. `KMIP_STATUS_SERVER` (it refused or failed:
  its *Result Reason* says why), `KMIP_STATUS_PENDING` (it is doing it
  asynchronously) and `KMIP_STATUS_NOT_PERFORMED` (it skipped it in a
  batch). The message starts with `KMIP server: ` and names the
  operation, the reason and the server's own words:
  `KMIP server: Get refused (Item Not Found): "no object with id 42"`.
- **The library** (`KMIP_ORIGIN_LIBRARY`): there is no KMIP answer to act
  on. Every other status: its own refusal of a request, a setting, the
  network, TLS, a timeout, an answer that is not valid KMIP, the pool, a
  mistake of the program (`KMIP_STATUS_INVALID_ARGUMENT`) and a defect of
  the library (`KMIP_STATUS_INTERNAL`). The message starts with
  `KMIPKit: `. What kind of failure it is stays in the status: a timeout
  is `KMIP_STATUS_TIMEOUT` and comes from the library.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#errors-origin -->
```c
if (kmip_error_origin(error) == KMIP_ORIGIN_SERVER) {
    /* The server answered: act on its Result Reason. */
} else if (kmip_error_origin(error) == KMIP_ORIGIN_LIBRARY) {
    /* No answer to act on: the status says what failed. */
}
```

`kmip_status_origin` says the same of a status alone: 0 for
`KMIP_STATUS_OK`, which is no error, and for a number that is not a
status. Which status comes from where is part of the interface
([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).

### The message and the detail

The message is one or two sentences for a person: what failed, in words
that do not need the library's source to be understood. What a person
diagnosing it may also want, and that is technical, is apart, in
`kmip_error_detail`: OpenSSL's own errors for a handshake, what the
operating system said for a connection or a file, where in the server's
answer the library could not read it. Neither carries a secret.

```text
message: KMIPKit: a setting cannot be used: cannot read the file missing.key (it does not exist)
detail: No such file or directory (os error 2)
```

### The details that are values

`kmip_error_get_values` gives what some failures know as values, so that a
program does not look for them in the text: a `kmip_error_values`, which
belongs to the error, or null if the failure has none. A field that is not of
the failure is null, empty or 0 (`waited_ms` and `ttlv_offset`: negative).

| Fields | When | What |
|---|---|---|
| `requested_identifier`, `answered_identifier` | The answer is about another object. | The identifier the request named, and the one the answer carries, whole: the message has the first 128 characters of each. |
| `unreadable_attributes` | The answer has attributes that are not as KMIP defines them. | Their tags. |
| `server_versions` | The server has no version of KMIP in common with the client. | Those it offered: `"1.4"`. |
| `waited_ms` | Every connection of the pool was in use. | How long the call waited, in whole milliseconds: 0 if it was less than one. |
| `item_name`, `kmip_version` | The version of KMIP of the connection lacks something of the request. | What it lacks, and that version: `"2.1"`. Alone, `kmip_version` is one this library does not support. |
| `item_name`, `product`, `product_version` | The version of the vendor's product lacks something of the request. | What it lacks, and the product. |
| `product`, `product_version`, `product_versions` | There is no profile for that product, or for that version. | What was asked for, and the versions the profile knows. |
| `tag`, `parent_tag`, `expected_tag`, `expected_type`, `found_type` | A message is not as KMIP defines it. | The item that is wrong, and the structure that lacks it or that it does not belong in. The other three, when another tag or type was expected. |
| `missing`, `unexpected` | A field of a structure is not there, or is there and should not be. | `missing`: `parent_tag` lacks `tag`. `unexpected`: `tag` does not belong in `parent_tag`, or is in it more times than KMIP allows. Both false for any other failure. |
| `setting` | A setting of TLS cannot be used. | Which: the name of its field in `kmip_options`, as `key_passphrase`; the times are without `_ms` ([the list](../tls-recipes.md#which-setting-is-wrong)). From 1.5.0 on. |
| `ttlv_problem`, `ttlv_offset`, `ttlv_value` | The TTLV is wrong. | What (`KMIP_TTLV_PROBLEM_*`), at which byte, and the number it is about: a length, a boolean, the levels a message to send can have. |
| `item_path` | The JSON or XML is wrong. | Where: `"ResponseMessage/BatchItem/Operation"`. |
| `problem` | A value of an item, a JSON or XML document, or a profile is wrong. | What is wrong, without where. |
| `step` | A call of several requests stopped: wrapping a key for a cloud, waiting for a deferred answer. | What it was doing. The other fields are those of that failure. |
| `interrupted`, `during`, `may_repeat`, `done`, `left` | The same. | The request that failed, whether to make the call again does nothing twice, what was done to objects of the program (`kmip_done`) and what the call made and is in the server (`kmip_left`), each with whether it is sure, and whether its identifier is known (`has_object`). From 2.0.0 on. |
| `profile_file`, `profile_line`, `profile_column`, `profile_key` | A profile was refused. | Where it is wrong. The file is null for a profile read from text. |

| `ttlv_problem` | What is wrong with the TTLV |
|---|---|
| `KMIP_TTLV_PROBLEM_TRUNCATED` | The bytes end in the middle of an item. |
| `KMIP_TTLV_PROBLEM_TRAILING_BYTES` | Bytes remain after the message. |
| `KMIP_TTLV_PROBLEM_TOO_LARGE` | The message is larger than `max_message_size`, or an item to send than 4 GiB. |
| `KMIP_TTLV_PROBLEM_TOO_DEEP` | Structures are nested deeper than `max_depth`. |
| `KMIP_TTLV_PROBLEM_INVALID_TAG` | The tag is in a range KMIP leaves unused. |
| `KMIP_TTLV_PROBLEM_UNKNOWN_ITEM_TYPE` | The type is not one of KMIP. |
| `KMIP_TTLV_PROBLEM_INVALID_LENGTH` | The type of the item cannot have that length. |
| `KMIP_TTLV_PROBLEM_INVALID_BOOLEAN` | A boolean is neither 0 nor 1. |
| `KMIP_TTLV_PROBLEM_INVALID_UTF8` | A text is not UTF-8. |
| `KMIP_TTLV_PROBLEM_STRUCTURE_OVERRUN` | What a structure contains does not end where it does. |
| `KMIP_TTLV_PROBLEM_NOT_A_STRUCTURE` | The message does not start with a structure. |
| `KMIP_TTLV_PROBLEM_TOO_MANY_ITEMS` | The message has more items than `max_message_items`. From 1.6.0 on. |

```c
const kmip_error_values *values = kmip_error_get_values(error);
if (values != NULL && values->profile_line > 0) {
    fprintf(stderr, "line %zu, column %zu: %s\n", values->profile_line,
            values->profile_column, values->profile_key ? values->profile_key : "");
}
```

### An answer that cannot be read

When the server's answer arrives whole but is not TTLV that can be read,
or is JSON or XML that is not KMIP, the message says what is wrong and
where, and nothing shows the answer itself: the trace is made of messages
that were read, and `kmip_send_raw` fails the same way in the same
encoding. To see it, tell the connection or the call to keep its start in
the error, for as many bytes as you want to read:

```c
kmip_get_request get = KMIP_GET_REQUEST_INIT;
get.unique_identifier.text = id;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
kmip_call diagnosing = KMIP_CALL_INIT;
diagnosing.keep_unread_answer = 4096;          /* this request only */
kmip_status status =
    kmip_send_with(client, KMIP_OPERATION_GET, &get, &diagnosing, &got, &error);
if (status == KMIP_STATUS_INVALID_RESPONSE && kmip_error_unread_answer_text(error) != NULL) {
    /* For the person diagnosing: it can hold keys and passwords. */
    fprintf(stderr, "the server answered:\n%s\n", kmip_error_unread_answer_text(error));
}
kmip_response_free(&got);
```

It is off by default, and no profile turns it on: **the answer can hold
secrets** (keys, passwords, plaintext), and nothing hides them. The
message, the hint and the trace never show it; only the four
`kmip_error_unread_answer*` functions do. It is erased from memory when the
error is freed; a copy you make is yours to erase. The field, its values
and the cap (`KMIP_UNREAD_ANSWER_MAX`, 1 MiB) are in
[options](options.md#keeping-an-answer-that-cannot-be-read);
`abi.c` (`test_unread_answer`) checks all of it against a server that only
answers what cannot be read.

A function that reports whatever failed:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#errors-report -->
```c
static void report(kmip_status status, const kmip_error *error)
{
    /* The kind of failure: what a program decides by. */
    printf("status: %s\n", kmip_status_name(status));
    if (error == NULL) {
        return; /* the call was given no place for the details */
    }
    /* What happened, for a person: it starts with `KMIP server: ` or
     * `KMIPKit: `, where it comes from. */
    printf("message: %s\n", kmip_error_message(error));
    if (kmip_error_origin(error) == KMIP_ORIGIN_SERVER) {
        /* The server answered, and refused: its reason says why. */
        const char *reason =
            kmip_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(error));
        printf("result reason: %s\n", reason != NULL ? reason : "none, or a vendor's own");
    } else {
        /* No KMIP answer to act on: the library's own failure, the
         * network's, TLS's, or the program's. */
        printf("from the library\n");
    }
    /* What may fix it, when the library can tell. */
    if (kmip_error_hint(error) != NULL) {
        printf("hint: %s\n", kmip_error_hint(error));
    }
    /* The technical detail, for whoever diagnoses it. */
    if (kmip_error_detail(error) != NULL) {
        printf("detail: %s\n", kmip_error_detail(error));
    }
    printf("nothing was sent: %s\n", kmip_error_nothing_was_sent(error) ? "true" : "false");
}
```

Four failures, as that function prints them. A server that refuses:

<!-- c-output: guide#errors-server -->
```text
status: SERVER
message: KMIP server: Get refused (Item Not Found): "no object no-such-object"
result reason: Item Not Found
hint: no object has that identifier for this client: `kmip_locate` finds objects by name or other attributes.
nothing was sent: false
```

A request the KMIP version of the connection cannot carry (a *Name
Reference*, which is of KMIP 3.0, on a 2.1 connection):

<!-- c-output: guide#errors-version -->
```text
status: INVALID_REQUEST
message: KMIPKit: the request cannot be sent: a Name Reference does not exist in KMIP 2.1
from the library
hint: the connection speaks the KMIP version `kmip_client_version` says, agreed with the server when connecting; what the request uses belongs to another.
nothing was sent: true
```

A mistake of the program (a request that did not start from its `_INIT`
macro):

<!-- c-output: guide#errors-argument -->
```text
status: INVALID_ARGUMENT
message: KMIPKit: the size field of the structure is not set: start from its _INIT macro
from the library
nothing was sent: true
```

A server whose certificate is not trusted. Its message says that the TLS
handshake failed and why, in OpenSSL's words, which depend on its
version, so only the rest is shown:

<!-- c-output: guide#errors-tls -->
```text
status: TLS
origin: library
hint: check `kmip_options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

The message, the hint and the detail are for people: their words can
change. What a program decides by is the status, its origin, the three
functions that answer yes or no, and the server's *Result Reason*.

### Hints

`kmip_error_hint` is advice for the person who writes or runs the program: a
field of `kmip_options` or `kmip_call` to check, a function to call. It is
not part of the message, so that the message stays what happened; print it
next to it, as `report` above does. It is null when there is nothing to
add.

The library writes its hints once, for every language, with the names of
the Rust API; the C library rewrites them into the names of the header
(`ca_file` in `kmip_options`, `kmip_locate`, `keep_unread_answer` in
`kmip_options` or `kmip_call`), and its tests fail if a Rust name is left
in one. Every hint as C gives it is in
[`crates/kmipkit-ffi/tests/hints.txt`](../../crates/kmipkit-ffi/tests/hints.txt),
which the tests keep equal to what the library says; the bindings
translate each line into their own names.

A hint of a refusal fits the connection it came on. When the server could
not read a value, the hint names a form of JSON and XML
(`mask_names = KMIP_MASK_NAMES_NUMBER`,
`enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL`) only on a
connection in JSON or XML whose request was written that way, and the
server's profile only on a connection that has none; over TTLV, an
*Unknown Enumeration* says to check the values given. When the server
sends what KMIP does not define, the hint names the setting that reads
past it and the profiles ([profiles](../profiles.md)). A request refused as
malformed (*Invalid Message*, *Invalid Field*, or no reason) on a
connection in JSON or XML without a profile, when nothing more precise is
known, has a hint that says servers differ in the forms they read. Every
hint that names the profiles also names `kmip_profile_detect`, which asks
the server which product it is and names its profile, built in or loaded
([options](options.md#loading-a-profile-and-detecting-the-servers)).

### In a log

The message, the hint and the detail carry no key, data or password: the
library writes them without ([secrets](safety.md#secrets)). They do carry the
server's *Result Message*, identifiers of objects, host names and the paths
of certificate files. What `kmip_error_unread_answer` and
`kmip_error_unread_answer_text` give is not for a log
([above](#an-answer-that-cannot-be-read)).

## Was anything sent?

The question that matters for a request that changes something. Asking
again for a key to be created, after a failure that may have reached the
server, can create two.

```c
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
/* ... its attributes ... */
kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
kmip_status status = kmip_create(client, &request, &response, &error);
if (status == KMIP_STATUS_OK) {
    /* use the response */
} else if (kmip_error_nothing_was_sent(error)) {
    /* Nothing reached the server: asking again cannot make a second key. */
} else if (status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_CONNECTION) {
    /* Was it made? Find out (kmip_locate by name) before asking again. */
}
kmip_response_free(&response);
kmip_error_free(error);
```

The library never sends such a request again by itself, unless it is told
to ([trying again](options.md#retries-kmip_retry)).

## What the server said

`KMIP_STATUS_SERVER` covers everything a server refuses. Its *Result
Reason* says which refusal it is:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#errors-reason -->
```c
if (status == KMIP_STATUS_SERVER &&
    kmip_error_result_reason(error) == KMIP_RESULT_REASON_ITEM_NOT_FOUND) {
    /* Not a failure for this program: there is no such object. */
}
```

The reasons are the `KMIP_RESULT_REASON_*` constants; `kmip_value_name`
with `KMIP_TAG_RESULT_REASON` gives the name of one. A reason of a
vendor's own has no name there. The *Result Message* is whatever the
server chose to write, and may be missing.

## The request is not of the connection's version

A request is checked before it is sent
([handling KMIP versions](../versioning.md)). One that uses a field, an
attribute or a value that the version agreed with the server does not
have fails with `KMIP_STATUS_INVALID_REQUEST`, and
`kmip_error_is_not_in_version` answers `true` for it. `kmip_client_version`
says which version that is.

What to do depends on why it happened:

- The program can do without it: send the request without that field.
- The server speaks a newer version on another port or transport:
  connect there ([the KMIP version](connecting.md#the-kmip-version)).
- The server accepts the value although its version does not define it:
  `values_as_given`
  ([what a server accepts and KMIP does not say](vendors.md#what-a-server-accepts-and-kmip-does-not-say)).

`kmip_request_validate` makes the same check without sending anything
([diagnostics](diagnostics.md#checking-and-previewing-a-request)).

## In a batch, in a completion function, in a handler

- **A batch.** `kmip_batch_send` fails if the message could not be
  exchanged. If it worked, each request has its own outcome: the status
  and the error that `kmip_batch_get_<operation>` returns for it
  ([each request has its own outcome](batches.md#each-request-has-its-own-outcome)).
- **A completion function** of the asynchronous pool is given the status
  and an error that is lent: `kmip_error_clone` to keep it
  ([pools](pools.md#without-waiting-the-asynchronous-pool)). A request
  the library lost (a defect) still calls it, with `KMIP_STATUS_INTERNAL`.
- **A handler** of what a server sends does not return a status: it
  returns 0 to accept the request or the `KMIP_RESULT_REASON_*` it
  refuses it with ([the handler](server-requests.md#the-handler)).

## What is not an error

- **An object that is not what was expected.** `kmip_get` of a
  certificate works; the program reads `object_type`.
- **A field the server did not send.** It is null, empty or 0
  ([the fields](messages.md#the-fields)).
- **`kmip_pool_try_get` with no connection free.** It returns
  `KMIP_STATUS_OK` and a null client.
- **Functions that return what they made.** `kmip_attributes_new`,
  `kmip_item_text` and the like return null instead of a status when they
  are given something they cannot use, and the functions that read accept
  null ([messages](messages.md)).
