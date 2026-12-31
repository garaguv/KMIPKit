# Memory: who frees what

Part of the [C guide](../c-abi.md). The header has no hidden allocator, no
reference counts and nothing to initialise. It has three rules. This page is
those rules, with a program for each.

## The three rules

1. **What you give is only read during the call.** A request, its texts,
   its attribute list, the options: the library copies what it needs before
   the function returns. You still own everything you gave and free it
   whenever you like.
2. **What the library gives you belongs to an object that you free, once,
   with that object's function.** A pointer inside such an object lives
   exactly as long as the object. Nothing the library gives is freed with
   `free()`.
3. **What a function of yours is called with is lent.** An event, a
   response, an error, a request of a server: each lives only until your
   function returns. Copy what you keep, and free nothing.

The one to never get wrong is the second half of rule 2: **a pointer you
read from a response dies in `kmip_response_free`**. Copy the identifier
before freeing the response it came in.

The exceptions are few:

- **Rule 1: seven functions take the item they are given.** It is theirs,
  even when they fail
  ([which](#the-functions-that-take-what-they-are-given)).
- **Rule 1: a function you give is kept**, and the `user` pointer given
  with it: a trace, a request hook, a log function, a completion, a
  transport, a handler. Both must stay valid as long as what uses them
  ([callbacks](safety.md#callbacks-and-how-long-they-must-live)).
- **Rule 2: what belongs to the library is never freed.** It lives as long
  as the program:
  - the text that `kmip_status_name`, `kmip_tag_name`, `kmip_tag_wire_name`, `kmip_value_name`,
    `kmip_value_wire_name`, `kmip_version_name`, `kmip_library_version`, `kmip_openssl_version`,
    `kmip_vendor_product` and `kmip_vendor_product_at` return;
  - the entries that `kmip_vendor_tag_at` and `kmip_vendor_value_at`
    return;
  - the profiles (`kmip_profile_at`, `kmip_profile_find`,
    `kmip_profile_load_file`, `kmip_detected_profile_at`,
    `kmip_detected_nearest`), loaded ones included, their texts
    (`kmip_profile_product`...) and their entries (`kmip_profile_entry_at`).

## What you give

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-request -->
```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);

char *name = strdup("a name the program built");
kmip_attributes_add_name(attributes, name, 0);
free(name); /* the list has its own copy */

kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
request.attributes = attributes; /* the request points to the list: it owns nothing */

kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
kmip_status status = kmip_create(client, &request, &response, &error);
kmip_attributes_free(attributes); /* the call returned: the library kept nothing of it */
```

The list copied the name when it was added, and the library read the list
during `kmip_create`. Nothing of the request is remembered after the call:
not by a client, not by a batch (`kmip_batch_add` copies the request), not
by the asynchronous pool (`kmip_async_send` copies it before it returns).

The same holds for `kmip_options`: `kmip_connect`, `kmip_pool_new` and
`kmip_async_pool_new` copy the host, the paths and the PEM bytes. Only its
functions are kept, as said above: `trace` with `trace_user`, and
`request_hook` with `request_hook_user`.

### The functions that take what they are given

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-take -->
```c
kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
kmip_item *mode =
    kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE, KMIP_BLOCK_CIPHER_MODE_GCM);
bool added = kmip_item_add(parameters, mode); /* `mode` is the structure's now */

/* Also when it fails: what was given is freed, not handed back. */
bool refused = !kmip_item_add(NULL, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));

kmip_attributes *attributes = kmip_attributes_new();
added &= kmip_attributes_add_item(attributes, parameters); /* and `parameters` the list's */
kmip_attributes_free(attributes); /* frees the list, the structure and the mode in it */
```

Seven functions take what they are given. It is theirs from then on, also
when they fail: then it is freed, not handed back.

| Function | What it takes |
|---|---|
| `kmip_item_add` | The item added |
| `kmip_attributes_add_item`, `kmip_attributes_add_raw` | The item added |
| `kmip_item_symmetric_key`, `kmip_item_private_key`, `kmip_item_public_key`, `kmip_item_secret_data` | The key block ([structures from named fields](messages.md#structures-from-named-fields)) |

That is why an item can be built inside the call that adds it, as
`kmip_item_integer` is above: there is no pointer left to free.

An item given to a request (`request.cryptographic_parameters = parameters`)
is not taken. The request only points to it, and you free it with
`kmip_item_free` after the call.

## What a response owns

A response structure starts from its `_INIT` macro and is filled by the
library. Every response has the same two fields first:

- `size`, which the macro sets to the `sizeof` the program was compiled
  with. The library writes only the fields that fit in it. So a program
  built with an older header is not written past, and one built with a
  newer header keeps zero in the fields this library does not know.
- `owner`, which the macro leaves null. It holds everything the other
  fields point to: texts, bytes, items, lists, the raw message.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-response -->
```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;

kmip_get_response response = KMIP_GET_RESPONSE_INIT; /* freeing it is right whatever happens */
char *kept = NULL;
if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
    /* These two point into the response. */
    const char *text = response.unique_identifier.text;
    const kmip_item *object = response.object;
    printf("%s is a %s\n", text, kmip_tag_name(kmip_item_tag(object)));
    /* What must outlive the response is copied. */
    kept = strdup(text);
}
kmip_response_free(&response); /* one call frees everything the fields point to */
/* `text` and `object` are gone; `kept` is the program's, freed with free(). */
```

<!-- c-output: guide#memory-response -->
```text
fake-1 is a Symmetric Key
```

| Rule | Why |
|---|---|
| Start a response from its `_INIT` macro (`KMIP_GET_RESPONSE_INIT`) | `kmip_response_free` is then right whether the call filled it or not: the cleanup is the same on every path. |
| A response without its `size` is refused | A null response, or one whose `size` is 0 (as `{0}` leaves it) or too small for its `owner`, makes the call fail with `KMIP_STATUS_INVALID_ARGUMENT` before the request leaves. The server does nothing (no key created, none destroyed), `kmip_error_nothing_was_sent` is true, and the call can be made again with a right response ([every status](errors.md#every-status)). |
| One `kmip_response_free` per response the library filled | It frees what the fields point to and sets `owner` to null. The other fields keep their old values: do not read them afterwards. |
| Free it before giving the structure to another call | A call that succeeds writes the whole structure (as much as `size` says), `owner` too, without looking at what was there: the earlier response would leak. |
| A call that fails writes nothing | The structure is as it was before the call. |
| Freeing twice does nothing the second time | `owner` is null by then. |
| Copying the structure (`a = b`) copies the pointers | Not what they point to. Free one of the two, once. |

A list of attributes in a response (`response.attributes`) and an item in
a response (`response.object`) are `const`: they belong to the response and
are **not** freed with `kmip_attributes_free` or `kmip_item_free`.

## What an error owns

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-error -->
```c
kmip_error *error = NULL; /* always starts null */
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = "no-such-object";
kmip_get_response response = KMIP_GET_RESPONSE_INIT;

kmip_status status = kmip_get(client, &request, &response, &error);
if (status != KMIP_STATUS_OK) {
    /* The texts belong to the error. */
    printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    kmip_error_free(error);
    error = NULL; /* before the variable is given to another call */
}
kmip_response_free(&response); /* nothing was written to it: nothing to free */
```

<!-- c-output: guide#memory-error -->
```text
SERVER: KMIP server: Get refused (Item Not Found): "no object no-such-object"
```

| Rule | Why |
|---|---|
| The place for the error starts null | The library writes it only when the call fails. After a call that worked it holds whatever it held before. |
| Free the error, then set the variable to null | `kmip_error_free` cannot clear your variable. If the next call fails, the library writes the new error over the old pointer without freeing it: an error left there leaks. |
| The place may be null (`NULL` as the last argument) | The status still says what kind of failure it was; there are no details to free. |
| What the error gives belongs to it | The texts and bytes that `kmip_error_message`, `kmip_error_hint`, `kmip_error_detail`, `kmip_error_result_message`, `kmip_error_correlation_value`, `kmip_error_unread_answer`, `kmip_error_unread_answer_text` and `kmip_error_get_values` return are gone when the error is freed. The kept answer is erased then, as it can hold secrets. |
| Freeing an error twice is a double free | `kmip_error_free(NULL)` does nothing. |

## What a getter returns

A `const` pointer returned by a function that reads an object belongs to
that object. To keep it longer, make a copy that you own.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-getters -->
```c
/* An item inside another belongs to it, and that one to the response. */
const kmip_item *block = kmip_item_child(response.object, KMIP_TAG_KEY_BLOCK);
kmip_item *mine = kmip_item_clone(block); /* a copy the program owns */
kmip_response_free(&response);            /* `block` is gone */

uint32_t format = 0;
kmip_item_get_enumeration(kmip_item_child(mine, KMIP_TAG_KEY_FORMAT_TYPE), &format);
const char *name = kmip_value_name(KMIP_TAG_KEY_FORMAT_TYPE, format); /* null: a vendor's own */
printf("key format: %s\n", name != NULL ? name : "?");
kmip_item_free(mine);

/* The text of an item, two ways. */
kmip_item *group = kmip_item_text(KMIP_TAG_OBJECT_GROUP, "backups");
kmip_bytes inside = kmip_item_get_text(group); /* in the item; no zero byte at its end */
char *copy = kmip_item_copy_text(group);       /* C text, the program's */
printf("%.*s, %s\n", (int)inside.len, (const char *)inside.data, copy);
kmip_item_free(group);                         /* `inside` is gone; `copy` is not */
kmip_string_free(copy);                        /* not free(): the library allocated it */
```

<!-- c-output: guide#memory-getters -->
```text
key format: Raw
backups, backups
```

| Returned by | Belongs to | To keep it |
|---|---|---|
| `kmip_item_child`, `kmip_item_find`, `kmip_item_at` | The item it was found in | `kmip_item_clone` |
| `kmip_attributes_get`, `kmip_attributes_at` | The list | `kmip_item_clone` |
| `kmip_item_get_text`, `kmip_item_get_bytes` (a `kmip_bytes`) | The item. The text has **no** zero byte at its end: print it with `%.*s`. | `kmip_item_copy_text`, or copy the bytes |
| `kmip_batch_results_raw` | The results | Copy the bytes |
| `kmip_error_*` | The error | `kmip_error_clone`, or copy the text |
| `kmip_detected_*` texts (`kmip_detected_text`...) | The `kmip_detected`, freed with `kmip_detected_free` | Copy the text; its profiles are the library's |

The same holds for what the other objects give: the texts of a report, of a
result of the probe, of a key read from a file.

## Buffers and text

Two kinds of memory are handed to you directly. Each has its own function
to free it. Neither is freed with `free()`: the library allocated the
memory, and only the library knows how to release it.

**A `kmip_buffer` is bytes.** It starts from `KMIP_BUFFER_INIT` (a `size` of
0 is refused) and is freed with `kmip_buffer_free`. These functions fill
one:

- `kmip_object_key_bytes`
- `kmip_item_encode`, `kmip_item_encode_naming`
- `kmip_respond`, `kmip_respond_with`, `kmip_connection_receive`,
  `kmip_connection_peer_certificate`
- `kmip_envelope_seal`, `kmip_envelope_open`, `kmip_envelope_rewrap`,
  `kmip_blind_index_new_key_for_any_column`, `kmip_blind_index_new_key`, `kmip_blind_index_bind_key`
- `kmip_jws_key_sign`, `kmip_signing_key_sign`,
  `kmip_signing_key_decrypt`, `kmip_byok_wrap`

**A `char *` is text.** It is freed with `kmip_string_free`. These functions
return one:

- `kmip_item_describe`, `kmip_item_describe_naming`, `kmip_item_copy_text`,
  `kmip_item_copy_linked_object`, the text of `kmip_item_copy_linked_id`, `kmip_attributes_copy_name`,
  `kmip_mask_describe`
- `kmip_request_preview`, `kmip_pool_request_preview`, `kmip_async_request_preview`
- `kmip_client_copy_tls_detail`, `kmip_async_pool_copy_tls_details`,
  `kmip_connection_peer`, `kmip_listener_address`, `kmip_incoming_peer`
- `kmip_blind_index_fingerprint`, `kmip_jws_jwk_set`, `kmip_tape_key_identifier`

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-buffer -->
```c
kmip_buffer key = KMIP_BUFFER_INIT;
if (kmip_object_key_bytes(response.object, kmip_client_version(client), &key, &error) ==
    KMIP_STATUS_OK) {
    printf("%zu bytes of key\n", key.len);
}
kmip_response_free(&response); /* the buffer is a copy: it does not need the response */
kmip_buffer_free(&key);        /* overwritten with zeros, then freed */
/* `key` is empty again (its size kept): freeing it twice does nothing. */
```

<!-- c-output: guide#memory-buffer -->
```text
32 bytes of key
```

`kmip_buffer_free` overwrites the bytes with zeros before releasing them,
because a buffer may hold a key. `kmip_string_free` does too, from 1.6.0 on:
most of the texts returned this way are names, descriptions and previews, in
which the library has already masked what may be secret, but
`kmip_item_copy_text` copies whatever text the item holds, and that may be the
*Password* of a credential. With an older library, overwrite that copy yourself
before freeing it.

## Batches

A batch, its results and each response read from the results are three
objects, each freed on its own:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-batch -->
```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;

kmip_batch *batch = kmip_batch_new(client); /* the client is the batch's for now */
kmip_batch_results *results = NULL;
kmip_get_response response = KMIP_GET_RESPONSE_INIT;
size_t receipt = 0;
if (kmip_batch_add_get(batch, &request, &receipt, &error) == KMIP_STATUS_OK &&
    kmip_batch_send(batch, &results, &error) == KMIP_STATUS_OK &&
    kmip_batch_get_get(results, receipt, &response, &error) == KMIP_STATUS_OK) {
    kmip_batch_results_free(results); /* the response does not need the results */
    results = NULL;
    printf("the batch read %s\n", response.unique_identifier.text);
}
kmip_response_free(&response);
kmip_batch_results_free(results); /* null if it was freed above: accepted */
kmip_batch_free(batch);           /* a batch is freed also after it was sent */
```

<!-- c-output: guide#memory-batch -->
```text
the batch read fake-1
```

A batch borrows its client: the client must outlive the batch, and is not
used for anything else until the batch is sent or freed.

## What is lent

A function of yours that the library calls receives pointers that are
valid only until it returns.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-lent -->
```c
struct outcome {
    char id[64];
    kmip_error *error;
};

static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct outcome *outcome = user;
    if (status == KMIP_STATUS_OK) {
        /* Lent for this call only: copy what is kept, and do not free it. */
        const kmip_create_response *created = response;
        const char *id = created->unique_identifier.text;
        if ((size_t)snprintf(outcome->id, sizeof outcome->id, "%s", id) >= sizeof outcome->id) {
            outcome->id[0] = '\0'; /* no room for all of it: a part names nothing */
        }
    } else {
        outcome->error = kmip_error_clone(error); /* a copy the program frees */
    }
}
```

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#memory-lent-use -->
```c
struct outcome outcome = {0};
kmip_status status = kmip_async_create(async_pool, &request, on_created, &outcome, NULL);
/* The request was read: it can go before the answer arrives. `outcome` cannot. */
kmip_attributes_free(attributes);
kmip_async_pool_free(async_pool); /* waits for the answer and for `on_created` */
```

| Your function | What it is lent | To keep it |
|---|---|---|
| `kmip_trace_function` | The `kmip_event` and its texts (its `size` says which fields it has) | Copy the text |
| `kmip_completion` | One of: the response structure (its `size` set by the library); the payload item of `kmip_async_send_raw`; the `kmip_detected` of `kmip_async_detect_profile`; the error | Copy the fields; `kmip_item_clone`; copy the texts of the `kmip_detected` (its profiles live as long as the program); `kmip_error_clone` |
| `kmip_batch_completion` | The results. A response read from them with `kmip_batch_get` is yours and is freed as always. | Read the responses during the call |
| `exchange` of a `kmip_transport` | The bytes of the request, and the `kmip_reply` | `kmip_reply_set` copies the answer you give it |
| `exchange` of a `kmip_async_transport` | The bytes of the request. The `kmip_async_reply` is not lent: it is yours to give back once | Copy the bytes; `kmip_async_reply_set` copies the answer you give it |
| `on_put`, `on_notify`, `on_query`, `on_discover_versions`, `on_set_endpoint_role` of a `kmip_handler` | The request of the server, and the `kmip_refusal` | Copy what is kept; an item with `kmip_item_clone` |

In the last three the direction is reversed: what they set in the response is
read by the library *after* they return, so it must stay valid until the request has been answered
([answering the server](server-requests.md#customising-the-query-answer)).

## Every object and its function

Every function that frees accepts null.

| Object | Made by | Freed with |
|---|---|---|
| `kmip_client` | `kmip_connect`, `kmip_client_over`, `kmip_pool_acquire`, `kmip_pool_try_acquire` | `kmip_client_free` (a client of a pool goes back to it) |
| `kmip_pool` | `kmip_pool_new` | `kmip_pool_free`, which closes the clients it lent; each is still to be freed |
| `kmip_async_pool` | `kmip_async_pool_new`, `kmip_async_pool_open`, `kmip_async_pool_over` | `kmip_async_pool_free`, which waits for what is in flight |
| `kmip_async_opening` | `kmip_async_opening_new` | `kmip_async_opening_free`, once the `kmip_async_pool_open` it was given to has returned |
| `kmip_async_reply` | The library, for each `exchange` of a `kmip_async_transport` | `kmip_async_reply_set`, `kmip_async_reply_fail`, `kmip_async_reply_fail_with` or `kmip_async_reply_fail_unsent`, also when the pool is gone |
| `kmip_attributes` | `kmip_attributes_new` | `kmip_attributes_free` |
| `kmip_item` | `kmip_item_structure` and the other makers, `kmip_item_clone`, `kmip_item_decode`, `kmip_item_decode_naming`, `kmip_item_decode_with`, `kmip_send_raw`, `kmip_request_to_item`, `kmip_response_to_item` | `kmip_item_free`, unless it was added to a structure or a list |
| A response (`kmip_*_response`) | Any `kmip_<operation>`, `kmip_send`, `kmip_send_with`, `kmip_batch_get`, `kmip_response_from_item` | `kmip_response_free` |
| What a request read from an item points to (`kmip_owner`) | `kmip_request_from_item` | `kmip_owner_free` |
| `kmip_error` | A call that fails; `kmip_error_clone` | `kmip_error_free` |
| `kmip_batch` | `kmip_batch_new`, `kmip_async_batch_new` | `kmip_batch_free`, also after sending it |
| `kmip_batch_results` | `kmip_batch_send` | `kmip_batch_results_free` |
| `kmip_listener` | `kmip_listener_bind` | `kmip_listener_free` (see below) |
| `kmip_incoming` | `kmip_listener_incoming` | `kmip_incoming_free`, unless given to `kmip_incoming_handshake` |
| `kmip_connection` | `kmip_listener_accept`, `kmip_incoming_handshake` | `kmip_connection_free` |
| `kmip_detected` | `kmip_profile_detect`, `kmip_profile_identify` | `kmip_detected_free` |
| `kmip_envelope` | `kmip_envelope_new` | `kmip_envelope_free` |
| `kmip_rewrap_report` | `kmip_envelope_rewrap_files` | `kmip_rewrap_report_free` |
| `kmip_sealed_info` | `kmip_envelope_info`, `kmip_envelope_info_file` | `kmip_sealed_info_free` |
| `kmip_blind_index` | `kmip_blind_index_open` | `kmip_blind_index_free` |
| `kmip_jws_key` | `kmip_jws_key_read` | `kmip_jws_key_free` |
| `kmip_signing_key` | `kmip_signing_key_read` | `kmip_signing_key_free` |
| `kmip_transfer_report` | `kmip_transfer` | `kmip_transfer_report_free` |
| `kmip_probe_stop` | `kmip_probe_stop_new` | `kmip_probe_stop_free` |
| `kmip_probe_result` | `kmip_probe_run`, `kmip_probe_cleanup` | `kmip_probe_result_free` |
| `kmip_buffer` | [The functions that fill one](#buffers-and-text), from `KMIP_BUFFER_INIT` | `kmip_buffer_free`; an empty one is accepted too |
| `char *` | [The functions that return one](#buffers-and-text) | `kmip_string_free` |

`kmip_listener_free` interrupts a `kmip_listener_accept` that waits, and
waits for it to return. No thread may start one after. To stop a thread
that accepts in a loop: `kmip_listener_close`, wait for the thread, then
free.

`kmip_owner`, `kmip_reply` and `kmip_refusal` are never made or freed by a
program: the first is the `owner` field of a response, the other two are
lent to a transport and to a handler.

## Secrets

Memory that may hold a secret is overwritten with zeros before it is
released: the key in a response, a plaintext, a password, a buffer
([what is erased, and when](../secrets.md#what-is-erased-and-when)). For a
C program that means two things:

- Free responses and buffers that hold key material as soon as they are
  not needed. Until then the key is in the memory of the process.
- A copy you make (`memcpy`, `strdup`) is yours to erase. The library
  cannot see it.

The options are the other place: `password`, `pkcs12_password`, `key_pem`
and `pkcs12` are read during `kmip_connect` and copied. Your own copies
stay where you put them.

## The mistakes, and what finds them

| Mistake | What happens |
|---|---|
| Reading `response.unique_identifier.text` after `kmip_response_free` | Use after free |
| `free()` on something the library returned | Undefined: it is not `malloc`'s memory |
| `kmip_item_free` on an item that was added to a structure or a list, or that came from a response | Double free |
| Reusing an error variable without freeing it and setting it to null | A leak, when the next call fails |
| Giving a filled response to another call without freeing it | A leak |
| A response from `{0}` | Refused (`KMIP_STATUS_INVALID_ARGUMENT`), before anything is sent ([above](#what-a-response-owns)) |
| A response with no initialiser at all | `size` and `owner` are whatever was in memory: `kmip_response_free` on a path where the call failed reads an `owner` that was never set |
| A `kmip_retry`, `kmip_vendor`, `kmip_transport`, `kmip_async_transport` or `kmip_handler` from `{0}`, or from a designated initialiser without `.size` | Refused (`KMIP_STATUS_INVALID_ARGUMENT`, "start from its _INIT macro"). Start from `KMIP_RETRY_INIT`, `KMIP_VENDOR_INIT`, `KMIP_TRANSPORT_INIT`, `KMIP_ASYNC_TRANSPORT_INIT` or `KMIP_HANDLER_INIT` and set the fields after |
| A `user` pointer to a local variable that goes out of scope before the completion function runs | Use after return |

The address sanitizer of GCC and Clang reports a use after free and a double
free where they happen, and, on Linux, the leaks when the program ends.
**It may say nothing of `free()` on something the library returned**, which can
even seem to work: look for that one by reading. A structure without its `_INIT`
is an error of the call, not of the sanitizer. The examples build with it
([`examples/README.md`](../../crates/kmipkit-ffi/examples/README.md#building-them)):

```bash
cc -std=c11 -g -fsanitize=address,undefined program.c $(pkg-config --cflags --libs kmipkit)
ASAN_OPTIONS=detect_leaks=1 ./program
```

## How this page is checked

Every program on this page is a part of
[`crates/kmipkit-ffi/tests/c/guide.c`](../../crates/kmipkit-ffi/tests/c/guide.c).
`cargo test -p kmipkit-ffi` compiles that file with
`-fsanitize=address,undefined`, runs it against the test server with leak
detection on (on Linux), and fails if this page does not show the file to
the letter or if what the program prints is not what the page says
([how the guide is tested](../c-abi.md#how-it-is-tested)). So what this
page says can be freed, is freed there; what it says lives, is used there;
and a leak fails the test.

The table of mistakes is the other side, and is not run: each row is what
the rules above forbid.

Valgrind has not been run on the library: the sanitizers are what the
tests use.
