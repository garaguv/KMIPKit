# Batches and asynchronous operations

Part of the [C guide](../c-abi.md). Two things that are said about the
message rather than about one request: several requests in one message,
and a server that answers later.

## Several requests in one message

Program: [`batch.c`](../../crates/kmipkit-ffi/examples/batch.c). Against
the test server of the repository
([how to start it](../c-abi.md#without-a-kmip-server)):

```bash
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples batch
crates/kmipkit-ffi/examples/batch
```

<!-- c-output: batch -->
```text
one message created fake-1 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-1 is destroyed")
```

A KMIP message carries one or more requests, which the server performs in
order and answers in one message. That saves round trips, and it lets a
request act on the object of the request before it without the client
knowing its identifier yet.

```c
/* A request filled by a shortcut is batched as any other (shortcuts.md). */
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error);

kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
activate.unique_identifier.kind = KMIP_ID_PLACEHOLDER;   /* the object Create made */
activate.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;

kmip_batch *batch = kmip_batch_new(client);
kmip_batch_results *results = NULL;
size_t created = 0, activated = 0;
kmip_create_response key_made = KMIP_CREATE_RESPONSE_INIT;
kmip_activate_response key_active = KMIP_ACTIVATE_RESPONSE_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_batch_add_create(batch, &create, &created, &error) == KMIP_STATUS_OK &&
    kmip_batch_add_activate(batch, &activate, &activated, &error) == KMIP_STATUS_OK &&
    kmip_batch_send(batch, &results, &error) == KMIP_STATUS_OK) {   /* one message */
    if (kmip_batch_get_create(results, created, &key_made, &error) == KMIP_STATUS_OK &&
        kmip_batch_get_activate(results, activated, &key_active, &error) == KMIP_STATUS_OK) {
        printf("%s is active\n", key_made.unique_identifier.text);
    }
}
kmip_response_free(&key_made);
kmip_response_free(&key_active);
kmip_batch_results_free(results);
kmip_batch_free(batch);
kmip_attributes_free(attributes);
```

- **`kmip_batch_add_<operation>`** takes the request structure of the
  operation, copies it, and gives a receipt: a number to ask for that
  request's result with. It fails for what it cannot read (a
  structure without its `_INIT`, a required field that is missing:
  `KMIP_STATUS_INVALID_ARGUMENT`), and for a request that the KMIP version of
  the connection does not have or that cannot be written
  (`KMIP_STATUS_INVALID_REQUEST`). The batch then keeps the others.
- **`kmip_batch_send`** sends the batch, once: after that it takes no more
  requests and is not sent again
  (`KMIP_STATUS_INVALID_REQUEST`); free it and make another. If the error says
  that nothing was sent (`kmip_error_nothing_was_sent`: a batch with no request,
  a request hook that refused, a server that cannot be reached), the batch stays
  as it was, and can be sent again. `kmip_batch_clear_settings` (from 1.6.0 on)
  first takes back how it was to be sent: what `kmip_batch_set_call` said, the
  error continuation, the asynchronous indicator and the order. The requests stay.
- **`kmip_batch_get_<operation>`** fills the response structure of the
  operation from the results. The receipt must be one of that operation:
  another is `KMIP_STATUS_INVALID_ARGUMENT`, not a wrong structure.
- **A receipt is of its batch.** Another batch and its results refuse it, with
  `KMIP_STATUS_INVALID_ARGUMENT`. It is a number to give back, and nothing else:
  not the index of an array.
- **`KMIP_ID_PLACEHOLDER`** with `KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER` is
  the *ID Placeholder*: the object of the last request of the batch that
  had one ([identifiers](messages.md#identifiers-kmip_id)). The server
  keeps it; the client never sees the identifier in between.
- **The batch borrows its client.** The client must outlive the batch,
  and is not used for anything else until the batch is sent or freed.
  It is freed with `kmip_batch_free`, sent or not
  ([memory](memory.md#batches)).

`kmip_batch_add` and `kmip_batch_get` are the two functions behind the
typed ones: they take the operation as a number
([for a binding](bindings.md#one-function-behind-each-family)).

### Each request has its own outcome

`kmip_batch_send` fails only if the message could not be exchanged or the
answer is not valid KMIP. A request the server refuses is not a failure
of `kmip_batch_send`: its error is what `kmip_batch_get_<operation>`
returns for that request.

| `kmip_batch_get_<operation>` returns | Meaning |
|---|---|
| `KMIP_STATUS_OK` | The server performed it: the response is filled. |
| `KMIP_STATUS_SERVER` | The server refused or failed this request: the error has its *Result Reason*. |
| `KMIP_STATUS_NOT_PERFORMED` | The server never got to it: an earlier request failed and the batch stopped there. |
| `KMIP_STATUS_INVALID_RESPONSE` | The answer to it is not valid, or is about another object than the request named (for a request by the placeholder, about an object no earlier request of the batch was answered with; a request that goes on with a multi-part operation, by its *Correlation Value*, is not compared): `identifier_check` of the `kmip_call` given with `kmip_batch_set_call` ([options](options.md#a-response-about-another-object)). |
| `KMIP_STATUS_PENDING` | The server will perform it later ([below](#asynchronous-operations)). |

`kmip_batch_get_payload(results, receipt, &payload, &error)` gives the payload of the answer
as the server sent it, an item with every field it has, also when the typed function cannot
read it. Free it with `kmip_item_free`.

What the server does with the rest of a batch when a request fails is
said on the batch, before sending it:

```c
kmip_batch *batch = kmip_batch_new(client);
kmip_status status = kmip_batch_set_error_continuation(
    batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE, &error);
```

| Option | The server |
|---|---|
| `KMIP_BATCH_ERROR_CONTINUATION_OPTION_STOP` | Stops at the first failure. What happens when nothing is said. |
| `KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE` | Goes on with the next request. |
| `KMIP_BATCH_ERROR_CONTINUATION_OPTION_UNDO` | Undoes the requests already performed, where it can. |

The second half of `batch.c` is this: it destroys a key and then asks for
it, with *Continue*, and prints the two outcomes shown at the top.

### Caveats

- **Retries.** After a lost connection a batch is sent again only if
  every request in it only reads, or is of an operation in the `also` of the
  `kmip_retry`
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** of the client are sent with the batch as with any
  request.
- **Vendor fields.** A `kmip_call` belongs to one call of
  `kmip_send_with`. In a batch, `kmip_batch_set_extensions(batch, receipt,
  items, count, &error)` gives them to one request, after its own fields, and
  to no other. The items are copied. Called again, it adds. From 1.4.0 on
  ([vendors](vendors.md#sending)).
- **Settings.** A batch is one message, written and read in one form.
  `kmip_batch_set_call(batch, &call, &error)` gives it the settings of a
  `kmip_call` (`mask_names`, `unreadable_attributes`, `identifier_check`...) and its
  `asynchronous`, before those of the connection and its profile
  ([options](options.md#one-request-kmip_call)). Its `values_as_given`, from
  1.5.0 on, is for the requests added after. Its `extensions` must be empty.
- **How many.** `kmip_batch_results_count` says how many requests the
  batch had.
- **The raw message.** `kmip_batch_results_raw(results, KMIP_ENCODING_TTLV)`
  is the response message as it arrived (null `.data` if it arrived in
  another encoding), readable even when no request succeeded. It belongs
  to the results, and holds every secret of the answer.
- **The output of one request as the data of the next**:
  [cryptography](cryptography.md#chaining-operations-in-a-batch).

### Keeping an output on the server (Ephemeral)

Program: [`reencrypt.c`](../../crates/kmipkit-ffi/examples/reencrypt.c).

```bash
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples reencrypt
crates/kmipkit-ffi/examples/reencrypt
```

<!-- c-output: reencrypt -->
```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

A request of a batch can ask the server to keep its *Data* instead of
returning it (*Ephemeral*), and a later request of the same batch can name
that output instead of bytes (`KMIP_DATA_OUTPUT_OF`). So data moves to a
new key, or to a new algorithm, without the plaintext ever reaching the
program:

<!-- c-example: crates/kmipkit-ffi/examples/reencrypt.c#batch -->
```c
kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
decrypt.unique_identifier = old_key;
decrypt.cryptographic_parameters = gcm;
decrypt.data.data = stored.data.data;
decrypt.data.len = stored.data.len;
decrypt.iv_counter_nonce = stored.iv_counter_nonce;
decrypt.authenticated_encryption_tag = stored.authenticated_encryption_tag;
kmip_encrypt_request again = KMIP_ENCRYPT_REQUEST_INIT;
again.unique_identifier = new_key;
again.cryptographic_parameters = gcm;
again.data.kind = KMIP_DATA_OUTPUT_OF;
again.data.number = (int32_t)KMIP_DATA_DECRYPT;

kmip_batch *batch = kmip_batch_new(client);
kmip_batch_results *results = NULL;
size_t decrypted = 0, encrypted = 0;
status = kmip_batch_add_decrypt(batch, &decrypt, &decrypted, error);
if (status == KMIP_STATUS_OK) {
    status = kmip_batch_add_encrypt(batch, &again, &encrypted, error);
}
/* The plaintext stays on the server: the answer to the decrypt has no data. */
if (status == KMIP_STATUS_OK) {
    status = kmip_batch_set_ephemeral(batch, decrypted, error);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_batch_send(batch, &results, error);
}
kmip_batch_free(batch);
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt*
returned (AES-GCM has both), and the new ciphertext is
kept with its own: without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`kmip_batch_set_ephemeral(batch, receipt, &error)`** marks a request
  already added. KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0
  as the *Ephemeral* enumeration *Data*; both mean "the Data output of the
  operation is not returned". The response of that request has a null
  `data`.
- **`KMIP_DATA_OUTPUT_OF`** with a value of the *Data* enumeration
  (`KMIP_DATA_DECRYPT`, `KMIP_DATA_ENCRYPT`, `KMIP_DATA_HASH`...) is the
  output of the last request of that operation earlier in the batch;
  `KMIP_DATA_INDEX` names one by its place.
- **Whether a server does it** is its own matter: one that ignores
  *Ephemeral* returns the plaintext anyway, one that does not keep outputs
  may refuse the *Encrypt*, and one may encrypt something else, as Eviden KMS (formerly Cosmian KMS)
  5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: their response
  to an ephemeral request fails. Use it with those whose output another
  request takes.

### Without waiting

A batch made with `kmip_async_batch_new` is filled the same way and sent
through an [asynchronous pool](pools.md#without-waiting-the-asynchronous-pool)
with `kmip_async_batch_send`. Its results are lent to a
`kmip_batch_completion` function:

```c
static void on_batch(void *user, kmip_status status, const kmip_batch_results *results,
                     const kmip_error *error)
{
    size_t *receipt = user;
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        return;
    }
    /* The results live only during this call; a response read from them is ours. */
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *refused = NULL; /* the error of this request, not of the message */
    if (kmip_batch_get_create(results, *receipt, &created, &refused) == KMIP_STATUS_OK) {
        printf("created %s\n", created.unique_identifier.text);
    } else {
        fprintf(stderr, "%s\n", kmip_error_message(refused));
    }
    kmip_error_free(refused);
    kmip_response_free(&created);
}

static kmip_status send_batch(const kmip_async_pool *async_pool,
                              const kmip_create_request *create, size_t *receipt,
                              kmip_error **error)
{
    kmip_batch *batch = kmip_async_batch_new(async_pool);
    kmip_status status = kmip_batch_add_create(batch, create, receipt, error);
    if (status == KMIP_STATUS_OK) {
        /* `receipt` must stay valid until `on_batch` has been called. */
        status = kmip_async_batch_send(async_pool, batch, on_batch, receipt, error);
    }
    kmip_batch_free(batch); /* sent or not, the batch can go */
    return status;
}
```

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `kmip_batch_set_any_order`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is a `KMIP_STATUS_INVALID_REQUEST`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is a `KMIP_STATUS_INVALID_RESPONSE`, with
`KMIP_IDENTIFIER_CHECK_OFF` too: the order of the answers says nothing here.

## Asynchronous operations

A server may take a request and perform it later. KMIP calls these
*asynchronous operations*; they have nothing to do with the asynchronous
pool, and any client has them. The server does so only when the request
lets it, with an *Asynchronous Indicator* in a `kmip_call`
([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)):

```c
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;

kmip_call call = KMIP_CALL_INIT;
call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
kmip_status status =
    kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &created, &error);

if (status == KMIP_STATUS_PENDING) {
    /* Not a failure: the server gives a value to ask with later. It belongs to
     * the error, which is kept until there is no more to ask. */
    kmip_error *pending = error;
    error = NULL;

    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value = kmip_error_correlation_value(pending);
    kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
    for (;;) {
        /* ... wait a moment ... */
        status = kmip_poll(client, &poll, &polled, &error);
        if (status != KMIP_STATUS_PENDING) {
            break;
        }
        kmip_error_free(error);   /* still pending */
        error = NULL;
    }
    if (status == KMIP_STATUS_OK) {
        /* The answer to Poll is that of the operation polled. */
        status = kmip_create_from_poll(&polled, kmip_client_version(client), &created, &error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("created %s\n", created.unique_identifier.text);
    }
    kmip_response_free(&polled);
    kmip_error_free(pending);
}
kmip_response_free(&created);
```

| `kmip_call.asynchronous` | The server |
|---|---|
| 0 (not said), or `KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED` | Must answer now. |
| `KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL` | May answer *Operation Pending*: the call returns `KMIP_STATUS_PENDING`, and the error has the *Asynchronous Correlation Value*. |
| `KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY` | Must perform it asynchronously. |

For an operation, `KMIP_STATUS_PENDING` is the one status other than
`KMIP_STATUS_OK` that is not a failure. The response structure is not filled, so there is
nothing in it to free.

The server chooses the length of the correlation value. A program that stores it,
to ask after a restart, stores all of its bytes: with a part of them the result
is lost.

With the correlation value: `kmip_poll` asks for the result, `kmip_cancel`
asks the server to stop and, from KMIP 2.1, `kmip_process` asks it to
start without waiting and `kmip_query_asynchronous_requests` lists what is
pending.

`kmip_poll_response` has the fields of the answer as items (`fields`).
`kmip_<operation>_from_poll` reads them, in the version of the connection
(`kmip_client_version`), as the response structure of the operation polled, which is
freed as always, with `kmip_response_free`. For an operation known only when the program runs,
`kmip_from_poll` takes its number.

For a whole batch the indicator is said on the batch, with
`kmip_batch_set_asynchronous(batch, KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL,
&error)`; each `kmip_batch_get_<operation>` may then return
`KMIP_STATUS_PENDING`. `kmip_batch_set_call` takes the same indicator, and
the settings of the message (`mask_names`...), from a `kmip_call`
([options](options.md#one-request-kmip_call)).

Of the [servers tested](../interop/README.md), the PQCToday KMIP server 0.17.0
answers *Operation Pending*; the [verification program in
C](../../verifications/runners/c/README.md) asks for it. The tests of the Rust library
play such a server for the Rust client, and those of the C ABI check the pending
status and `kmip_<operation>_from_poll`, each on its own. The loop with *Poll*
is compiled and not run.

`kmip_wait_for` is that loop in one call: it asks until the server has the answer or the time of its `kmip_wait` (from
`KMIP_WAIT_INIT`) ends: `up_to_ms`, which has to be said (`KMIP_NO_WAIT` is one *Poll*, `KMIP_NO_LIMIT` as long as it takes, and any other negative a time that has ended). The
pauses grow, unless `every_ms` says one; `silence_ms` is how long without any answer before it gives up; and `stop`, which is
given `stop_user`, ends it when it says true. Every error has the value to wait again with, and a *Poll* whose answer was lost
is told as such, and never as `KMIP_STATUS_PENDING`: `interrupted` in its values. `kmip_pool_wait_for` does it with the
clients of a pool, and `kmip_async_wait_for` without waiting. From 2.0.0 on.
