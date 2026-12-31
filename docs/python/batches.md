# Batches and asynchronous operations

A KMIP message carries one or more requests, which the server performs in
order and answers in one message. That saves round trips, and it lets a
request act on what the one before it made. And a server may answer a
request later rather than at once. The program is
[`batch.py`](../../bindings/python/examples/batch.py):

<!-- python-example: bindings/python/examples/batch.py -->
```python
"""Send several requests in one message: a batch.

The server performs the requests of a batch in order and answers them all in
one message. A request may leave out the object it acts on: the server then
uses the object of the request before it (the *ID Placeholder*), so a key
can be created and read, or created and activated, without a round trip in
between.

    python batch.py
"""

from __future__ import annotations

import sys
from typing import Any

from _common import retire, run, unique_name

from kmipkit import Batch, BatchResults, Client, Id, Receipt
from kmipkit.constants import BatchErrorContinuationOption, CryptographicUsageMask


def outcome(results: BatchResults, receipt: Receipt[Any]) -> str:
    """What happened to one request of a batch, in a few words."""
    error = results.error(receipt)
    return "done" if error is None else f"refused ({error.message})"


def example(client: Client) -> None:
    # 1. Two requests, one message. Each method of a batch adds the request
    #    of its operation and gives a receipt: the methods of the client, the
    #    shortcuts among them. The second names no object: it acts on the
    #    one the first made.
    batch = client.batch()
    created = batch.create_aes_key(
        256,
        name=unique_name("batch"),
        usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    fetched = batch.get(Id.placeholder())
    results = client.send_batch(batch)

    # A receipt remembers the operation, so each answer has its own type.
    key = results.get(created).unique_identifier
    try:
        material = results.get(fetched).object.key_bytes(client.version)
        print(f"one message created {key} and returned its {len(material)} bytes")
        destroy(client, key)
    except BaseException:
        # The key was made, whatever came after.
        retire(client, key)
        raise


def destroy(client: Client, key: str | Id) -> None:
    # 2. Each request has its own outcome. `send_batch` fails only if the
    #    message could not be exchanged; a request the server refuses is an
    #    error of that request alone. By default the server stops at the
    #    first failure; CONTINUE asks it to go on.
    batch = Batch(client, error_continuation=BatchErrorContinuationOption.CONTINUE)
    destroyed = batch.destroy(key)
    fetched_again = batch.get(key)
    results = client.send_batch(batch)

    print(f"destroy: {outcome(results, destroyed)}")
    print(f"get after destroy: {outcome(results, fetched_again)}")
    # The key must be gone whatever the second request said: `get` raises
    # the error of the request if it had one.
    results.get(destroyed)


if __name__ == "__main__":
    sys.exit(run(example))
```

Against the test server of the repository:

<!-- python-output: batch -->
```text
one message created fake-1 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-1 is destroyed")
```

| To | Read |
|---|---|
| Build, send and read a batch | [Several requests in one message](#several-requests-in-one-message) |
| Know what a failed request does to the others | [Each request has its own outcome](#each-request-has-its-own-outcome) |
| Use what one request made in the next | [Chaining requests in a batch](#chaining-requests-in-a-batch) |
| Keep that output on the server: change the key under data without seeing it | [Keeping an output on the server](#keeping-an-output-on-the-server-ephemeral) |
| Let the server answer later | [Asynchronous operations](#asynchronous-operations) |

## Several requests in one message

`client.batch()` gives a `Batch`, to which requests are added. Every operation is a
method of it that adds the request built from its arguments (`batch.create(...)`,
`batch.get(...)`) and returns a `Receipt`, the shortcuts of the Rust client
included (`batch.create_aes_key(256)`, `batch.get(key)`:
[shortcuts](shortcuts.md)); `batch.add(request)` adds a request object, and
`receipt.request` is the request a method built. Nothing is sent until `client.send_batch(batch)`, which
exchanges the whole batch in one message and returns `BatchResults`:

<!-- python-example: bindings/python/tests/guide.py#batch -->
```python
batch = client.batch()
created = batch.create_aes_key(256, name="backups")  # adds the request, gives a receipt
destroyed = batch.destroy(Id.placeholder())  # the key just made
results = client.send_batch(batch)
print(results.get(created).unique_identifier, results.get(destroyed).unique_identifier)
print(len(results), "results;", len(results.raw_ttlv or b""), "bytes of TTLV")
```

<!-- python-output: guide#batch-placeholder -->
```text
fake-31 fake-31
2 results; 264 bytes of TTLV
```

A batch is sent once: after that, adding to it and sending it again raise
`InvalidRequest`, and another has to be made. If the error of `send_batch` says
that nothing was sent (`error.nothing_was_sent`: a batch with no request, a
request hook that refused, a server that cannot be reached), the batch stays as it
was, and can be sent again, with its settings of then: one that was taken back
(`batch.client_correlation_value = None`) is not sent.

A request is read when it is added. One that the KMIP version of the connection
does not have, or that cannot be written, is refused there, and the batch keeps the
others. An object can be changed and added again, and a `bytearray` of it can be
erased at once.

<!-- python-example: bindings/python/tests/guide.py#batch-loop -->
```python
batch = client.batch()
for key in ["key-1", "key-2", "key-3"]:
    batch.destroy(key)
```

| | |
|---|---|
| `Batch(client, error_continuation=0, asynchronous=0)` | What the server does after a failure (`BatchErrorContinuationOption`: `STOP`, `CONTINUE`, `UNDO`; 0, the server's default, which KMIP says is `STOP`), and whether it may answer later (`AsynchronousIndicator`). `client.batch()` is a batch without options; `client` may be an `AsyncPool` or a client of it. Both are attributes of the batch too, checked when it is sent: a number that is not of 32 bits is a `ValueError`, `True` a `TypeError`. `batch.requests` is a tuple of them, in their order: only `add` changes it. |
| `Batch(client, mask_names=MaskNames.NUMBER, ...)` | The settings of the message of the batch, before those of the connection and its profile: the twelve of a [`Call`](settings.md#call) (`tag_names`, `enumeration_names`, `mask_names`, `extension_names`, `json_numbers`, `json_date_times`, `structure_types`, `xml_namespace`, `text_reading`, `unreadable_attributes`, `keep_unread_answer`, `identifier_check`), keyword arguments and attributes, 0 to leave it to the connection ([profiles.md](../profiles.md)). `values_as_given`, from 1.5.0 on, sends the enumeration values of the requests added after it is set as given. `exchange_timeout_ms` and `client_correlation_value` are those of a `Call` too, and `batch.set_settings(settings)` sets several at once ([settings](settings.md#batch)). |
| `Batch(client, keep_payloads=True)` | Whether `results.payload` gives the payload of every answer, those `get` reads too, each then kept twice. Off by default; an attribute of the batch too. From 1.5.0 on. |
| `batch.add(request)` and the methods of the operations | Add one request; give its `Receipt`, which knows its index and its type. One that cannot be sent is an error here, and the batch keeps the others. |
| `batch.ephemeral(receipt)` | Ask the server to keep the *Data* output of that request instead of returning it ([below](#keeping-an-output-on-the-server-ephemeral)). |
| `batch.extensions(receipt, [item])` | Send fields of a vendor in that request, after its own, and in no other. Called again, it adds. From 1.4.0 on ([vendors](vendors.md)). |
| `len(batch)` | How many requests it has. |
| `client.send_batch(batch)`, `await async_pool.send_batch(batch)` | Send it, with what it was made for. |
| `results.get(receipt)` | That request's response, typed (`Receipt[CreateResponse]` gives a `CreateResponse`), or raises the error it had. |
| `results.payload(receipt)` | The payload of an answer that `get` cannot read, as an `Item` with every field the server sent, and of the answer to a request of `add_operation` ([a payload you write yourself](requests.md#a-payload-you-write-yourself)). Raises the error of a request the server refused; for a response that was read, a `ValueError`, unless the batch says `keep_payloads`. From 1.4.0 on. |
| `results.error(receipt)` | That request's error (a `KmipError`), or `None` if it worked. A receipt of another batch is a `ValueError`, for `get` too. |
| `len(results)`, `results.raw_ttlv`, `raw_json`, `raw_xml` | How many results; the response message as it arrived. |

## Each request has its own outcome

`send_batch` raises only if the message could not be exchanged (the
connection, TLS, a response that cannot be read). A request the server
refuses is the error of that request alone, raised by `results.get` for its
receipt: a `ServerError` as it would be alone, or `NotPerformed` for a
request the server skipped because an earlier one failed and the batch says
`STOP`. A request not performed can be sent again. A response about another
object than its request named (for a request by the placeholder, about an
object no earlier request of the batch was answered with; a request that
goes on with a multi-part operation, by its *Correlation Value*, is not
compared) is that request's
`InvalidResponse` ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md));
`Batch(client, identifier_check=IdentifierCheck.OFF)` does not compare.

A batch is all or nothing only if the server undoes what was done
(`BatchErrorContinuationOption.UNDO`), and not every server does.

## Chaining requests in a batch

A request of a batch can name what an earlier one of the same batch made:

| Field | Value | Means |
|---|---|---|
| *Unique Identifier* | `Id.placeholder()` | The object of the request before: create a key and activate it, or get it, in one message. |
| *Unique Identifier* | `Id.index(n)` | The `n`th identifier of the batch, counting from 0; a negative number counts back. |
| *Data* | `DataSource.output_of(Data.ENCRYPT)` | What an earlier *Encrypt* of the batch output (`Data` names which output: `Data.DECRYPT`, `Data.HASH`, `Data.SIGN_SIGNATURE_DATA`...). |
| *Data* | `DataSource.index(n)` | The `n`th data of the batch, counting from 0; a negative number counts back. |

```python
from kmipkit import DataSource, Id, Item
from kmipkit.constants import Data


def encrypt_twice(first_key: str, parameters: Item) -> bytes | None:
    # Encrypt with one key, then encrypt the output with a key made in the same message.
    batch = client.batch()
    inner = batch.encrypt(first_key, b"secret", cryptographic_parameters=parameters)
    created = batch.create_aes_key(256, name="second")
    activated = batch.activate(Id.placeholder())
    outer = batch.encrypt(
        Id.placeholder(),
        DataSource.output_of(Data.ENCRYPT),
        cryptographic_parameters=parameters,
    )
    results = client.send_batch(batch)
    results.get(inner)  # raises if it was refused
    results.get(created)
    results.get(activated)
    return results.get(outer).data
```

A `DataSource` is not bytes: outside a batch it is refused before it is
sent. Not every server implements these references; the
[verification battery](../../verifications/python/README.md) says which
does.

### Keeping an output on the server (Ephemeral)

Program: [`reencrypt.py`](../../bindings/python/examples/reencrypt.py).

<!-- python-output: reencrypt -->
```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

Each request of a batch answers with its output, so in `encrypt_twice`
above the first ciphertext comes back too. A request can ask the server to
keep its *Data* instead (*Ephemeral*), and a later request names it with
`DataSource.output_of`. So data moves to a new key, or to a new algorithm,
without the plaintext ever reaching the program:

<!-- python-example: bindings/python/examples/reencrypt.py#batch -->
```python
batch = client.batch()
decrypted = batch.decrypt(
    old,
    stored.data,
    cryptographic_parameters=gcm,
    iv_counter_nonce=stored.iv_counter_nonce,
    authenticated_encryption_tag=stored.authenticated_encryption_tag,
)
encrypted = batch.encrypt(new, DataSource.output_of(Data.DECRYPT), cryptographic_parameters=gcm)
# The plaintext stays on the server: the answer to the decrypt has no
# data.
batch.ephemeral(decrypted)
results = client.send_batch(batch)
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt*
returned (AES-GCM has both), and the new ciphertext is
kept with its own: without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`batch.ephemeral(receipt)`** marks a request already added; a receipt
  of another batch is a `ValueError`. KMIP 2.0 and 2.1 write it as the
  Boolean true, KMIP 3.0 as the *Ephemeral* enumeration *Data*; both mean
  "the Data output of the operation is not returned". The response of that
  request has `data` None. `batch.ephemeral_requests` is the set of the
  indexes marked, to read.
- **Whether a server does it** is its own matter: one that ignores
  *Ephemeral* returns the plaintext anyway, one that does not keep outputs
  may refuse the *Encrypt*, and one may encrypt something else, as Eviden KMS (formerly Cosmian KMS)
  5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: their result is
  an error. Use it with those whose output another request takes.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch(client, any_order=True)`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `InvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `InvalidResponse`, with
`IdentifierCheck.OFF` too: the order of the answers says nothing here.

## Asynchronous operations

A request sent with `Call(asynchronous=AsynchronousIndicator.OPTIONAL)` (or
`MANDATORY`) lets the server answer later. If it does, the call raises
`Pending`, which is not a failure: its `correlation_value` is what *Poll*
and *Cancel* take.

```python
from kmipkit import Call, Pending
from kmipkit.constants import AsynchronousIndicator
from kmipkit.operations import ReKeyResponse

try:
    # Rust: client.re_key(&key).asynchronous(AsynchronousIndicator::Optional)
    response = client.re_key(key, call=Call(asynchronous=AsynchronousIndicator.OPTIONAL))
except Pending as pending:
    polled = client.poll(asynchronous_correlation_value=pending.correlation_value)
    # Pending again until the server has it; then, the answer of Re-key:
    response = ReKeyResponse.from_poll(polled, client.version)
    # client.cancel(asynchronous_correlation_value=...) gives up on it.
```

A batch says the same with `Batch(client, asynchronous=...)`.
`client.query_asynchronous_requests()` (KMIP 2.1 and later) lists what is pending.
*Poll* returns the payload as items (`polled.fields`), because the library does
not know which operation it was: `from_poll`, of the response of that operation,
reads them.

`client.wait_for(pending.correlation_value, seconds=60)` asks until the server has the answer or the time ends, with
pauses that grow. Every error has the value to wait again with, and a *Poll* whose answer was lost is told as such, and never
as `Pending`: `error.values.interrupted`. `Pool` and `AsyncPool` have it too. From 2.0.0 on. To close the client waits for
the wait to end; to close the pool stops it.
