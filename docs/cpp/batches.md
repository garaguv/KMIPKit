# Batches and asynchronous operations

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/batch.cpp`](../../bindings/cpp/examples/batch.cpp).

## Sending a batch

`client.batch()` collects multiple KMIP operations into a single KMIP request
message and returns typed `Receipt<Response>` handles whose results are
extracted from `BatchResults` after `send()`:

```cpp
using namespace kmipkit;

auto batch = client.batch();
batch.error_continuation(spec::BatchErrorContinuationOption::Continue);

CreateRequest create_req{};
create_req.object_type = spec::ObjectType::SymmetricKey;
create_req.attributes = Attributes{}
    .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);

auto r_create = batch.add_create(create_req);
auto r_activate = batch.add_activate(ActivateRequest{
    .unique_identifier = Batch::id_placeholder(),
});
auto r_get = batch.add_get(GetRequest{
    .unique_identifier = Batch::id_placeholder(),
});

auto results = batch.send();
auto created = results.get(r_create);
auto activated = results.get(r_activate);
auto fetched = results.get(r_get);
```

Each `results.get(receipt)` returns the typed response or rethrows the specific
`kmipkit::Error` for that batch item if it failed while earlier or later items
succeeded under `BatchErrorContinuationOption::Continue`.
`results.error(receipt)`, from 1.5.0 on, gives that error without throwing it, or
nothing if the request has a response: a `std::optional<Error>`, whose `kind()`
says which it is.

**`results.payload(receipt)`** is the payload of an answer that could not be
read, as an item with every field the server sent, and of the answer to a
request of `add_operation` ([a payload you write
yourself](requests.md#a-payload-you-write-yourself)). The error of a request the
server refused is thrown. For a response that was read it is an
`InvalidArgumentError`, unless the batch was told `keep_payloads(true)` before
it was sent, from 1.5.0 on: then every answer has its payload, and is kept
twice.

`results.count()` is how many answers the batch has, and
`results.raw(encoding)` the whole response as it arrived, a `Secret`: empty
for an encoding it did not arrive in.

`Batch::id_placeholder()` names the object the request before made or found
(the *ID Placeholder*), and `Batch::id_at(index)` the nth identifier of the
batch, counting from 0; a negative number counts back ([identifiers](requests.md#identifiers-id)).

`batch.settings(...)`, `batch.call_options(...)` and `batch.asynchronous(...)`
add up: each keeps what the others said. `call_options` throws
`InvalidArgumentError` if `extensions` is set. Fields of a
vendor are of one request: `batch.extensions(receipt, {item})` sends them after
the fields of that request, and of no other, and adds when it is called again
(from 1.4.0 on). `values_as_given`, from 1.5.0 on, is for the requests added
after.

A request that the KMIP version of the connection does not have, or that cannot be
written, is refused when it is added, with an `InvalidRequestError`, and the batch
keeps the others.

A batch is sent once: after that, adding to it, changing it and sending it again
throw an `InvalidRequestError`. Ask the client or the pool for another. If the
error of sending it says that nothing was sent (`nothing_was_sent()`: a batch
with no request, a request hook that refused, a server that cannot be reached),
the batch stays as it was, and can be sent again. `clear_settings()` (from 1.6.0 on)
first takes back how it was to be sent; the requests stay.

`Batch` can also be executed asynchronously via `async_pool.batch()` and
`batch.send_async(stop_token)`, returning `std::future<BatchResults>`, or
`batch.send_async_then(stop_token, on_ok, on_err)`, which calls one of two
functions ([when](concurrency.md)).

### Keeping an output on the server (Ephemeral)

Program: [`reencrypt.cpp`](../../bindings/cpp/examples/reencrypt.cpp). Against
the test server it prints:

```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

Each request of a batch answers with its output. A request can ask the server to
keep its *Data* instead (*Ephemeral*), and a later request names it with
`OperationData::output_of(...)`. So data moves to a new key, or to a new
algorithm, without the plaintext ever reaching the program:

```cpp
kmipkit::EncryptResponse reencrypt(
    kmipkit::Client& client,
    const kmipkit::Item& gcm,
    const std::string& old_key,
    const std::string& new_key,
    const kmipkit::EncryptResponse& stored)
{
    using namespace kmipkit;
    auto batch = client.batch();
    auto decrypted = batch.add(DecryptRequest{
        .unique_identifier = Id::of(old_key),
        .cryptographic_parameters = gcm,
        .data = OperationData::of(stored.data.value()),
        .iv_counter_nonce = stored.iv_counter_nonce,
        .authenticated_encryption_tag = stored.authenticated_encryption_tag,
    });
    auto encrypted = batch.add(EncryptRequest{
        .unique_identifier = Id::of(new_key),
        .cryptographic_parameters = gcm,
        .data = OperationData::output_of(spec::Data::Decrypt), // what the Decrypt produced
    });
    batch.ephemeral(decrypted); // its output stays on the server
    auto results = batch.send();
    (void)results.get(decrypted); // throws if it was refused
    return results.get(encrypted); // results.get(decrypted).data is empty
}
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt* returned
(AES-GCM has both), and the new ciphertext is kept with its
own: without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`batch.ephemeral(receipt)`** marks a request already added. A receipt that is not
  of this batch throws `InvalidArgumentError`, and so does `results.get`
  (from 1.4.0 on; before, one of another batch was not detected). KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as
  the *Ephemeral* enumeration *Data*; both mean "the Data output of the
  operation is not returned". The response of that request has no `data`.
- **Whether a server does it** is its own matter: one that ignores *Ephemeral*
  returns the plaintext anyway, one that does not keep outputs may refuse the
  *Encrypt*, and one may encrypt something else, as Eviden KMS (formerly Cosmian KMS) 5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: `results.get` throws for them. Use
  it with those whose output another request takes.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch::any_order`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `ErrorKind::InvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `ErrorKind::InvalidResponse`, with
`IdentifierCheck::Off` too: the order of the answers says nothing here.

## Asynchronous operations

When a server defers long-running operations (such as key generation or
approval-gated requests), say with `CallOptions::asynchronous` that it may answer later
(`Optional`), must (`Mandatory`) or must not (`Prohibited`):

```cpp
kmipkit::CallOptions call{};
call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;

try {
    auto res = client.send(req, call);
    // The server did it at once
} catch (const kmipkit::PendingError& pending) {
    kmipkit::PollRequest poll_req{};
    poll_req.asynchronous_correlation_value = pending.correlation_value();
    // PendingError again until the server has it; then, the answer of the operation polled:
    auto res = kmipkit::CreateResponse::from_poll(client.poll(poll_req), client.version());
}
```

Every response has `from_poll`.

Use `client.cancel(CancelRequest)` to abort a pending server-side operation,
`client.process(ProcessRequest)` to trigger immediate execution, or
`client.query_asynchronous_requests(...)` to list pending tasks (the last two
from KMIP 2.1 on).

`client.wait_for(value, std::chrono::minutes(1))` asks until the server has the answer or the time ends, with pauses that
grow. Every error has the value to wait again with, and a *Poll* whose answer was lost is told as such, and never as
`ErrorKind::Pending`: `ErrorValues::interrupted`. `Pool` and `AsyncPool` have it too. From 2.0.0 on. To close the client waits for
the wait to end; to close the pool stops it.
