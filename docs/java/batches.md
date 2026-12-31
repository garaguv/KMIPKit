# Batches and asynchronous operations

Part of the [Java guide](../java.md). Two things KMIP calls by names that
mean something else in Java: a *batch* is several requests in one message,
and an *asynchronous operation* is one the server performs later. Neither
is about threads or futures; those are in
[threads, pools and futures](concurrency.md).

## Several requests in one message

Program: [`BatchExample.java`](../../bindings/java/examples/BatchExample.java).

```java
try (Batch batch = client.batch()) {
    // The requests are started as usual and added instead of sent:
    // request() gives the request a shortcut built.
    Receipt<CreateResponse> created = batch.add(client.createAesKey(256, KeyPurpose.ENCRYPT).request());
    // The second names the ID Placeholder: it acts on the object the first made.
    Receipt<GetResponse> fetched = batch.add(
        client.get(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)).request());

    BatchResults results = batch.send();            // one message, one answer

    // A receipt remembers the operation, so each answer has its own type.
    Id made = results.get(created).uniqueIdentifier();
    byte[] bytes = client.keyBytes(results.get(fetched).object());
}
```

Against the test server of the repository, the program prints:

<!-- output: BatchExample -->
```text
one message created fake-1 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-1 is destroyed")
```

- **`client.batch()`** makes an empty batch, which is `AutoCloseable`. It is sent
  once: after that `add`, `send` and its settings throw, and another batch has to
  be made. If the exception says that nothing was sent (`nothingWasSent()`: a
  batch with no request, a request hook that refused, a server that cannot be
  reached), the batch stays as it was, and can be sent again. `clearSettings()`
  (from 1.6.0 on) first takes back how it was to be sent; the requests stay.
- **`batch.add(request)`** returns a `Receipt<R>`, typed by the response of
  the operation. The request is one of the request form
  (`new CreateRequest()...`) or the one a [shortcut](shortcuts.md#in-a-batch)
  built, `.request()`. A request that the connection's KMIP version does not
  have, or that cannot be written, is refused: `add` throws, and the batch keeps
  the others.
- **`Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)`** is the *ID
  Placeholder*: the object of the last request of the batch that had one.
  The server keeps it; the client never sees the identifier in between.
- **Data, too.** `OperationData.outputOf(Data.ENCRYPT)` in place of the
  bytes of `.data(...)`, or of the shortcut (`client.sign(key, output)`, from
  1.3.0 on), is the output of an earlier *Encrypt* of the batch
  (`io.github.kmipkit.spec.Data` has the others), and
  `OperationData.index(n)` is the nth data of the batch, counting from 0; a negative number counts back.
- **A batch is for one thread at a time.**

### Each request has its own outcome

`batch.send()` throws only if the message could not be exchanged or the
answer is not valid KMIP. A request the server refuses does not make `send`
throw: its error is what `results.get(receipt)` throws for that request.

| `results.get(receipt)` | Meaning |
|---|---|
| returns the response | The server performed it. |
| throws a `KmipException` of the kind `SERVER` | The server refused or failed this request. |
| throws one of the kind `NOT_PERFORMED` | The server never got to it: an earlier request failed and the batch stopped there. |
| throws one of the kind `INVALID_RESPONSE` | The answer to it is not valid, or is about another object than the request named (for a request by the placeholder, about an object no earlier request of the batch was answered with; a request that goes on with a multi-part operation, by its *Correlation Value*, is not compared; [decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). `batch.identifierCheck(IdentifierCheck.OFF)` does not compare. |
| throws one of the kind `PENDING` | The server will perform it later ([below](#asynchronous-operations)). |

**`results.payload(receipt)`** is the payload of an answer that could not be
read, as an item with every field the server sent, and of the answer to a request
of `addOperation` ([a payload you write
yourself](requests.md#a-payload-you-write-yourself)). The error of a request the
server refused is thrown. For a response that was read it is an
`IllegalArgumentException`, unless the batch was told `keepPayloads(true)` before
it was sent, from 1.5.0 on: then every answer has its payload, and is kept twice.

`results.succeeded(receipt)` says which without throwing, and
`results.error(receipt)`, from 1.5.0 on, gives the error, or `null`. What the server
does with the rest of a batch when a request fails is said on the batch:

```java
static String outcomes(Client client, String key) {
    try (Batch batch = client.batch()) {
        batch.onError(BatchErrorContinuationOption.CONTINUE);
        Receipt<DestroyResponse> destroyed = batch.add(client.destroy(key).request());
        Receipt<GetResponse> fetched = batch.add(client.get(key).request());
        BatchResults results = batch.send();
        return results.succeeded(destroyed) + " " + results.succeeded(fetched);
    }
}
```

`STOP` is what happens when nothing is said; `CONTINUE` goes on with the
next request; `UNDO` asks the server to undo the ones already performed,
where the server can.

### Caveats

- **Retries.** After a lost connection a batch is sent again only if every
  request in it only reads, or is of an operation `Retry` names (`also`)
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** of the client are sent with the batch as with any
  request.
- **A `Call` does not go into a batch.** `batch.add` takes the request
  alone, and what `.call(...)`, `.asynchronous(...)` and `.extensionField(...)`
  gave a shortcut is not in it; `batch.asynchronous(...)` says for the whole batch whether the
  server may answer later, and the batch's own setters say how its message
  is written ([below](#the-settings-of-a-batch)). `batch.valuesAsGiven()`, from
  1.5.0 on, sends the enumeration values of every request in it as given.
- **Vendor fields** are given to one request: `batch.extensions(receipt,
  List.of(item))` sends them after the fields of that request, and of no
  other. Called again, it adds. From 1.4.0 on ([vendors](vendors.md#sending)).
- **The raw message.** `results.rawTtlv()` (or `rawJson()`, `rawXml()`) is
  the response message as it arrived, readable even when no request
  succeeded.
- **JSON and one server.** Eviden KMS (formerly Cosmian KMS) 5.30.0 does not read the placeholder
  in JSON unless the client writes enumerations in hexadecimal
  ([interop.md](../interop.md)), which its profile does
  (`Profile.find("Cosmian KMS", "5.30.0")`). In TTLV it does.

A batch of an [`AsyncPool`](concurrency.md#without-blocking-the-asynchronous-pool)
is the same, sent with `batch.sendAsync()`, which returns a
`CompletableFuture<BatchResults>`. If the pool is closed, that future fails
at once with an `IllegalStateException` and the batch keeps its requests.

### The settings of a batch

A batch is one message, and says how it is written as a `Call` does, with
the same setters on the batch: `tagNames`, `enumerationNames`, `maskNames`,
`extensionNames`, `jsonNumbers`, `jsonDateTimes`, `structureTypes`,
`xmlNamespace`, `textReading` and `unreadableAttributes`, or all of them
from one [`Settings`](settings.md#settings-as-one-value) with
`settings(Settings)`; and `keepUnreadAnswer(int)`, which keeps the start
of an answer to the batch that cannot be read in the exception
([settings](settings.md#an-answer-that-cannot-be-read)); and
`identifierCheck(IdentifierCheck)`, whether each response must be about the
object its request named (by default it must: a request by an ID
placeholder, or by the identifier of an earlier item, must be answered with
an identifier an earlier item of the batch returned, but for one that goes
on with a multi-part operation, by its *Correlation Value*; `OFF` compares
nothing); `keepPayloads(boolean)`, whether the payload of every answer is kept
([above](#each-request-has-its-own-outcome)); and `exchangeTimeout(Duration)`,
`clientCorrelationValue(String)` and `headerFields`, as in a [`Call`](settings.md#a-call). None of
them takes null (`NullPointerException`). They come before
the connection's settings and its profile, for this batch only
([profiles.md](../profiles.md#in-each-language)):

```java
static BatchResults createTwoWithNumbers(Client client, CreateRequest first, CreateRequest second) {
    try (Batch batch = client.batch().maskNames(MaskNames.NUMBER)) {
        Receipt<CreateResponse> one = batch.add(first);
        Receipt<CreateResponse> two = batch.add(second);
        BatchResults results = batch.send();
        results.get(one);                        // throws if it was refused
        results.get(two);
        return results;
    }
}
```

Each setter adds to what was said before. Over TTLV only `unreadableAttributes`,
`keepUnreadAnswer`, `identifierCheck`, `exchangeTimeout`,
`clientCorrelationValue` and `headerFields` change anything.

### Keeping an output on the server (Ephemeral)

Program: [`ReencryptExample.java`](../../bindings/java/examples/ReencryptExample.java).

<!-- output: ReencryptExample -->
```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

Each request of a batch answers with its output. A request can ask the
server to keep its *Data* instead (*Ephemeral*), and a later request names
it with `OperationData.outputOf(...)`. So data moves to a new key, or to a
new algorithm, without the plaintext ever reaching the program:

```java
static EncryptResponse reencrypt(
        Client client, Item gcm, String oldKey, String newKey, EncryptResponse stored) {
    try (Batch batch = client.batch()) {
        Receipt<DecryptResponse> decrypted = batch.add(
            new DecryptRequest().uniqueIdentifier(oldKey).data(stored.data())
                .cryptographicParameters(gcm)
                .ivCounterNonce(stored.ivCounterNonce())
                .authenticatedEncryptionTag(stored.authenticatedEncryptionTag()));
        Receipt<EncryptResponse> encrypted = batch.add(
            new EncryptRequest().uniqueIdentifier(newKey).data(OperationData.outputOf(Data.DECRYPT))
                .cryptographicParameters(gcm));
        batch.ephemeral(decrypted);              // its output stays on the server
        BatchResults results = batch.send();
        results.get(decrypted);                  // throws if it was refused
        return results.get(encrypted);           // results.get(decrypted).data() is null
    }
}
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt*
returned (AES-GCM has both), and the new ciphertext is kept with its own:
without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`batch.ephemeral(receipt)`** marks a request already added and returns
  the batch; a receipt of another batch, or of one already sent, is an
  `IllegalArgumentException`. KMIP 2.0 and 2.1 write it as the Boolean
  true, KMIP 3.0 as the *Ephemeral* enumeration *Data*; both mean "the Data
  output of the operation is not returned". The response of that request
  has `data()` null.
- **Whether a server does it** is its own matter: one that ignores
  *Ephemeral* returns the plaintext anyway, one that does not keep outputs
  may refuse the *Encrypt*, and one may encrypt something else, as Eviden KMS
  5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: `results.get`
  throws for them. Use it with those whose output another request takes.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch.anyOrder`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `ErrorKind.INVALID_REQUEST`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `ErrorKind.INVALID_RESPONSE`, with
`IdentifierCheck.OFF` too: the order of the answers says nothing here.

## Asynchronous operations

A server may take a request and perform it later. It does so only when the
request lets it, with a [`Call`](requests.md#more-than-the-fields-a-call),
or `.asynchronous(AsynchronousIndicator.OPTIONAL)` on a
[shortcut](shortcuts.md#what-a-request-is-sent-with):

```java
static CreateResponse createLater(Client client, CreateRequest request) throws InterruptedException {
    Call call = new Call().asynchronous(AsynchronousIndicator.OPTIONAL);
    byte[] correlation;
    try {
        return client.send(request, call);                    // the server answered at once
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        correlation = pending.correlationValue();             // to ask with later
    }
    while (true) {
        Thread.sleep(1000);
        try {
            // The answer to Poll is that of the operation polled.
            return CreateResponse.fromPoll(
                client.send(new PollRequest().asynchronousCorrelationValue(correlation)),
                client.version());
        } catch (KmipException still) {
            if (still.kind() != ErrorKind.PENDING) {
                throw still;
            }
        }
    }
}
```

| `AsynchronousIndicator` | The server |
|---|---|
| not said, or `PROHIBITED` | must answer now. |
| `OPTIONAL` | may answer *Operation Pending*: the call throws a `KmipException` of the kind `PENDING`, with the *Asynchronous Correlation Value* in `correlationValue()`. |
| `MANDATORY` | must perform it asynchronously. |

With the correlation value: `client.poll(...)` asks for the result, which
`fromPoll` of the response of the operation reads,
`client.cancel(...)` asks the server to stop, and, from KMIP 2.1,
`client.process(...)` asks it to start without waiting and
`client.queryAsynchronousRequests(...)` lists what is pending.

`PENDING` is the one kind of `KmipException` that is not a failure.

`client.waitFor(value, Duration.ofMinutes(1)).send()` is that loop in one call: it asks until the server has the answer or
the time ends, with pauses that grow. Every error has the value to wait again with, and a *Poll* whose answer was lost is
told as such, and never as `PENDING`: `ErrorValues.interrupted()`. `Pool` and `AsyncPool` have it too. From 2.0.0 on. To close the client waits for
the wait to end; to close the pool stops it.
