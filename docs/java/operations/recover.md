# Recover (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

Brings a key back from the archive, and reads it.

```java
client.recover(new RecoverRequest().uniqueIdentifier(key));
byte[] material = client.keyBytes(client.get(key).send().object());
System.out.println("recovered: " + material.length * 8 + " bits");
Arrays.fill(material, (byte) 0);
```

## Advanced example

An archive may take minutes. Instead of waiting with the connection busy,
the program lets the server answer later and asks from time to time.

```java
static void recoverSlowly(Client client, String key) throws InterruptedException {
    byte[] correlation;
    try {
        client.send(new RecoverRequest().uniqueIdentifier(key),
            new Call().asynchronous(AsynchronousIndicator.OPTIONAL));
        return;                                   // it was fast: already recovered
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        correlation = pending.correlationValue();
    }
    while (true) {
        Thread.sleep(10_000);
        try {
            client.poll(new PollRequest().asynchronousCorrelationValue(correlation));
            return;                               // recovered
        } catch (KmipException still) {
            if (still.kind() != ErrorKind.PENDING) {
                throw still;                      // the server could not recover it
            }
        }
    }
}
```

For a server that only answers when it has finished, give the call a longer
limit of its own, `new Call().exchangeTimeout(...)`. Each read still waits
the `timeout` of the options at most ([settings](../settings.md#timeouts)):
that one is said for the connection, not for one request.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
