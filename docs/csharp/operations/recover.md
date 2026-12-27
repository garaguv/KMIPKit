# Recover (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

Brings a key back from the archive, and reads it.

```csharp
client.Recover(new RecoverRequest().WithUniqueIdentifier(key));
byte[] material = client.KeyBytes(client.Get(key).Send().Object!);
Console.WriteLine($"recovered: {material.Length * 8} bits");
CryptographicOperations.ZeroMemory(material);
```

## Advanced example

An archive may take minutes. Instead of waiting with the connection busy,
the program lets the server answer later and asks from time to time.

```csharp
static void RecoverSlowly(Client client, string key)
{
    byte[] correlation;
    try
    {
        client.Send(new RecoverRequest().WithUniqueIdentifier(key),
            new Call().WithAsynchronous(AsynchronousIndicator.Optional));
        return;                                     // it was fast: already recovered
    }
    catch (KmipException pending) when (pending.Kind == ErrorKind.Pending)
    {
        correlation = pending.CorrelationValue;
    }
    while (true)
    {
        Thread.Sleep(10_000);
        try
        {
            client.Poll(new PollRequest().WithAsynchronousCorrelationValue(correlation));
            return;                                 // recovered
        }
        catch (KmipException still) when (still.Kind == ErrorKind.Pending)
        {
            // still recovering; wait again
        }
    }
}
```

For a server that only answers when it has finished, give the call a longer
limit of its own, `new Call().WithExchangeTimeout(...)`. Each read still waits
the `Timeout` of the options at most ([settings](../settings.md#timeouts)):
that one is said for the connection, not for one request.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
