# Ping (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.Ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

Checks that the server answers.

```csharp
client.Ping(new PingRequest());
Console.WriteLine("the server answers");
```

The answer has no fields. If the server does not answer, `Ping` throws.

## Advanced example

The health check of a service. It must end soon, so the call has a time
limit of its own, on the program's connection. It tells apart a server that
cannot be reached from one that answers with an error.

```csharp
static string Health(Client client)
{
    try
    {
        client.Send(new PingRequest(), new Call().WithExchangeTimeout(TimeSpan.FromSeconds(3)));
        return "up";
    }
    catch (KmipServerException answered)
    {
        // It is there, but something is wrong: the permissions, or it has no Ping.
        return $"answers with an error: {answered.Message}";
    }
    catch (KmipException failure)
    {
        return failure.IsConnectionFailure
            ? $"down: {failure.Message}"
            : $"not checked: {failure.Message}";
    }
}
```

The limit covers sending the request and reading the answer. Opening a lost
connection again has the limits of the options (`ConnectTimeout`). A client
over a transport of the program's own (`Client.Over`) limits one
exchange only if it has `LimitNextExchange`: without it the call fails before
anything is sent.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
