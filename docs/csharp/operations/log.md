# Log (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Writes a message in the log of the server, next to what the server writes
there by itself.

```csharp
client.Send(new LogRequest().WithLogMessage("nightly rotation: started"));
Console.WriteLine("written");
```

The answer has no fields.

## Advanced example

Messages of a job, with an identifier that the job also writes in its own
log, so that the two logs can be read together. The log is a help: if the
server does not have this operation, the job goes on.

```csharp
static void RunJob(Client client, Action job)
{
    string id = $"job-{Guid.NewGuid()}";
    Console.WriteLine($"{id} starts");
    LogOnServer(client, $"{id} starts");
    try
    {
        job();
        LogOnServer(client, $"{id} ends well");
    }
    catch (Exception)
    {
        LogOnServer(client, $"{id} fails");       // no details: others read that log
        throw;
    }
}

static void LogOnServer(Client client, string message)
{
    try
    {
        client.Send(new LogRequest().WithLogMessage(message));
    }
    catch (KmipException notWritten)
    {
        Console.Error.WriteLine($"not in the log of the server: {notWritten.Message}");
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LogMessage` | `string?` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
