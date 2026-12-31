# Log (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Writes a message in the log of the server, next to what the server writes
there by itself.

```java
client.send(new LogRequest().logMessage("nightly rotation: started"));
System.out.println("written");
```

The answer has no fields.

## Advanced example

Messages of a job, with an identifier that the job also writes in its own
log, so that the two logs can be read together. The log is a help: if the
server does not have this operation, the job goes on.

```java
static void runJob(Client client, Runnable job) {
    String id = "job-" + java.util.UUID.randomUUID();
    System.out.println(id + " starts");
    logOnServer(client, id + " starts");
    try {
        job.run();
        logOnServer(client, id + " ends well");
    } catch (RuntimeException failure) {
        logOnServer(client, id + " fails");       // no details: others read that log
        throw failure;
    }
}

static void logOnServer(Client client, String message) {
    try {
        client.send(new LogRequest().logMessage(message));
    } catch (KmipException notWritten) {
        System.err.println("not in the log of the server: " + notWritten.getMessage());
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `logMessage` | `String` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
