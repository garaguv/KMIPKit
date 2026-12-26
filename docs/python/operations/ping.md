# Ping (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

Checks that the server answers.

```python
client.ping()
print("the server is there")
```

If it does not answer, the call raises an error.

## Advanced example

A health check for a monitor. It does not wait more than two seconds, and it
tells a server that does not answer from one that answers with an error: the
first is a problem of the network or the machine, and the second is not.

```python
from kmipkit import Call, Client, KmipError, ServerError


def health(connection: Client) -> str:
    try:
        connection.ping(call=Call(exchange_timeout_ms=2_000))  # this call only
    except ServerError as refused:
        # It is alive: it read the request and said no.
        return f"answers, with an error: {refused.message}"
    except KmipError as error:
        return f"does not answer: {error.message}"
    return "ok"


print(health(client))
```

The limit covers sending the request and reading the answer. Opening a lost
connection again has the limits of the connection (`connect_timeout_ms`). A
client over a transport of the program's own (`Client.over`) limits one
exchange only if it has `limit_next_exchange`: without it the call fails before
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
