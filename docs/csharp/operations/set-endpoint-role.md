# Set Endpoint Role (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.SetEndpointRole` |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Lets the server send its requests over the connection this client opened.
`Serve` exchanges the roles and answers with the `handler` until the server
gives the role back or closes.

```csharp
ServeEnd end = client.Serve(handler);
Console.WriteLine(end == ServeEnd.RolesRestored
    ? "the client can send requests again"
    : "the server closed the connection");
```

How to write a `Handler` is in [answering the
server](../server-requests.md).

## Advanced example

The same by hand, for a program that carries the messages itself, through a
tunnel for example ([custom
transports](../connecting.md#custom-transports)). `client` was made with
`Client.Over` and that tunnel. After the exchange, the program reads what
the server sends, and `Kmip.Respond` makes each answer.

```csharp
static void ServeByHand(Client client, Handler handler, Stream input, Stream output)
{
    SetEndpointRoleResponse taken = client.SetEndpointRole(
        new SetEndpointRoleRequest().WithEndpointRole(EndpointRole.Server));
    if (taken.EndpointRole != EndpointRole.Server)
    {
        throw new InvalidOperationException("the server did not exchange the roles");
    }
    // This end answers now, until the server gives the role of client back.
    uint role = EndpointRole.Server;
    while (role == EndpointRole.Server)
    {
        // A message: 8 bytes of header, whose last 4 are the big-endian length of the rest.
        byte[] header = new byte[8];
        if (input.ReadAtLeast(header, 8, throwOnEndOfStream: false) < 8)
        {
            throw new EndOfStreamException("the server closed the connection");
        }
        int length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(4));
        if (length < 0 || length > 1 << 20)
        {
            throw new IOException($"a message of {length} bytes");
        }
        byte[] request = new byte[8 + length];
        Buffer.BlockCopy(header, 0, request, 0, 8);
        if (input.ReadAtLeast(request.AsSpan(8, length), length, throwOnEndOfStream: false) < length)
        {
            throw new EndOfStreamException("the message is not complete");
        }
        Reply reply = Kmip.Respond(handler, request);
        output.Write(reply.Bytes);
        output.Flush();
        role = reply.Role;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `uint` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `uint` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
