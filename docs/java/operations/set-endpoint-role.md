# Set Endpoint Role (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.setEndpointRole` |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Lets the server send its requests over the connection this client opened.
`serve` exchanges the roles and answers with the `handler` until the server
gives the role back or closes.

```java
ServeEnd end = client.serve(handler);
System.out.println(end == ServeEnd.ROLES_RESTORED
    ? "the client can send requests again"
    : "the server closed the connection");
```

How to write a `Handler` is in [answering the
server](../server-requests.md).

## Advanced example

The same by hand, for a program that carries the messages itself, through a
tunnel for example ([custom
transports](../connecting.md#custom-transports)). `client` was made with
`Client.over` and that tunnel. After the exchange, the program reads what
the server sends, and `Kmip.respond` makes each answer.

```java
static void serveByHand(Client client, Handler handler, java.io.InputStream in, java.io.OutputStream out)
        throws java.io.IOException {
    SetEndpointRoleResponse taken = client.setEndpointRole(
        new SetEndpointRoleRequest().endpointRole(EndpointRole.SERVER));
    if (taken.endpointRole() != EndpointRole.SERVER) {
        throw new IllegalStateException("the server did not exchange the roles");
    }
    // This end answers now, until the server gives the role of client back.
    int role = EndpointRole.SERVER;
    while (role == EndpointRole.SERVER) {
        // A message: 8 bytes of header, whose last 4 are the length of the rest.
        byte[] header = in.readNBytes(8);
        if (header.length < 8) {
            throw new java.io.EOFException("the server closed the connection");
        }
        int length = java.nio.ByteBuffer.wrap(header).getInt(4);
        if (length < 0 || length > 1 << 20) {
            throw new java.io.IOException("a message of " + length + " bytes");
        }
        byte[] request = Arrays.copyOf(header, 8 + length);
        if (in.readNBytes(request, 8, length) < length) {
            throw new java.io.EOFException("the message is not complete");
        }
        Kmip.Reply reply = Kmip.respond(handler, request);
        out.write(reply.reply());
        out.flush();
        role = reply.role();
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `int` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `int` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
