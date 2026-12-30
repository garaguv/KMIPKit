# Set Endpoint Role (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

Lets the server send its requests over the connection of the client.
`client.serve` sends *Set Endpoint Role* and then answers with the
[handler](../server-requests.md#what-a-handler-does) until the server ends.

```ts
import { enumName, ServeEnd } from 'kmipkit';

const end = await client.serve({
  onNotify({ uniqueIdentifier }) {
    console.log(uniqueIdentifier, 'changed');
  },
});
console.log('the server finished:', enumName(ServeEnd, end));
```

`client.setEndpointRole(...)` sends the request alone. Use `serve`: it also
does what comes after it.

## Advanced example

A program that receives the changes of the server while its other client
goes on working. It tells a server that cannot do this from
the two ways in which serving ends.

```ts
import {
  Client,
  type Handler,
  type Options,
  ServeEnd,
  ServerError,
  TimeoutFailure,
} from 'kmipkit';

async function receive(settings: Options, changes: Handler): Promise<void> {
  const patient = { ...settings, timeoutMs: -1, connectTimeoutMs: 10_000 };
  const listening = await Client.connect(patient);
  try {
    if ((await listening.serve(changes)) === ServeEnd.ROLES_RESTORED) {
      // This client can send again, for example to look for what it missed.
      await listening.ping();
      console.log('the server has finished');
    } else {
      console.log('the server closed the connection');
    }
  } catch (error) {
    if (error instanceof ServerError) {
      console.log('this server does not exchange roles:', error.message);
    } else if (error instanceof TimeoutFailure) {
      console.log('the server did not open in time');
    } else {
      throw error;
    }
  } finally {
    await listening.close();
  }
}

// Not awaited here: it runs until the server finishes.
const receiving = receive(options, handler);
console.log((await client.getAttributes(key)).attributes.name); // the other client is free
await receiving;
```

This needs a connection over TLS that stays open: over HTTPS, `serve`
rejects with `ConfigurationError`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
