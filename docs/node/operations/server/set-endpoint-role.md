# Set Endpoint Role, sent by the server (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../../node.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 1.7.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Serves on the connection of the client until the server gives the role back,
and then goes on as a client. The promise of `serve` resolves when that happens.

```ts
import { ServeEnd } from 'kmipkit';

const end = await client.serve({
  onPut(request) {
    console.log('received', request.uniqueIdentifier);
  },
});
if (end === ServeEnd.ROLES_RESTORED) {
  await client.ping(); // it can send requests again
}
```

## Advanced example

A service that is always ready for the server. It goes on after the two ways
in which a turn ends: the role given back, and the connection closed (a
restart of the server, for example). In the second it connects again.

```ts
import { setTimeout as sleep } from 'node:timers/promises';
import { Client, type Handler, KmipError, type Options, ServeEnd } from 'kmipkit';

async function serveAlways(
  options: Options,
  handler: Handler,
  stop: AbortSignal,
): Promise<void> {
  const patient = { ...options, timeoutMs: -1, connectTimeoutMs: 10_000 };
  let pause = 1000;
  while (!stop.aborted) {
    try {
      const serving = await Client.connect(patient);
      try {
        while (!stop.aborted) {
          const end = await serving.serve(handler);
          pause = 1000; // it worked: the next wait is short again
          if (end === ServeEnd.CLOSED) {
            console.log('the server closed the connection');
            break;
          }
          // The server gave the role back. This is the moment to send
          // requests of our own; then it is offered the role again.
          await serving.ping();
          await sleep(pause);
        }
      } finally {
        await serving.close();
      }
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      console.log('no connection:', error.message);
    }
    await sleep(pause);
    pause = Math.min(pause * 2, 60_000);
  }
}
```

After connecting again, ask the server for what may have changed in the
meantime: it may not repeat what it could not send.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpointRole` | `EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
