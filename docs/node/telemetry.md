# Metrics and traces

Part of the [Node.js guide](../node.md). What is measured, and the names, are
on the [page for every language](../telemetry.md).

`Telemetry`, of `kmipkit/telemetry`, turns the events of the
[trace](diagnostics.md#tracing-every-exchange) into OpenTelemetry metrics and
spans. It needs the OpenTelemetry API, which is an optional peer of the
package:

```bash
npm install @opentelemetry/api
```

```ts
import { AsyncPool } from 'kmipkit';
import { Telemetry } from 'kmipkit/telemetry';

const telemetry = new Telemetry(); // the providers the program registered
const kms = await AsyncPool.connect({ ...options, trace: telemetry.trace }, 4);
telemetry.observePool('kms', kms); // its connections, while it is open
await kms.close();
```

- `new Telemetry({ meterProvider, tracerProvider })` uses those given. Make
  one for the program, after the SDK is started.
- To have the trace as well, call `telemetry.trace(event)` from a function of
  your own.
- `observePool` gives a function that stops reporting that pool. It does not
  keep the pool alive.
- **The span of a call has no parent**: it is made when the call ends, from
  what the library tells, outside the context of the request that made the
  call. Its start and duration are the call's.
- No attribute has an identifier, a name or a secret.

[`examples/telemetry.ts`](../../bindings/node/examples/telemetry.ts) keeps
the metrics in memory and prints their names; a program uses the exporter of
its backend.

Without OpenTelemetry, the same numbers are in the events: `EventKind.CALL`
has `operation`, `durationUs`, `errorKind` and `resultReason`, and
`EventKind.POOL_WAITED` has `durationUs`. `pool.inUse`, `pool.idle` and
`pool.size` say how the connections are.
