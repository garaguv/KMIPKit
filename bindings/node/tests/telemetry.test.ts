// The OpenTelemetry adapter, read back from the SDK's in-memory reader and
// exporter.

import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { after, before, test } from 'node:test';

import type { Meter, ObservableCallback } from '@opentelemetry/api';
import { context } from '@opentelemetry/api';
import { AsyncLocalStorageContextManager } from '@opentelemetry/context-async-hooks';
import type { HistogramMetricData } from '@opentelemetry/sdk-metrics';
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  MeterProvider,
  PeriodicExportingMetricReader,
} from '@opentelemetry/sdk-metrics';
import {
  TracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
} from '@opentelemetry/sdk-trace';

import { closing, IDENTITIES, Server } from './server.ts';
import {
  AsyncPool,
  Batch,
  Client,
  CryptographicUsageMask,
  Envelope,
  EventKind,
  libraryVersion,
  Pool,
  QueryRequest,
  Status,
  Version,
} from '../src/index.ts';
import { Telemetry } from '../src/telemetry.ts';

let server: Server;
before(async () => {
  // As the SDK of Node.js does.
  context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  server = await Server.start();
});
after(() => server.stop());

function provider() {
  const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 3_600_000 });
  const meters = new MeterProvider({ readers: [reader] });
  return {
    meters,
    scopes: () =>
      exporter
        .getMetrics()
        .flatMap((resource) => resource.scopeMetrics)
        .map(({ scope }) => scope.version),
    async points(name: string) {
      exporter.reset();
      await reader.forceFlush();
      return exporter
        .getMetrics()
        .flatMap((resource) => resource.scopeMetrics)
        .flatMap((scope) => scope.metrics)
        .filter((metric) => metric.descriptor.name === name)
        .flatMap((metric) => (metric as HistogramMetricData).dataPoints);
    },
  };
}

test('every call is a measure and a span', async () => {
  const { meters, points, scopes } = provider();
  const spans = new InMemorySpanExporter();
  const tracers = new TracerProvider({
    spanProcessors: [new SimpleSpanProcessor({ exporter: spans })],
  });
  const telemetry = new Telemetry({ meterProvider: meters, tracerProvider: tracers });
  const pool = closing(await Pool.connect(server.options({ trace: telemetry.trace }), 1));
  telemetry.observePool('kms', pool);
  let waiting: Promise<unknown> | undefined;
  await pool.use(async (client) => {
    await client.discoverVersions();
    await assert.rejects(client.get('no-such-object'));
    const counts = (await points('kmip.client.connection.count')).map((point) => [
      point.attributes['kmip.client.connection.state'],
      point.value,
    ]);
    assert.deepEqual(counts.sort(), [
      ['idle', 0],
      ['used', 1],
    ]);
    assert.equal((await points('kmip.client.connection.max'))[0]!.value, 1);
    // A call that waits for the connection.
    waiting = pool.use((other) => other.discoverVersions());
    await new Promise((done) => setTimeout(done, 30));
  });
  // What a client does is told before its answer is given.
  await waiting;
  const calls = await points('rpc.client.call.duration');
  const failed = calls.find((point) => 'error.type' in point.attributes)!;
  assert.deepEqual(failed.attributes, {
    'rpc.system.name': 'kmip',
    'rpc.method': 'Get',
    'error.type': 'SERVER',
    'kmip.result_reason': 'Item Not Found',
  });
  assert.deepEqual(
    [failed.value.buckets.boundaries[0], failed.value.buckets.boundaries.at(-1)],
    [1e-4, 60],
  );
  assert.ok((await points('kmip.client.connection.wait_time'))[0]!.value.sum! > 0.01);
  const get = spans.getFinishedSpans().find(({ name }) => name === 'KMIP Get')!;
  assert.deepEqual(get.status, { code: 2, message: 'SERVER' });
  assert.equal(get.instrumentationScope.version, libraryVersion());
  assert.deepEqual(new Set(scopes()), new Set([libraryVersion()]));
  assert.ok(get.endTime[0] * 1e9 + get.endTime[1] > get.startTime[0] * 1e9 + get.startTime[1]);
});

// The server chooses the number: the span says it, and the measure, whose attributes a backend
// keeps, does not.
test('a reason KMIP does not name is one value of the measure', async () => {
  const { meters, points } = provider();
  const spans = new InMemorySpanExporter();
  const tracers = new TracerProvider({
    spanProcessors: [new SimpleSpanProcessor({ exporter: spans })],
  });
  const telemetry = new Telemetry({ meterProvider: meters, tracerProvider: tracers });
  const reasons = ['0x80000001', '0x80000002', 'Item Not Found'];
  for (const resultReason of reasons) {
    telemetry.trace({
      kind: EventKind.CALL,
      text: '',
      message: null,
      elapsedUs: 0,
      host: null,
      port: 0,
      attempt: 0,
      attempts: 0,
      error: null,
      hint: null,
      operation: 'Get',
      durationUs: 1000,
      errorKind: Status.SERVER,
      resultReason,
    });
  }
  const measured = (await points('rpc.client.call.duration')).map((point) => [
    point.attributes['kmip.result_reason'],
    (point.value as { count: number }).count,
  ]);
  assert.deepEqual(measured.sort(), [
    ['Item Not Found', 1],
    ['_OTHER', 2],
  ]);
  const said = spans.getFinishedSpans().map((span) => span.attributes['kmip.result_reason']);
  assert.deepEqual(said, reasons);
});

test('a pool is reported once, under its last name, until it is closed or stopped', async () => {
  // The SDK repeats the last value of a gauge that is no longer observed: the callbacks tell more.
  const callbacks: ObservableCallback[] = [];
  const meter = {
    createHistogram: () => ({ record: () => undefined }),
    createObservableUpDownCounter: () => ({
      addCallback: (callback: ObservableCallback) => callbacks.push(callback),
    }),
  } as unknown as Meter;
  const telemetry = new Telemetry({ meterProvider: { getMeter: () => meter } });
  const names = () => {
    const seen: unknown[] = [];
    void callbacks.at(-1)!({
      observe: (_, attributes) => seen.push(attributes!['kmip.pool.name']),
    });
    return seen;
  };
  const kept = closing(await AsyncPool.connect(server.options(), 1));
  const pool = await AsyncPool.connect(server.options(), 2);
  telemetry.observePool('old', pool);
  telemetry.observePool('new', pool);
  const stop = telemetry.observePool('kept', kept);
  assert.equal(callbacks.length, 2);
  assert.deepEqual(names(), ['new', 'kept']);
  await pool.close();
  assert.deepEqual(names(), ['kept']);
  stop();
  assert.deepEqual(names(), []);
});

/** An adapter whose spans, and those of the program, are kept; `task` runs `body` in a span and gives
 * its identifier; `under` are the spans of the library under each, and their errors. */
function traced() {
  const spans = new InMemorySpanExporter();
  const tracers = new TracerProvider({
    spanProcessors: [new SimpleSpanProcessor({ exporter: spans })],
  });
  return {
    telemetry: new Telemetry({ tracerProvider: tracers }),
    spans,
    task: (body: () => Promise<unknown>) =>
      tracers.getTracer('program').startActiveSpan('task', async (span) => {
        await body();
        span.end();
        return span.spanContext().spanId;
      }),
    under: (parent: string) =>
      spans
        .getFinishedSpans()
        .filter((span) => span.parentSpanContext?.spanId === parent)
        .map(({ name, attributes }) =>
          [name.slice(5), attributes['error.type']].filter(Boolean).join(' '),
        )
        .sort(),
  };
}

function batchOfOne(of: Client | AsyncPool): Batch {
  const batch = of.batch();
  void batch.query();
  return batch;
}

test('the span of a call is under the span it was made in', async () => {
  const { telemetry, task, under, spans } = traced();
  const port = server.identity[IDENTITIES.indexOf('acme|Acme KMS|1.0.0')]!;
  const client = closing(
    await Client.connect({ ...server.options({ trace: telemetry.trace }), port }),
  );
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const { uniqueIdentifier } = await client.createAesKey(256, { usage });
  await client.activate(uniqueIdentifier);
  const envelope = closing(new Envelope(String(uniqueIdentifier)));
  spans.reset();
  const id = await task(async () => {
    await client.query();
    await client.sendBatch(batchOfOne(client));
    await envelope.seal(client, Buffer.from('data'), Buffer.alloc(0));
  });
  assert.deepEqual(under(id), ['Batch', 'Encrypt', 'Query']);
});

test('the span of a request of an AsyncPool is under the span it was made in', async () => {
  const { telemetry, task, under } = traced();
  const pool = closing(await AsyncPool.connect(server.options({ trace: telemetry.trace }), 2));
  const work = () =>
    task(async () => {
      // In flight at once, those of the other task too.
      await Promise.all([
        pool.query(),
        pool.sendRaw(new QueryRequest()),
        pool.sendBatch(batchOfOne(pool)),
      ]);
      await pool.query();
    });
  const ids = await Promise.all([work(), work()]);
  assert.notEqual(ids[0], ids[1]);
  for (const id of ids) assert.deepEqual(under(id), ['Batch', 'Query', 'Query', 'Query']);
});

test('a request that is cancelled is a span with its error', { timeout: 30_000 }, async () => {
  const { telemetry, task, under } = traced();
  const sent = Promise.withResolvers<void>();
  const pool = closing(
    await AsyncPool.over(
      {
        exchange: () => {
          sent.resolve();
          return new Promise(() => {});
        },
      },
      Version.V2_1,
    ),
  );
  const values = new AsyncLocalStorage<string>();
  const seen = new Set<string | undefined>();
  pool.setTrace((event) => {
    seen.add(values.getStore());
    telemetry.trace(event);
  });
  const stop = new AbortController();
  const id = await values.run('here', () =>
    task(async () => {
      const query = pool.query({ call: { signal: stop.signal } });
      await sent.promise;
      stop.abort();
      await assert.rejects(query, { name: 'CancelledError' });
    }),
  );
  assert.deepEqual(under(id), ['Query CANCELLED']);
  assert.deepEqual([...seen], ['here']);
});
