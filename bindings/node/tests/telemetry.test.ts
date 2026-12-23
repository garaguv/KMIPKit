// The OpenTelemetry adapter, read back from the SDK's in-memory reader and
// exporter.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import type { Meter, ObservableCallback } from '@opentelemetry/api';
import type { HistogramMetricData } from '@opentelemetry/sdk-metrics';
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  MeterProvider,
  PeriodicExportingMetricReader,
} from '@opentelemetry/sdk-metrics';
import {
  BasicTracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
} from '@opentelemetry/sdk-trace-base';

import { closing, Server } from './server.ts';
import { AsyncPool, Pool } from '../src/index.ts';
import { Telemetry } from '../src/telemetry.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

function provider() {
  const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 3_600_000 });
  const meters = new MeterProvider({ readers: [reader] });
  return {
    meters,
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
  const { meters, points } = provider();
  const spans = new InMemorySpanExporter();
  const tracers = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(spans)] });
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
  assert.ok(get.endTime[0] * 1e9 + get.endTime[1] > get.startTime[0] * 1e9 + get.startTime[1]);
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
