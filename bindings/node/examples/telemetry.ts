// Metrics and spans of every call through OpenTelemetry: calls per operation,
// how long they take, why they fail, and the connections of a pool. It needs
// `@opentelemetry/api` and, for this example, the packages of the SDK it imports.
//
// A program installs the SDK with the exporter of its backend (OTLP,
// Prometheus); this one keeps them in memory and prints them.
//
//     node telemetry.ts

import { context } from '@opentelemetry/api';
import { AsyncLocalStorageContextManager } from '@opentelemetry/context-async-hooks';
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
import { AsyncPool, CryptographicUsageMask, KmipError, Pool, statusName } from 'kmipkit';
import { Telemetry } from 'kmipkit/telemetry';

import { createAesKey, main, options, retire, uniqueName } from './_common.ts';

await main(async () => {
  const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({ exporter });
  // One Telemetry for the program: the trace of every client of the pool, and
  // the gauges of its connections.
  const spans = new InMemorySpanExporter();
  const tracerProvider = new BasicTracerProvider({
    spanProcessors: [new SimpleSpanProcessor(spans)],
  });
  const meterProvider = new MeterProvider({ readers: [reader] });
  const telemetry = new Telemetry({ meterProvider, tracerProvider });
  const pool = await Pool.connect({ ...options(), trace: telemetry.trace }, 2);
  try {
    telemetry.observePool('kms', pool);
    await pool.use(async (client) => {
      const name = uniqueName('telemetry');
      const key = await createAesKey(client, name, CryptographicUsageMask.ENCRYPT);
      // A failure is measured too, with its kind and the server's reason.
      try {
        await client.get('no such object');
      } catch (expected) {
        if (!(expected instanceof KmipError)) throw expected;
        console.log(`failed as expected: ${statusName(expected.kind) ?? '?'}`);
      }
      await retire(client, key);
    });
    // With the pool open: a closed one has no connections to report.
    await reader.forceFlush();
  } finally {
    await pool.close();
    await reader.shutdown();
  }
  const exported = exporter.getMetrics().flatMap(({ scopeMetrics }) => scopeMetrics);
  const metrics = exported.flatMap((scope) => scope.metrics);
  for (const name of new Set(metrics.map(({ descriptor }) => descriptor.name))) {
    console.log(`metric ${name}`);
  }

  // The span of a call is under the span it was made in, also in an AsyncPool. The SDK for Node.js
  // installs the context manager by itself.
  context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  const asyncPool = await AsyncPool.connect({ ...options(), trace: telemetry.trace }, 2);
  try {
    await tracerProvider.getTracer('example').startActiveSpan('task', async (task) => {
      await asyncPool.query();
      task.end();
      for (const { name, parentSpanContext } of spans.getFinishedSpans()) {
        if (parentSpanContext?.spanId !== task.spanContext().spanId) continue;
        console.log(`span ${name}, under the task`);
      }
    });
  } finally {
    await asyncPool.close();
  }
});
