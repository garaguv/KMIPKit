/**
 * Metrics and spans of every call through the OpenTelemetry API: install `@opentelemetry/api`
 * (docs/node/telemetry.md in the repository).
 *
 * `Telemetry` turns the events of a client's trace into OpenTelemetry metrics and spans, made with the
 * providers the program registered (or given). Without an SDK they go nowhere and cost almost nothing:
 *
 *     import { Telemetry } from 'kmipkit/telemetry';
 *
 *     const telemetry = new Telemetry();
 *     const pool = await AsyncPool.connect({ host: 'kms.example.com', trace: telemetry.trace }, 4);
 *     telemetry.observePool('kms', pool);
 *
 * @module
 */

import type { Histogram, Meter, MeterProvider, Tracer, TracerProvider } from '@opentelemetry/api';
import { metrics, SpanKind, SpanStatusCode, trace } from '@opentelemetry/api';

import { EventKind, Status } from './constants.ts';
import { constantName } from './errors.ts';
import { libraryVersion } from './item.ts';
import { LibraryError } from './native.ts';
import type { Event, Trace } from './options.ts';
import type { AsyncPool, Pool } from './pool.ts';

const SCOPE = 'kmipkit';

// The bounds of the histograms' buckets, in seconds: those OpenTelemetry's
// conventions give for rpc.client.call.duration. The SDK's own are for
// milliseconds, and would put every call in the first bucket.
const SECONDS = [
  0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
  30, 60,
];

/** How many connections a pool has now; `used` is null if the library does not say. */
interface Now {
  used: number | null;
  idle: number;
  most: number;
}

/** Makes OpenTelemetry metrics and spans of a client's events. `trace` is the trace function
 * (`Options.trace`); a program that also wants the trace calls it from its own. */
export class Telemetry {
  readonly #meter: Meter;
  readonly #tracer: Tracer;
  readonly #calls: Histogram;
  readonly #waits: Histogram;
  #pools: { name: string; pool: WeakRef<Pool | AsyncPool> }[] = [];
  #observing = false;

  /** The instruments, made with the given providers or the global ones. Their meter and their tracer
   * have the version of the library. */
  constructor(providers: { meterProvider?: MeterProvider; tracerProvider?: TracerProvider } = {}) {
    this.#meter = (providers.meterProvider ?? metrics.getMeterProvider()).getMeter(
      SCOPE,
      libraryVersion(),
    );
    this.#tracer = (providers.tracerProvider ?? trace.getTracerProvider()).getTracer(
      SCOPE,
      libraryVersion(),
    );
    this.#calls = this.#meter.createHistogram('rpc.client.call.duration', {
      unit: 's',
      description: 'How long each KMIP call took, retries included.',
      advice: { explicitBucketBoundaries: SECONDS },
    });
    this.#waits = this.#meter.createHistogram('kmip.client.connection.wait_time', {
      unit: 's',
      description: 'How long a call waited for a connection of a full pool.',
      advice: { explicitBucketBoundaries: SECONDS },
    });
  }

  /** Records one event: a call is a measure of `rpc.client.call.duration` and a span; a wait for a
   * pool, a measure of `kmip.client.connection.wait_time`. Other events are not used. */
  readonly trace: Trace = (event: Event) => {
    if (event.kind === EventKind.POOL_WAITED) {
      this.#waits.record(event.durationUs / 1e6);
      return;
    }
    if (event.kind !== EventKind.CALL) return;
    const attributes: Record<string, string> = {
      'rpc.system.name': 'kmip',
      'rpc.method': event.operation ?? '',
    };
    const failed =
      event.errorKind === null ? null : (constantName(Status, event.errorKind) ?? 'INTERNAL');
    if (failed !== null) attributes['error.type'] = failed;
    const measured = { ...attributes };
    if (event.resultReason !== null) {
      attributes['kmip.result_reason'] = event.resultReason;
      // A number KMIP does not name (0x80000001) is the server's to choose, and each value of an
      // attribute is one more series that a backend keeps.
      const named = !event.resultReason.startsWith('0x');
      measured['kmip.result_reason'] = named ? event.resultReason : '_OTHER';
    }
    this.#calls.record(event.durationUs / 1e6, measured);
    const end = Date.now();
    const span = this.#tracer.startSpan(`KMIP ${event.operation ?? ''}`, {
      kind: SpanKind.CLIENT,
      attributes,
      startTime: end - event.durationUs / 1000,
    });
    if (failed !== null) span.setStatus({ code: SpanStatusCode.ERROR, message: failed });
    span.end(end);
  };

  /** Reports the connections of `pool` while it is alive and open, as `kmip.client.connection.count`
   * (`used` and `idle`) and `kmip.client.connection.max`, with `kmip.pool.name`. The gauges do not keep
   * the pool alive. A pool is reported once: observed again, under its last name. Returns the
   * function that stops the reports. */
  observePool(name: string, pool: Pool | AsyncPool): () => void {
    if (!this.#observing) {
      this.#makeGauges();
      this.#observing = true;
    }
    const entry = { name, pool: new WeakRef(pool) };
    this.#pools = this.#pools.filter((each) => each.pool.deref() !== pool);
    this.#pools.push(entry);
    return () => {
      this.#pools = this.#pools.filter((each) => each !== entry);
    };
  }

  #makeGauges(): void {
    this.#meter
      .createObservableUpDownCounter('kmip.client.connection.count', {
        unit: '{connection}',
        description: 'Connections of a pool, used or idle.',
      })
      .addCallback((result) => {
        this.#observe((name, { used, idle }) => {
          for (const [state, count] of [
            ['used', used],
            ['idle', idle],
          ] as const) {
            if (count === null) continue;
            result.observe(count, {
              'kmip.pool.name': name,
              'kmip.client.connection.state': state,
            });
          }
        });
      });
    this.#meter
      .createObservableUpDownCounter('kmip.client.connection.max', {
        unit: '{connection}',
        description: 'The most connections a pool opens.',
      })
      .addCallback((result) => {
        this.#observe((name, { most }) => {
          result.observe(most, { 'kmip.pool.name': name });
        });
      });
  }

  #observe(report: (name: string, now: Now) => void): void {
    this.#pools = this.#pools.filter((each) => each.pool.deref() !== undefined);
    for (const { name, pool } of this.#pools) {
      const alive = pool.deref();
      if (alive === undefined || alive.closed) continue;
      let used: number | null = null;
      try {
        used = alive.inUse;
      } catch (error) {
        if (!(error instanceof LibraryError)) throw error;
      }
      report(name, { used, idle: alive.idle, most: alive.size });
    }
  }
}
