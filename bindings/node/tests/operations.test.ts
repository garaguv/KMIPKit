// Every operation, with every field: each request is built from
// crates/kmipkit-ffi/tests/operations.txt, sent to a server that compares it with the bytes Rust
// writes, and its answer read field by field.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';

import { rows } from './cases.ts';
import { closing, Server } from './server.ts';
import type { PollResponse, Receipt, Request, Response } from '../src/index.ts';
import * as k from '../src/index.ts';
import { camel, decode, hexOf, plain, valueOf } from './samples.ts';

type Line = [name: string, kind: string, value: string];
/** The fields a version has, those it refuses with what the error says, and why it refuses the
 * operation. */
interface Sample {
  lines: Line[];
  without: [line: Line, why: string][];
  refused?: string;
  payload?: string;
}
type Fields = Record<string, unknown>;
const VERSIONS = [k.Version.V2_0, k.Version.V2_1, k.Version.V3_0] as const;

/** The requests and the responses of a version, by operation. */
function samplesOf(version: k.Version): Record<'request' | 'response', Map<string, Sample>> {
  const number = `${String(version >> 8)}.${String(version & 0xff)}`;
  const all = { request: new Map<string, Sample>(), response: new Map<string, Sample>() };
  const file = new URL('../../../crates/kmipkit-ffi/tests/operations.txt', import.meta.url);
  let last: Sample = { lines: [], without: [] };
  let without: Line | undefined;
  for (const text of readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (text === '' || text.startsWith('#')) continue;
    if (text.startsWith('= ')) {
      last.payload = text.slice(2).toLowerCase();
    } else if (text.startsWith('[')) {
      const [operation, what, ...versions] = text.slice(1, -1).split(' ');
      last = { lines: [], without: [] };
      if (versions.includes(number)) all[what as 'request' | 'response'].set(operation!, last);
    } else if (text.startsWith('refused: ')) {
      const why = text.slice('refused: '.length);
      if (without) last.without.push([without, why]);
      else last.refused = why;
      without = undefined;
    } else {
      const [, refused, name, kind, value] = /^(without )?(\S+) (\S+) (.*)$/.exec(text)!;
      const line: Line = [name!, kind!, value!];
      if (refused) without = line;
      else last.lines.push(line);
    }
  }
  assert.equal(all.request.size, 66);
  assert.ok(all.response.size >= 50);
  return all;
}

const fieldsOf = (lines: Line[]): Fields =>
  Object.fromEntries(lines.map(([name, kind, value]) => [camel(name), valueOf(kind, value)]));

const classes = k as unknown as Record<
  string,
  (new (fields: Fields) => Request<Response>) & {
    fromPoll(polled: PollResponse, version: k.Version): Response;
    fromItem(payload: k.Item, version: k.Version): unknown;
    SPECIFICATION: { fields: readonly unknown[] };
  }
>;
const requestOf = (operation: string, lines: Line[]) =>
  new classes[`${operation}Request`]!(fieldsOf(lines));

/** Calls the method of the operation, with the fields as its arguments. */
function call(on: k.Client | k.AsyncPool | k.Batch, operation: string, lines: Line[]): unknown {
  const method = (on as unknown as Record<string, (...given: unknown[]) => unknown>)[
    operation[0]!.toLowerCase() + operation.slice(1)
  ]!;
  assert.ok(method, operation);
  const fields = fieldsOf(lines);
  // Those it takes on their own, by their names, before the others.
  const names = /^\w+\(([^)]*)\)/.exec(method.toString())![1]!.split(',');
  const alone = names.map((name) => name.trim()).filter((name) => /^(?!options)\w/.test(name));
  // It says the usage of each key by itself, and these fields have their own.
  if (alone.includes('purpose')) {
    const request = requestOf(operation, lines);
    return on instanceof k.Batch ? on.add(request) : on.send(request);
  }
  const given = alone.map((name) => {
    assert.ok(name in fields, `${operation}: ${name}`);
    const value = fields[name];
    Reflect.deleteProperty(fields, name);
    return value;
  });
  return method.call(on, ...given, fields);
}

function check(operation: string, sample: Sample, response: unknown): void {
  const type = classes[`${operation}Response`]!;
  assert.ok(response instanceof type, operation);
  assert.equal(type.SPECIFICATION.fields.length, sample.lines.length + sample.without.length);
  const read = response as unknown as Fields;
  for (const [name, value] of Object.entries(fieldsOf(sample.lines))) {
    assert.deepEqual(plain(read[name]), plain(value), `${operation}.${name}`);
  }
  for (const [[name]] of sample.without) {
    const value = read[camel(name)];
    assert.ok(!value || (value as unknown[]).length === 0, `${operation}.${name}`);
  }
  assert.deepEqual(plain(read['extensions']), plain([k.Item.integer(0x540001, 7)]), operation);
}

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());
const optionsOf = async (version: k.Version, encoding: k.Encoding = k.Encoding.TTLV) =>
  server.options({ port: await server.another('operations'), version, encoding });

test('common_operations_in_every_form', async () => {
  for (const version of VERSIONS) {
    const { request, response } = samplesOf(version);
    const options = await optionsOf(version);
    const client = closing(await k.Client.connect(options));
    const pool = closing(await k.Pool.connect(options, 1));
    const calls = closing(await k.AsyncPool.connect(options, 4));
    for (const [operation, sample] of response) {
      const { lines } = request.get(operation)!;
      check(operation, sample, await call(client, operation, lines));
      check(operation, sample, await pool.send(requestOf(operation, lines)));
      const batch = client.batch();
      const receipts = [
        call(batch, operation, lines) as Receipt<Response>,
        batch.add(requestOf(operation, lines)),
      ];
      const results = await batch.send();
      for (const receipt of receipts) check(operation, sample, results.get(receipt));
    }
    const names = [...response.keys()];
    const answers = await Promise.all(
      names.map((name) => call(calls, name, request.get(name)!.lines)),
    );
    for (const [at, name] of names.entries()) check(name, response.get(name)!, answers[at]);
  }
});

test('common_operations_refused_by_a_version', async () => {
  let refused = 0;
  for (const version of VERSIONS) {
    const client = closing(await k.Client.connect(await optionsOf(version)));
    for (const [operation, { lines, without, refused: whole }] of samplesOf(version).request) {
      const wrong: [Line[], string][] = without.map(([line, why]) => [[...lines, line], why]);
      if (whole !== undefined) wrong.splice(0, wrong.length, [lines, whole]);
      for (const [given, why] of wrong) {
        await assert.rejects(
          () => Promise.resolve().then(() => call(client, operation, given)),
          (error) => error instanceof k.InvalidRequest && error.message.includes(why),
          `${operation}: ${why}`,
        );
        refused += 1;
      }
    }
  }
  assert.ok(refused > 20, String(refused));
});

test('common_operations_without_an_identifier', async () => {
  for (const version of VERSIONS) {
    const { request } = samplesOf(version);
    for (const [operation] of rows('operations_without_an_identifier')) {
      const { lines } = request.get(operation!)!;
      const without = lines.filter(([name]) => name !== 'unique_identifier');
      assert.equal(without.length, lines.length - 1, operation);
      const sent: k.Item[] = [];
      const exchange = async (message: Buffer) => {
        sent.push(k.Item.decode(message));
        return (await k.respond({}, message)).response;
      };
      const client = closing(await k.Client.over({ exchange }, version));
      const asked = client.send(requestOf(operation!, without));
      if (version === k.Version.V3_0) {
        await assert.rejects(
          asked,
          (error) =>
            error instanceof k.InvalidRequest && error.message.includes('Unique Identifier'),
          operation,
        );
        assert.equal(sent.length, 0, operation);
      } else {
        // The server in memory has none of them.
        await assert.rejects(asked, k.KmipServerError, operation);
        const payload = sent[0]!.child(k.Tag.BATCH_ITEM)!.child(k.Tag.REQUEST_PAYLOAD)!;
        assert.equal(payload.child(k.Tag.UNIQUE_IDENTIFIER), null, operation);
      }
    }
  }
});

test('common_operations_in_json_and_xml', async () => {
  for (const version of VERSIONS) {
    const { request, response } = samplesOf(version);
    for (const encoding of [k.Encoding.JSON, k.Encoding.XML]) {
      const client = closing(await k.Client.connect(await optionsOf(version, encoding)));
      for (const [operation, sample] of response) {
        check(operation, sample, await call(client, operation, request.get(operation)!.lines));
      }
    }
  }
});

test('common_operations_polled', async () => {
  for (const version of VERSIONS) {
    const client = closing(await k.Client.connect(await optionsOf(version)));
    for (const [operation, sample] of samplesOf(version).response) {
      if (operation === 'Poll') continue;
      const value = Buffer.from(operation);
      const polled = await client.poll({ asynchronousCorrelationValue: value });
      check(operation, sample, classes[`${operation}Response`]!.fromPoll(polled, version));
    }
  }
});

test('common_operations_as_items', () => {
  for (const version of VERSIONS) {
    const samples = samplesOf(version);
    for (const [what, name] of [
      ['request', 'Request'],
      ['response', 'Response'],
    ] as const) {
      for (const [operation, { lines, payload, refused }] of samples[what]) {
        if (refused !== undefined) continue;
        const made = [classes[`${operation}${name}`]!.fromItem(decode(payload!), version)];
        if (what === 'request') made.push(requestOf(operation, lines));
        for (const each of made) {
          const item = (each as { toItem(version: k.Version): k.Item }).toItem(version);
          assert.equal(hexOf(item), payload, `${operation} ${what}`);
        }
      }
    }
  }
});
