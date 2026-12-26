// The other side: what a server sends, through a listener and through a
// transport of the program.

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect } from 'node:net';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { closing, Server } from './server.ts';
import * as k from '../src/index.ts';
import { lib } from '../src/native.ts';

const { Client, Listener, Tag, Version } = k;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

const key = () =>
  k.symmetricKey({
    keyFormatType: k.KeyFormatType.RAW,
    keyMaterial: Buffer.alloc(16, 7),
    cryptographicAlgorithm: k.CryptographicAlgorithm.AES,
    cryptographicLength: 128,
  });

function handler() {
  const puts: string[] = [];
  const messages: k.Version[] = [];
  const received: k.Handler = {
    async onPut({ uniqueIdentifier, object }) {
      await sleep(1);
      assert.equal(object!.tag, Tag.SYMMETRIC_KEY);
      if (uniqueIdentifier === 'refuse-me') {
        throw new k.Refusal(k.ResultReason.PERMISSION_DENIED, 'not this one');
      }
      if (uniqueIdentifier === 'broken') throw new Error('a secret of the program');
      puts.push(String(uniqueIdentifier));
    },
    onQuery: (_, version, response) => {
      assert.equal(version, Version.V2_1);
      // eslint-disable-next-line @typescript-eslint/no-misused-spread
      return new k.QueryResponse({ ...response, vendorIdentification: 'serve.test.ts' });
    },
    onMessage: (version) => messages.push(version),
  };
  return { puts, messages, received };
}

async function sendAsServer(client: k.Client, puts: string[]) {
  const put = (uniqueIdentifier: string) =>
    client.put({ uniqueIdentifier, putFunction: k.PutFunction.NEW, object: key() });
  await put('pushed-key');
  assert.deepEqual(puts, ['pushed-key']);
  await assert.rejects(put('refuse-me'), {
    name: 'ServerError',
    resultReason: k.ResultReason.PERMISSION_DENIED,
    resultMessage: 'not this one',
  });
  const warned = new Promise<Error>((done) => process.once('warning', done));
  await assert.rejects(put('broken'), {
    resultReason: k.ResultReason.GENERAL_FAILURE,
    resultMessage: 'the client failed to handle the request',
  });
  assert.match((await warned).message, /a secret of the program/);
  // No function for it: not supported.
  await assert.rejects(client.notify({ uniqueIdentifier: 'pushed-key' }), k.ServerError);
  const { vendorIdentification } = await client.query({
    queryFunctions: [k.QueryFunction.QUERY_SERVER_INFORMATION],
  });
  assert.equal(vendorIdentification, 'serve.test.ts');
}

test('a transport of the program, straight into a handler', async () => {
  const { puts, messages, received } = handler();
  const sent: Buffer[] = [];
  let closed = 0;
  const transport: k.Transport = {
    async exchange(request) {
      sent.push(request);
      return (await k.respond(received, request)).response;
    },
    close() {
      closed += 1;
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  await sendAsServer(client, puts);
  while (messages.length === 0) await sleep(5);
  assert.deepEqual(new Set(messages), new Set([Version.V2_1]));
  const query = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  await client.send(query, { clientCorrelationValue: 'order-1234' });
  assert.ok(sent.at(-1)!.includes('order-1234'));
  // A transport of the program cannot limit the time of one exchange.
  const before = sent.length;
  await assert.rejects(client.send(query, { exchangeTimeoutMs: 1000 }), /cannot limit/);
  assert.equal(sent.length, before);
  const credential = k.Item.structure(
    Tag.CREDENTIAL,
    k.Item.enumeration(Tag.CREDENTIAL_TYPE, k.CredentialType.USERNAME_AND_PASSWORD),
    k.Item.structure(Tag.CREDENTIAL_VALUE, k.Item.text(Tag.USERNAME, 'alice')),
  );
  assert.equal(await client.removeCredential(credential), false);
  await client.addCredential(credential);
  assert.equal(await client.removeCredential(credential), true);
  await client.close();
  while (closed === 0) await sleep(5);
  assert.equal(closed, 1);
});

test('a transport in each encoding, with its TLS, limits and the requests of the server', async () => {
  const query = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  const tlsDetails = { version: 'TLSv1.3', cipherSuite: null, group: 'X25519MLKEM768' };
  const rewritten = (from: k.Encoding, message: Buffer, to: k.Encoding) =>
    k.Item.decode(message, from).encode(to);
  for (const [encoding, first] of [
    [k.Encoding.TTLV, 0x42],
    [k.Encoding.JSON, 0x7b],
    [k.Encoding.XML, 0x3c],
  ] as const) {
    let last: Buffer = Buffer.alloc(0);
    const carried: k.Transport = {
      encoding,
      tlsDetails,
      async exchange(request) {
        last = request;
        const ttlv = rewritten(encoding, request, k.Encoding.TTLV);
        const { response } = await k.respond({}, ttlv);
        return rewritten(k.Encoding.TTLV, response, encoding);
      },
    };
    const pool = closing(await k.AsyncPool.over(carried, Version.V2_1));
    await pool.send(query);
    assert.equal(last[0], first);
    assert.deepEqual(pool.tlsDetails(), tlsDetails);

    const plain = closing(await Client.over(carried, Version.V2_1));
    assert.deepEqual(await plain.tlsDetails(), tlsDetails);
    // One that says no more can do neither.
    await assert.rejects(plain.send(query, { exchangeTimeoutMs: 1000 }), k.ConfigurationError);
    await assert.rejects(plain.serve({}), k.ConfigurationError);

    const limits: number[] = [];
    let toCome = 2;
    const replies: Buffer[] = [];
    const whole: k.Transport = {
      ...carried,
      limitNextExchange: (timeoutMs) => limits.push(timeoutMs) > 0,
      // What the client sent last, as if the server sent it; then, the end.
      receive: () => (toCome-- > 0 ? last : null),
      reply(response) {
        if (toCome < 0) throw new Error('the tunnel is down');
        replies.push(rewritten(encoding, response, k.Encoding.TTLV));
      },
    };
    const client = closing(await Client.over(whole, Version.V2_1));
    await client.send(query, { exchangeTimeoutMs: 1500 });
    await client.send(query, { exchangeTimeoutMs: -1 });
    assert.deepEqual(limits, [1500, -1]);
    assert.equal(await client.serve({}), k.ServeEnd.CLOSED);
    assert.equal(replies.length, 2);

    const broken = { ...whole, receive: () => last };
    const failing = closing(await Client.over(broken, Version.V2_1));
    await assert.rejects(failing.serve({}), (error) => {
      assert.ok(error instanceof k.ConnectionFailure, String(error));
      assert.match(error.message, /the tunnel is down/);
      return true;
    });
  }
});

test('a transport that fails, or answers something else', async () => {
  const cases: [(request: Buffer) => unknown, RegExp][] = [
    [() => Promise.reject(new Error('the tunnel is down')), /the tunnel is down/],
    [() => 'text', /string/],
    [() => undefined, /undefined/],
  ];
  for (const [exchange, said] of cases) {
    let closed = 0;
    const transport = { exchange, close: () => void (closed += 1) } as never as k.Transport;
    for (const make of [Client, k.AsyncPool]) {
      closed = 0;
      const client = closing(await make.over(transport, Version.V2_1));
      await assert.rejects(client.discoverVersions(), (error) => {
        assert.ok(error instanceof k.ConnectionFailure, String(error));
        assert.match(error.message, said);
        return true;
      });
      while (closed === 0) await sleep(5);
      // It is not used again.
      await assert.rejects(client.discoverVersions(), k.ConnectionFailure);
    }
  }
});

test('a signal cancels a request of an AsyncPool', { timeout: 30_000 }, async () => {
  let closed = 0;
  let asked = 0;
  const aborted = Promise.withResolvers<void>();
  const sent = Promise.withResolvers<void>();
  const pool = closing(
    await k.AsyncPool.over(
      {
        exchange: (_, signal) => {
          asked += 1;
          sent.resolve();
          signal.addEventListener('abort', () => aborted.resolve());
          return new Promise(() => {});
        },
        close: () => void (closed += 1),
      },
      Version.V2_1,
    ),
  );
  const [underWay, waiting] = [new AbortController(), new AbortController()];
  const first = pool.discoverVersions({ call: { signal: underWay.signal } });
  await sent.promise;
  const others = [
    pool.locate({ call: { signal: waiting.signal } }),
    pool.detectProfile({ signal: waiting.signal }),
    pool.sendBatch(batchOfOne(), { signal: waiting.signal }),
    pool.retire('a-key', k.revocationReason(k.RevocationReasonCode.CESSATION_OF_OPERATION), null, {
      signal: waiting.signal,
    }),
  ];
  waiting.abort(new Error('not needed'));
  // All at once: one rejected before it is awaited would fail the test.
  await Promise.all(others.map((other) => assert.rejects(other, /not needed/)));
  assert.equal(closed, 0);
  underWay.abort();
  await assert.rejects(first, { name: 'AbortError' });
  await aborted.promise;
  while (closed === 0) await sleep(5);
  assert.equal(asked, 1);
  // Aborted before, it is not given to the pool; and a client has nothing to stop.
  await assert.rejects(pool.locate({ call: { signal: underWay.signal } }), { name: 'AbortError' });
  const client = closing(await Client.connect(server.options()));
  await assert.rejects(client.locate({ call: { signal: waiting.signal } }), /exchangeTimeoutMs/);
});

const batchOfOne = () => {
  const batch = new k.Batch();
  batch.add(new k.LocateRequest());
  return batch;
};

const listening = (more: Partial<k.ListenerOptions> = {}): k.ListenerOptions => ({
  address: '127.0.0.1:0',
  certificateFile: server.file('server.pem'),
  keyFile: server.file('server.key'),
  caFile: server.file('ca.pem'),
  timeoutMs: 10_000,
  ...more,
});

test('a listener', async () => {
  const { puts, received } = handler();
  const listener = closing(await Listener.bind(listening()));
  const accepting = listener.accept();
  const client = closing(
    await Client.connect(server.options({ port: listener.port, versions: [Version.V2_1] })),
  );
  const connection = closing(await accepting);
  assert.match(connection.peer!, /^127\.0\.0\.1:/);
  assert.ok(connection.peerCertificate!.length > 100);
  const served = connection.serve(received);
  await sendAsServer(client, puts);
  await client.close();
  assert.equal(await served, k.ServeEnd.CLOSED);
});

test('a silent server holds no other: the handshakes are apart', async () => {
  const listener = closing(await Listener.bind(listening()));
  assert.equal(listener.address, `127.0.0.1:${listener.port}`);
  const silent = connect(listener.port, '127.0.0.1');
  await once(silent, 'connect');
  const first = await listener.incoming();
  assert.equal(first.peer, `127.0.0.1:${silent.localPort}`);
  const connecting = Client.connect(
    server.options({ port: listener.port, versions: [Version.V2_1] }),
  );
  const second = await listener.incoming();
  assert.equal(second.closed, false);
  const connection = closing(await second.handshake());
  assert.equal(second.closed, true);
  closing(await connecting);
  assert.equal(connection.peer, second.peer);
  second.close();
  await assert.rejects(second.handshake(), k.StateError);
  assert.equal(first.closed, false);
  first.close();
  assert.equal(first.closed, true);
  await assert.rejects(first.handshake(), k.StateError);
  silent.destroy();
});

test('what a connection says of its server is read before it is served', async (t) => {
  const { puts, received } = handler();
  const listener = closing(await Listener.bind(listening()));
  const accepting = listener.accept();
  const client = closing(
    await Client.connect(server.options({ port: listener.port, versions: [Version.V2_1] })),
  );
  const connection = closing(await accepting);
  // A thread of the library has the connection until `serve` ends: it is for one at a time.
  const asked = (['kmip_connection_peer', 'kmip_connection_peer_certificate'] as const).map(
    (name) => t.mock.method(lib(), name),
  );
  const served = connection.serve(received);
  assert.match(connection.peer!, /^127\.0\.0\.1:/);
  assert.ok(connection.peerCertificate!.length > 100);
  await sendAsServer(client, puts);
  await client.close();
  await served;
  assert.deepEqual(
    asked.map((each) => each.mock.callCount()),
    [0, 0],
  );
});

test('closing interrupts an accept and a serve that wait', async () => {
  const listener = await Listener.bind(listening());
  const accepting = listener.accept();
  const client = closing(
    await Client.connect(server.options({ port: listener.port, versions: [Version.V2_1] })),
  );
  assert.ok(!client.closed);
  const connection = await accepting;
  const serving = assert.rejects(connection.serve({}), k.ConnectionFailure);
  await sleep(30);
  await connection.close();
  await serving;
  const waiting = assert.rejects(listener.accept(), k.ListenerClosed);
  await sleep(30);
  assert.ok(connection.closed && !listener.closed);
  await listener.close();
  assert.ok(listener.closed);
  await waiting;
  await assert.rejects(listener.accept(), k.ListenerClosed);
});

test('an accept gives up when told, and the listener is still good', async () => {
  const listener = closing(await Listener.bind(listening({ acceptTimeoutMs: 30 })));
  await assert.rejects(listener.accept(), k.TimeoutFailure);
  await assert.rejects(listener.accept(), k.TimeoutFailure);
  await assert.rejects(Listener.bind(listening({ cipherList: 'nonsense' })), k.ConfigurationError);
  await assert.rejects(Listener.bind({ ...listening(), nope: 1 } as never), /nope/);
});

test('the size of a message', () => {
  const header = Buffer.from('42007b010000001042', 'hex');
  assert.equal(k.messageLength(header), 24);
  assert.equal(k.messageLength(header, 24), 24);
  assert.throws(() => k.messageLength(header, 23), k.KmipError);
  assert.throws(() => k.messageLength(header.subarray(0, 7)), k.KmipError);
  header[3] = 2; // no structure
  assert.throws(() => k.messageLength(header), k.KmipError);
});

test('the message extensions of the server', async () => {
  const extension = (vendor: string, critical: boolean) =>
    k.Item.structure(
      Tag.MESSAGE_EXTENSION,
      k.Item.text(Tag.VENDOR_IDENTIFICATION, vendor),
      k.Item.boolean(Tag.CRITICALITY_INDICATOR, critical),
      k.Item.structure(Tag.VENDOR_EXTENSION, k.Item.text(Tag.COMMENT, 'ticket')),
    );
  // The answer to a Discover Versions with an extension of "acme" and one of `vendor`.
  const answered = async (handler: k.Handler, vendor: string, critical: boolean) => {
    const request = k.Item.structure(
      Tag.REQUEST_MESSAGE,
      k.Item.structure(
        Tag.REQUEST_HEADER,
        k.Item.protocolVersion(Version.V2_1),
        k.Item.integer(Tag.BATCH_COUNT, 1),
      ),
      k.Item.structure(
        Tag.BATCH_ITEM,
        k.Item.enumeration(Tag.OPERATION, k.Operation.DISCOVER_VERSIONS),
        k.Item.structure(Tag.REQUEST_PAYLOAD),
        extension('acme', true),
        extension(vendor, critical),
      ),
    ).encode();
    const { response } = await k.respond(handler, request);
    const item = k.Item.decode(response).child(Tag.BATCH_ITEM)!;
    return {
      reason: item.child(Tag.RESULT_REASON)?.getEnumeration(),
      extensions: item.children(Tag.MESSAGE_EXTENSION).map(String),
    };
  };
  const asked: unknown[] = [];
  const acme: k.Handler = {
    async onMessageExtension(operation, extension, version) {
      asked.push([operation, version]);
      await sleep(1);
      const vendor = extension.vendorIdentification;
      if (vendor === 'broken') throw new Error('a secret of the program');
      if (vendor !== 'acme') throw new k.Refusal(k.ResultReason.UNKNOWN_MESSAGE_EXTENSION);
      return extension;
    },
  };
  assert.deepEqual(await answered(acme, 'other', false), {
    reason: undefined,
    extensions: [String(extension('acme', true))],
  });
  assert.deepEqual(asked, Array(2).fill([k.Operation.DISCOVER_VERSIONS, Version.V2_1]));
  // One it does not understand and is critical refuses the message; so does a failure.
  const unknown = { reason: k.ResultReason.UNKNOWN_MESSAGE_EXTENSION, extensions: [] };
  assert.deepEqual(await answered(acme, 'other', true), unknown);
  assert.deepEqual(await answered(acme, 'broken', false), {
    reason: k.ResultReason.GENERAL_FAILURE,
    extensions: [],
  });
  // Without the function none is understood, and that of "acme" is critical.
  assert.deepEqual(await answered({}, 'other', false), unknown);
});
