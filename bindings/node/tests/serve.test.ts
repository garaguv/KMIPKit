// The other side: what a server sends, through a listener and through a
// transport of the program.

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { closing, Server } from './server.ts';
import * as k from '../src/index.ts';
import { lib, off } from '../src/native.ts';

const { Client, KeyPurpose, Listener, Tag, Version } = k;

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

test('a transport that sent nothing is kept', async () => {
  const query = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  const agreed = { version: 'TLSv1.3', cipherSuite: null, group: null };
  for (const make of [Client, k.AsyncPool]) {
    let down = true;
    let closed = false;
    let tlsDetails: k.TlsDetails | null = null;
    const limits: number[] = [];
    const over = closing(
      await make.over(
        {
          get tlsDetails() {
            return tlsDetails;
          },
          async exchange(request) {
            if (down) throw new k.ConfigurationError('the tunnel is not up yet');
            return (await k.respond({}, request)).response;
          },
          limitNextExchange: (timeoutMs) => limits.push(timeoutMs) > 0,
          close: () => {
            closed = true;
          },
        },
        Version.V2_1,
      ),
    );
    await assert.rejects(over.send(query), (error) => {
      assert.ok(error instanceof k.ConfigurationError, String(error));
      assert.match(error.message, /the tunnel is not up yet/);
      return error.nothingWasSent;
    });
    assert.ok(!closed);
    down = false;
    await over.send(query, { exchangeTimeoutMs: 1500 });
    assert.deepEqual(limits, [1500]);
    // Asked each time what TLS agreed on.
    assert.equal(await over.tlsDetails(), null);
    tlsDetails = agreed;
    assert.deepEqual(await over.tlsDetails(), agreed);
  }
});

test('a transport says the largest message it receives', async () => {
  let last: Buffer | null = null;
  let replies = 0;
  const small: k.Transport = {
    maxMessageSize: 40,
    async exchange(request) {
      last = request;
      return (await k.respond({}, request)).response;
    },
    receive: () => last,
    reply: () => void (replies += 1),
  };
  const client = closing(await Client.over(small, Version.V2_1));
  await client.query({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  await assert.rejects(client.serve({}), k.KmipError);
  assert.equal(replies, 0);
  await assert.rejects(Client.over({ ...small, maxDepth: -1 }, Version.V2_1), RangeError);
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

/** Whether an error is the one of a request that `by` cancelled. */
const cancelled = (by: AbortController, nothingWasSent: boolean) => (error: unknown) => {
  assert.ok(error instanceof k.CancelledError, String(error));
  assert.ok(error instanceof k.KmipLibraryError);
  assert.equal(error.name, 'CancelledError');
  assert.equal(error.code, 'KMIP_CANCELLED');
  assert.equal(error.cause, by.signal.reason);
  assert.equal(error.nothingWasSent, nothingWasSent);
  return true;
};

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
    batchOfOne(pool).send({ signal: waiting.signal }),
    pool.retire('a-key', k.revocationReason(k.RevocationReasonCode.CESSATION_OF_OPERATION), null, {
      signal: waiting.signal,
    }),
  ];
  waiting.abort(new Error('not needed'));
  // All at once: one rejected before it is awaited would fail the test.
  await Promise.all(others.map((other) => assert.rejects(other, cancelled(waiting, true))));
  assert.equal(closed, 0);
  underWay.abort();
  await assert.rejects(first, cancelled(underWay, false));
  await aborted.promise;
  while (closed === 0) await sleep(5);
  assert.equal(asked, 1);
  // Aborted before, it is not given to the pool; and a client has nothing to stop.
  await assert.rejects(
    pool.locate({ call: { signal: underWay.signal } }),
    cancelled(underWay, true),
  );
  const query = new k.DiscoverVersionsRequest();
  for (const check of ['validateRequest', 'previewRequest'] as const) {
    await pool[check](query, { signal: new AbortController().signal });
    await assert.rejects(
      pool[check](query, { signal: underWay.signal }),
      cancelled(underWay, true),
    );
    await assert.rejects(pool[check](query, { signal: 'stop' as never }), TypeError);
  }
  // Before anything else is looked at: also in a pool that is closed.
  const shut = await k.AsyncPool.over({ exchange: () => new Uint8Array() }, Version.V2_1);
  const left = batchOfOne(shut);
  await shut.close();
  for (const ended of [
    left.send({ signal: underWay.signal }),
    shut.detectProfile({ signal: underWay.signal }),
  ]) {
    await assert.rejects(ended, cancelled(underWay, true));
  }
  const client = closing(await Client.connect(server.options()));
  await assert.rejects(client.locate({ call: { signal: waiting.signal } }), /exchangeTimeoutMs/);
});

test('a signal stops a request whatever else it is told', { timeout: 30_000 }, async () => {
  let asked = 0;
  const pool = closing(
    await k.AsyncPool.over(
      {
        exchange: () => {
          asked += 1;
          return new Promise(() => {});
        },
      },
      Version.V2_1,
    ),
  );
  const last = new AbortController();
  const underWay = pool.discoverVersions({ call: { signal: last.signal } });
  while (asked === 0) await sleep(5);
  // One may still count for a moment after its promise was settled.
  const alone = async () => {
    while (pool.inFlight > 1) await sleep(1);
  };
  // Another listener lets nobody else hear of it.
  const stop = new AbortController();
  stop.signal.addEventListener('abort', (event) => event.stopImmediatePropagation());
  const waiting = pool.locate({ call: { signal: stop.signal } });
  stop.abort();
  await assert.rejects(waiting, cancelled(stop, true));
  await alone();
  // What is read of the call aborts it: nothing is given to the library.
  const inside = new AbortController();
  const call = {
    signal: inside.signal,
    get exchangeTimeoutMs() {
      inside.abort();
      return 1000;
    },
  };
  const late = pool.locate({ call });
  assert.equal(pool.inFlight, 1);
  await assert.rejects(late, cancelled(inside, true));
  // The same for an operation of a vendor.
  const vendor = new AbortController();
  vendor.signal.addEventListener('abort', (event) => event.stopImmediatePropagation());
  const sent = pool.sendOperation(0x80000001, [], {
    signal: vendor.signal,
    get exchangeTimeoutMs() {
      vendor.abort();
      return 1000;
    },
  });
  assert.equal(pool.inFlight, 1);
  await assert.rejects(sent, cancelled(vendor, true));
  const stopped = new AbortController();
  const vendors = pool.sendOperation(0x80000001, [], { signal: stopped.signal });
  assert.equal(pool.inFlight, 2);
  stopped.abort();
  await assert.rejects(vendors, cancelled(stopped, true));
  await alone();
  // Nor if nobody can listen to the signal: it would free what the library calls.
  const deaf = new AbortController();
  Object.defineProperty(deaf.signal, 'addEventListener', {
    value: () => {
      throw new Error('nobody listens');
    },
  });
  const unheard = pool.locate({ call: { signal: deaf.signal } });
  assert.equal(pool.inFlight, 1);
  await assert.rejects(unheard, /nobody listens/);
  last.abort();
  await assert.rejects(underWay, cancelled(last, false));
  assert.equal(asked, 1);
});

test('a request that failed before it was cancelled says why', async () => {
  const pool = closing(await k.AsyncPool.connect(server.options(), 1));
  const stop = new AbortController();
  const failing = pool.get('there-is-no-such-key', { call: { signal: stop.signal } });
  // The answer arrives while JavaScript does something else.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
  stop.abort();
  await assert.rejects(failing, (error) => {
    assert.ok(error instanceof k.ServerError, String(error));
    assert.equal(error.resultReason, k.ResultReason.ITEM_NOT_FOUND);
    return true;
  });
});

test('the settings of a call are read the same with a signal', async () => {
  class Checked {
    signal?: AbortSignal;
    get identifierCheck() {
      return k.IdentifierCheck.MATCH;
    }
  }
  const options = server.options({
    port: server.otherIdentifier,
    version: Version.V2_1,
    identifierCheck: k.IdentifierCheck.OFF,
  });
  const pool = closing(await k.AsyncPool.connect(options, 1));
  const { uniqueIdentifier } = await pool.createAesKey(256, KeyPurpose.ENCRYPT);
  const id = String(uniqueIdentifier);
  assert.equal((await pool.get(id)).uniqueIdentifier, `${id}-other`);
  const [plain, signalled] = [new Checked(), new Checked()];
  signalled.signal = new AbortController().signal;
  for (const call of [plain, signalled]) {
    await assert.rejects(pool.get(id, { call }), k.InvalidResponse);
  }
});

test('a handshake that does not start frees its connection', async () => {
  const listener = closing(await Listener.bind(listening()));
  const socket = connect(listener.port, '127.0.0.1');
  await once(socket, 'connect');
  const incoming = await listener.incoming();
  const calls = off() as { kmip_incoming_handshake: unknown };
  const real = calls.kmip_incoming_handshake;
  calls.kmip_incoming_handshake = () => Promise.reject(new Error('no more threads'));
  try {
    await assert.rejects(incoming.handshake(), /no more threads/);
  } finally {
    calls.kmip_incoming_handshake = real;
  }
  // Closed by the library: the other side sees the end.
  socket.resume();
  await once(socket, 'close', { signal: AbortSignal.timeout(10_000) });
});

const batchOfOne = (pool: k.AsyncPool) => {
  const batch = pool.batch();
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
  const listener = closing(
    await Listener.bind(listening({ caFile: null, caFiles: [server.file('ca.pem')] })),
  );
  const accepting = listener.accept();
  const client = closing(
    await Client.connect(server.options({ port: listener.port, version: Version.V2_1 })),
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
  const connecting = Client.connect(server.options({ port: listener.port, version: Version.V2_1 }));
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
    await Client.connect(server.options({ port: listener.port, version: Version.V2_1 })),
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
    await Client.connect(server.options({ port: listener.port, version: Version.V2_1 })),
  );
  assert.ok(!client.closed);
  const connection = await accepting;
  const serving = assert.rejects(
    connection.serve({}),
    (error) => error instanceof k.ConnectionFailure && error.closedHere,
  );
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

test('an accept that does not wait', { timeout: 20_000 }, async () => {
  for (const acceptTimeoutMs of [0, 0n]) {
    const listener = closing(await Listener.bind(listening({ acceptTimeoutMs })));
    await assert.rejects(listener.accept(), k.TimeoutFailure);
  }
});

/** A connection of a listener, and the client at its other side. */
async function connected() {
  const listener = closing(await Listener.bind(listening()));
  const accepting = listener.accept();
  const client = closing(
    await Client.connect(server.options({ port: listener.port, version: Version.V2_1 })),
  );
  return { listener, client, connection: closing(await accepting) };
}

test('receive and reply, one by one', { timeout: 30_000 }, async () => {
  const { client, connection } = await connected();
  const serving = (async () => {
    let answered = 0;
    for (let request; (request = await connection.receive()) !== null; answered += 1) {
      const { response } = await k.respond({}, request);
      const sent = connection.reply(response);
      // It was copied: the program may erase it at once.
      response.fill(0);
      await sent;
    }
    return answered;
  })();
  for (const _ of [1, 2])
    await client.query({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  await client.close();
  assert.equal(await serving, 2);
});

test('common_listener_that_reads_what_it_cannot', { timeout: 60_000 }, async () => {
  const refused = '400:text/plain 400:text/plain 200:application/octet-stream';
  for (const [what, answers, handOverUnreadable] of [
    ['unreadable', '200:application/json 200:text/xml 200:application/octet-stream', true],
    ['unreadable', refused, false],
    ['head', '400:text/plain', false],
    ['large', '413:text/plain', false],
  ] as const) {
    const listener = closing(await Listener.bind(listening({ https: true, handOverUnreadable })));
    const posting = server.say(`posts ${listener.port} ${what}`, 'posts');
    const connection = closing(await listener.accept());
    assert.equal(connection.encoding, k.Encoding.TTLV);
    const inside: k.Encoding[] = [];
    const asks: k.Handler = { onMessage: () => void inside.push(connection.encoding) };
    if (handOverUnreadable) {
      // What cannot be read is answered as what is not KMIP.
      const { response } = await k.respond({}, Buffer.alloc(1));
      await assert.rejects(
        connection.serve(asks),
        (error) => error instanceof k.InvalidResponse && !error.message.includes('secret'),
      );
      assert.equal(connection.encoding, k.Encoding.JSON);
      await connection.reply(response);
      await assert.rejects(connection.receive(), k.InvalidResponse);
      assert.equal(connection.encoding, k.Encoding.XML);
      await connection.reply(response);
    }
    if (what === 'unreadable') {
      assert.equal(await connection.serve(asks), k.ServeEnd.CLOSED);
      assert.deepEqual(inside, [k.Encoding.TTLV]);
    } else {
      await assert.rejects(connection.receive(), k.HttpError);
      assert.equal(await connection.receive(), null);
    }
    assert.equal(await posting, answers);
    await connection.close();
    assert.throws(() => connection.encoding, k.StateError);
  }
});

test('common_listener_behind_a_balancer', { timeout: 60_000 }, async () => {
  const header = Buffer.from('0d0a0d0a000d0a515549540a2111000cc0000207c00002019d781640', 'hex');
  for (const [what, answers, failure] of [
    ['balanced', '200:application/octet-stream', undefined],
    ['cut', 'closed', k.ConnectionFailure],
    ['slow', 'closed', k.TimeoutFailure],
  ] as const) {
    const handshakeTimeoutMs = what === 'slow' ? 300 : undefined;
    const listener = closing(await Listener.bind(listening({ https: true, handshakeTimeoutMs })));
    const posting = server.say(`posts ${listener.port} ${what}`, 'posts');
    const incoming = await listener.incoming();
    assert.ok(Number.isInteger(incoming.socket) && incoming.socket >= 0);
    assert.equal((await incoming.readExactly(0)).length, 0);
    await assert.rejects(incoming.readExactly(-1), RangeError);
    if (failure === undefined) {
      const start = await incoming.readExactly(16);
      const rest = await incoming.readExactly(start.readUInt16BE(14));
      assert.deepEqual(Buffer.concat([start, rest]), header);
      const connection = closing(await incoming.handshake());
      assert.equal(await connection.serve({}), k.ServeEnd.CLOSED);
    } else {
      // Closed during the read: it is freed when that ends.
      const reading = assert.rejects(incoming.readExactly(16), failure);
      await sleep(10);
      incoming.close();
      assert.ok(incoming.closed);
      await reading;
    }
    await assert.rejects(incoming.readExactly(1), k.StateError);
    assert.throws(() => incoming.socket, k.StateError);
    assert.equal(await posting, answers);
  }
});

const posted = '200:application/octet-stream';

/** What a client that posts to the listener is answered, and the failure of accepting it. */
async function post(listener: k.Listener, what = 'once'): Promise<[string, string]> {
  const posting = server.say(`posts ${listener.port} ${what}`, 'posts');
  let refused = '';
  try {
    const connection = closing(await listener.accept());
    assert.equal(await connection.serve({}), k.ServeEnd.CLOSED);
  } catch (error) {
    assert.ok(error instanceof k.TlsError, String(error));
    refused = String(error);
  }
  return [await posting, refused];
}

// The client of the tests has the Common Name `client`, and no host name.
test('common_listener_that_knows_its_servers', { timeout: 60_000 }, async () => {
  for (const serverNames of [['client'], ['kms.example.com', 'client']]) {
    const options = listening({ https: true, serverNames, allowCommonName: true });
    assert.deepEqual(await post(closing(await Listener.bind(options))), [posted, '']);
  }
  for (const [name, allowCommonName, why] of [
    ['kms.example.com', true, /hostname mismatch/i],
    ['client', false, /Subject Alternative Name/],
  ] as const) {
    const options = listening({ https: true, serverNames: [name], allowCommonName });
    const [answer, refused] = await post(closing(await Listener.bind(options)));
    assert.equal(answer, 'closed');
    assert.match(refused, why);
  }
  await assert.rejects(Listener.bind(listening({ serverNames: 'client' as never })), TypeError);
});

// The file of the lists is read again for each connection.
test('common_listener_that_looks_for_what_was_revoked', { timeout: 60_000 }, async () => {
  const none = readFileSync(server.file('ca.crl'));
  const revoked = readFileSync(server.file('revoked.crl'));
  const crlFile = server.file('listener.crl');
  writeFileSync(crlFile, none);
  const listener = closing(await Listener.bind(listening({ https: true, crlFile })));
  assert.deepEqual(await post(listener), [posted, '']);
  writeFileSync(crlFile, revoked);
  const [answer, refused] = await post(listener);
  assert.equal(answer, 'closed');
  assert.match(refused, /certificate revoked/);
  writeFileSync(crlFile, none);
  assert.deepEqual(await post(listener), [posted, '']);
  for (const [lists, expected] of [
    [{ crlPem: none }, posted],
    [{ crlPem: revoked }, 'closed'],
    [{ crlFiles: [server.file('ca.crl')] }, posted],
    [{ crlFiles: [server.file('revoked.crl')] }, 'closed'],
  ] as const) {
    const another = closing(await Listener.bind(listening({ https: true, ...lists })));
    assert.equal((await post(another))[0], expected);
  }
  const caPem = Buffer.concat([readFileSync(server.file('ca.pem')), none]);
  await assert.rejects(
    Listener.bind(listening({ caFile: null, caPem })),
    (error) => error instanceof k.ConfigurationError && error.values?.setting === 'ca_pem',
  );
});

// A connection that says nothing, and one that posts beside it.
test('common_listener_that_nobody_holds', { timeout: 60_000 }, async () => {
  const listener = closing(await Listener.bind(listening({ https: true })));
  assert.deepEqual(await post(listener, 'silent'), [posted, '']);
  const one = closing(
    await Listener.bind(
      listening({
        https: true,
        maxHandshakes: 1,
        maxHandshakesPerAddress: 1,
        acceptTimeoutMs: 300,
      }),
    ),
  );
  let answer = '';
  const posting = server.say(`posts ${one.port} silent`, 'posts').then((said) => (answer = said));
  while (answer === '') {
    // Its time ends, or the handshake of the one that says nothing.
    await assert.rejects(
      one.accept(),
      (error) => error instanceof k.TimeoutFailure || error instanceof k.TlsError,
    );
  }
  assert.equal(await posting, 'closed');
});

// A request of more items than the listener takes, and the same with no such limit.
test('common_listener_that_takes_so_many_items', { timeout: 60_000 }, async () => {
  for (const maxMessageItems of [2, 0]) {
    const listener = closing(await Listener.bind(listening({ https: true, maxMessageItems })));
    const posting = server.say(`posts ${listener.port} once`, 'posts');
    const connection = closing(await listener.accept());
    const heard: number[] = [];
    const handler: k.Handler = { onMessage: (version) => void heard.push(version) };
    assert.equal(await connection.serve(handler), k.ServeEnd.CLOSED);
    assert.equal(await posting, posted);
    assert.equal(heard.length, maxMessageItems === 0 ? 1 : 0);
  }
  await assert.rejects(Listener.bind(listening({ maxMessageItems: -1 })), /maxMessageItems/);
});

// A client that comes back, with a TLS session of another server to offer.
test('common_listener_whose_client_comes_back', { timeout: 60_000 }, async () => {
  const listener = closing(await Listener.bind(listening({ https: true })));
  for (const session of ['ticket-1.3', 'ticket-1.2', 'id-1.2']) {
    const coming = server.say(`posts ${listener.port} ${session}`, 'posts');
    const certificates = [];
    for (const _ of [1, 2]) {
      const connection = closing(await listener.accept());
      certificates.push(connection.peerCertificate);
      assert.equal(await connection.serve({}), k.ServeEnd.CLOSED);
    }
    assert.ok(certificates[0]?.length);
    assert.deepEqual(certificates[0], certificates[1]);
    assert.equal(await coming, '200:application/octet-stream 200:application/octet-stream');
  }
});

test('a function of the handler closes its connection', { timeout: 30_000 }, async () => {
  const { listener, client, connection } = await connected();
  await listener.close(); // the client cannot connect again
  const serving = connection.serve({
    async onQuery() {
      await assert.rejects(connection.receive(), k.StateError);
      await connection.close();
      await connection.close();
    },
  });
  const asking = assert.rejects(client.query(), k.KmipError);
  await assert.rejects(
    serving,
    (error) => error instanceof k.ConnectionFailure && error.closedHere,
  );
  await asking;
  assert.ok(connection.closed);
  await assert.rejects(connection.receive(), k.StateError);
  await connection.close();
});

test('respond with a time and limits', async () => {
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
    ),
  ).encode();
  const answer = async (options: k.RespondOptions) =>
    k.Item.decode((await k.respond({}, request, options)).response);
  const stamped = await answer({ timeStamp: 1_700_000_000 });
  assert.equal(Number(stamped.find(Tag.TIME_STAMP)!.getDateTime()), 1_700_000_000);
  for (const small of [{ maxMessageSize: 40 }, { maxDepth: 1 }]) {
    const reason = (await answer(small)).find(Tag.RESULT_REASON)!.getEnumeration();
    assert.equal(reason, k.ResultReason.INVALID_MESSAGE);
  }
  await assert.rejects(answer({ maxDepth: -1 }), RangeError);
});

test('an accept gives up when told, and the listener is still good', async () => {
  await assert.rejects(Listener.bind(listening({ timeoutMs: 0 })), RangeError);
  const shut = await Listener.bind(listening());
  await shut.close();
  assert.equal(shut.address, `127.0.0.1:${shut.port}`);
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
    async onMessageExtensions(operation, extensions, version) {
      asked.push([operation, version]);
      await sleep(1);
      const [first, other] = extensions;
      if (other!.vendorIdentification === 'broken') throw new Error('a secret of the program');
      if (other!.criticalityIndicator) {
        throw new k.Refusal(k.ResultReason.UNKNOWN_MESSAGE_EXTENSION);
      }
      return [first!];
    },
  };
  assert.deepEqual(await answered(acme, 'other', false), {
    reason: undefined,
    extensions: [String(extension('acme', true))],
  });
  // Once for the request, with both.
  assert.deepEqual(asked, [[k.Operation.DISCOVER_VERSIONS, Version.V2_1]]);
  // One it does not understand and is critical refuses the message; so does a failure.
  const unknown = { reason: k.ResultReason.UNKNOWN_MESSAGE_EXTENSION, extensions: [] };
  assert.deepEqual(await answered(acme, 'other', true), unknown);
  assert.deepEqual(await answered(acme, 'broken', false), {
    reason: k.ResultReason.GENERAL_FAILURE,
    extensions: [],
  });
  // Without the function none is understood, and that of "acme" is critical.
  assert.deepEqual(await answered({}, 'other', false), unknown);

  // The copies that the library made to read them are freed at once: the collector does not see how
  // much memory they are.
  const { kmip_item_clone: clone, kmip_item_free: free } = lib();
  const functions = lib() as { kmip_item_clone: typeof clone; kmip_item_free: typeof free };
  const copies = new Set<bigint>();
  functions.kmip_item_clone = (item) => {
    const copy = clone(item);
    if (copy !== null) copies.add(copy);
    return copy;
  };
  functions.kmip_item_free = (item) => {
    if (typeof item === 'bigint') copies.delete(item);
    free(item);
  };
  try {
    let held = -1;
    const counting: k.Handler = {
      onMessage: () => {
        copies.clear(); // those of the test, which wrote the request
      },
      onMessageExtensions: () => {
        held = copies.size;
      },
    };
    await answered(counting, 'other', false);
    // Those of the program: the two vendorExtension, with one item each.
    assert.equal(held, 2);
  } finally {
    functions.kmip_item_clone = clone;
    functions.kmip_item_free = free;
  }
});
