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
  const connection = closing(await second.handshake());
  closing(await connecting);
  assert.equal(connection.peer, second.peer);
  second.close();
  await assert.rejects(second.handshake(), k.StateError);
  first.close();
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
