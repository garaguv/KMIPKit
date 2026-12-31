// The objects of a server moved to another (docs/transfer.md), between two of the test server.

import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { closing, Server } from './server.ts';
import {
  Client,
  ConfigurationError,
  InvalidArgument,
  StateError,
  transfer,
  TransferMaterial,
  TransferOutcome,
  TransferWay,
} from '../src/index.ts';

const wrappingKey = { source: 'kek-source', target: 'kek-target' };
let server: Server;
let folder: string;
before(async () => {
  server = await Server.start();
  folder = mkdtempSync(join(tmpdir(), 'kmipkit-transfer-'));
});
after(async () => {
  await server.stop();
  rmSync(folder, { recursive: true });
});

const connected = async (port: number) =>
  closing(await Client.connect(server.options({ port, timeoutMs: 10_000 })));

for (const [how, way] of [
  ['import', TransferWay.IMPORT],
  ['register', TransferWay.REGISTER],
] as const) {
  test(`the objects are moved: ${how}`, async () => {
    const [from, to] = await server.transfer(how);
    const [source, target] = [await connected(from), await connected(to)];
    const journal = join(folder, `${how}.journal`);
    const rehearsal = await transfer.run(source, target, 'old', journal, {
      wrappingKey,
      everything: true,
      dryRun: true,
    });
    assert.ok(rehearsal.dryRun);
    const wouldBe = rehearsal.objects.find(({ sourceId }) => sourceId === 'aes');
    assert.equal(wouldBe?.outcome, TransferOutcome.WOULD_MOVE);
    assert.equal(await server.holds(to), 1);
    assert.ok(!existsSync(journal));

    const report = await transfer.run(source, target, 'old', journal, {
      wrappingKey,
      everything: true,
    });
    assert.deepEqual([report.source, report.stopped, report.complete], ['old', null, false]);
    const object = (id: string) => report.objects.find(({ sourceId }) => sourceId === id)!;
    const aes = object('aes');
    assert.deepEqual([aes.outcome, aes.way], [TransferOutcome.MOVED, way]);
    assert.deepEqual([aes.material, aes.objectType], [TransferMaterial.WRAPPED, 'Symmetric Key']);
    assert.ok(aes.compared.length > 3);
    assert.equal(object('rsa-public').material, TransferMaterial.PUBLIC);
    const hsm = object('hsm-only');
    assert.deepEqual([hsm.outcome, hsm.targetId], [TransferOutcome.NOT_MOVED, null]);
    assert.deepEqual([hsm.way, hsm.material], [null, null]);
    assert.ok(hsm.reason !== null && report.text.includes(hsm.reason));
    assert.ok(report.csv.includes(`\r\naes,${aes.targetId!},Symmetric Key,`));
    const { objects } = JSON.parse(report.json) as { objects: unknown[] };
    assert.equal(objects.length, report.objects.length);

    const held = await server.holds(to);
    const again = await transfer.run(source, target, 'old', journal, {
      wrappingKey,
      only: ['aes'],
    });
    assert.ok(again.complete);
    assert.deepEqual(
      again.objects.map(({ outcome }) => outcome),
      [TransferOutcome.ALREADY_THERE],
    );
    assert.equal(await server.holds(to), held);
    const none = await transfer.run(source, target, 'old', journal, { only: [] });
    assert.deepEqual(none.objects, []);
  });
}

test('what no object can go without is an error', async () => {
  const [from, to] = await server.transfer('import');
  const [source, target] = [await connected(from), await connected(to)];
  const journal = join(folder, 'errors.journal');
  const all = { everything: true };
  await assert.rejects(transfer.run(source, target, 'a b', journal, all), ConfigurationError);
  await assert.rejects(transfer.run(source, source, 'old', journal, all), InvalidArgument);
  const wrong = { source: 'aes', target: 'kek-target' };
  await assert.rejects(
    transfer.run(source, target, 'old', journal, { ...all, wrappingKey: wrong }),
    ConfigurationError,
  );
  const only = 'aes' as never;
  await assert.rejects(transfer.run(source, target, 'old', journal, { only }), TypeError);
  await assert.rejects(
    transfer.run(source, target, 'old', journal, { dry_run: true } as never),
    TypeError,
  );
  const wrappingKey = '' as never;
  await assert.rejects(
    transfer.run(source, target, 'old', journal, { ...all, wrappingKey }),
    TypeError,
  );
  const closed = await connected(to);
  await closed.close();
  await assert.rejects(transfer.run(source, closed, 'old', journal, all), StateError);
  await assert.rejects(transfer.run(closed, target, 'old', journal, all), StateError);
  // Neither client is left taken.
  await source.query();
  await target.query();
});

test('two transfers in opposite ways end, and other calls wait for them', async () => {
  const [from, to] = await server.transfer('import');
  const [one, other] = [await connected(from), await connected(to)];
  const options = { dryRun: true, only: ['kek-source'] };
  const [there, back, asked] = await Promise.all([
    transfer.run(one, other, 'one', join(folder, 'one.journal'), options),
    transfer.run(other, one, 'other', join(folder, 'other.journal'), { ...options, only: [] }),
    one.query(),
  ]);
  assert.deepEqual([there.objects.length, back.objects.length], [1, 0]);
  assert.ok(asked.operations !== null);
});

test('a transfer in a function a call waits for does not wait for the other client', async () => {
  const calls: (() => Promise<void>)[] = [];
  const calling = async (number: number) =>
    closing(
      await Client.connect(
        server.options({
          timeoutMs: 10_000,
          requestHook: async () => {
            await calls[number]?.();
            return 'send';
          },
        }),
      ),
    );
  const [one, other] = [await calling(0), await calling(1)];
  const held = Promise.withResolvers<void>();
  const done = Promise.withResolvers<void>();
  calls[1] = async () => {
    held.resolve();
    await done.promise;
  };
  const refused: unknown[] = [];
  calls[0] = async () => {
    for (const [source, target] of [
      [one, other],
      [other, one],
    ] as const) {
      const run = transfer.run(source, target, 'old', join(folder, 'inside.journal'), {
        everything: true,
      });
      refused.push(await run.catch((error: unknown) => (error as StateError).code));
    }
    done.resolve();
  };
  const busy = other.query();
  await held.promise;
  await one.query();
  await busy;
  assert.deepEqual(refused, ['ERR_KMIP_REENTRANT', 'ERR_KMIP_REENTRANT']);
});
