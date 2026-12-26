// A thread of JavaScript that ends during its calls: the threads of the library go on for a while.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import { Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

const INDEX = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;

/** Runs `main` in a process of its own, with `worker`: the workers it starts end during a call. What
 * is freed there is overwritten, and used again as soon as it can be. */
async function run(worker: string, main: string): Promise<string> {
  const code = `
    import { setTimeout as sleep } from 'node:timers/promises';
    import { Worker } from 'node:worker_threads';
    const code = ${JSON.stringify(`import { parentPort } from 'node:worker_threads';
      const k = await import(${JSON.stringify(INDEX)});
      ${worker}`)};
    const started = async () => {
      const worker = new Worker(new URL('data:text/javascript,' + encodeURIComponent(code)));
      await new Promise((resolve, reject) => {
        worker.once('message', resolve).once('error', reject);
      });
      return worker;
    };
    ${main}`;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '-e', code],
    {
      env: { ...process.env, MALLOC_ARENA_MAX: '1', MALLOC_PERTURB_: '165' },
      timeout: 120_000,
    },
  );
  return stdout.trim();
}

test('a call whose worker ended writes in no memory of another', async () => {
  const options = {
    address: '127.0.0.1:0',
    certificateFile: server.file('server.pem'),
    keyFile: server.file('server.key'),
    caFile: server.file('ca.pem'),
    acceptTimeoutMs: 3000,
  };
  const said = await run(
    `const listener = await k.Listener.bind(${JSON.stringify(options)});
     listener.accept().catch(() => {});
     parentPort.postMessage('waiting');`,
    `const workers = await Promise.all(Array.from({ length: 8 }, started));
     await Promise.all(workers.map((each) => each.terminate()));
     // The memory the calls had, if it was freed.
     const taken = Array.from({ length: 4000 }, () => Buffer.alloc(4096));
     await sleep(3500);
     console.log(taken.filter((each) => each.some(Boolean)).length);`,
  );
  assert.equal(said, '0');
});

for (const [how, end] of [
  ['terminated', 'each.terminate()'],
  ['that exits', "new Promise((resolve) => { each.once('exit', resolve); each.postMessage(''); })"],
] as const) {
  test(`a worker ${how} while the library asks it leaves nothing behind that is used`, async () => {
    // Busy: what the library asks waits in the queue, or has been taken and has no answer.
    const said = await run(
      `const calls = Array.from({ length: 8 }, () =>
         k.Client.over({ exchange: () => new Promise(() => {}) }, k.Version.V2_1).then((client) =>
           client.discoverVersions()));
       await new Promise((resolve) => setTimeout(resolve, 20));
       for (let i = 0; i < 40; i += 1) k.Client.over({ exchange: () => new Promise(() => {}) }, 0);
       parentPort.on('message', () => process.exit(0));
       parentPort.postMessage('waiting');
       const end = Date.now() + 200;
       while (Date.now() < end);`,
      `for (let round = 0; round < 10; round += 1) {
         const workers = await Promise.all(Array.from({ length: 4 }, started));
         await Promise.all(workers.map((each) => ${end}));
       }
       await sleep(100);
       console.log('it goes on');`,
    );
    assert.equal(said, 'it goes on');
  });
}

for (const [what, then] of [
  ['has', ''],
  ['was not told of', 'while (true);'],
] as const) {
  test(
    `a message for a pool that a terminated worker ${what} fails at once`,
    { skip: process.platform !== 'linux' },
    async () => {
      // The pool asks for the versions, and its thread ends when it fails.
      const said = await run(
        `k.AsyncPool.over({ exchange: () => {
           parentPort.postMessage('waiting');
           return new Promise(() => {});
         } }, 0).catch(() => {});
         ${then === '' ? '' : `parentPort.postMessage('waiting'); ${then}`}`,
        `const { readdirSync, readFileSync } = await import('node:fs');
         const threads = () => readdirSync('/proc/self/task').filter((each) => {
           try {
             return readFileSync('/proc/self/task/' + each + '/comm', 'utf8').startsWith('kmipkit-async');
           } catch {
             return false; // It has ended.
           }
         }).length;
         const until = async (count) => {
           for (let turn = 0; turn < 200 && threads() !== count; turn += 1) await sleep(50);
           return threads();
         };
         const worker = await started();
         const before = await until(1);
         await worker.terminate();
         console.log(before, await until(0));`,
      );
      assert.equal(said, '1 0');
    },
  );
}
