// The probe: the scenarios of the Rust tests, whose files say what every
// language gives, and the command.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, before, test } from 'node:test';

import { ROOT, Server } from './server.ts';
import { InvalidArgument, Profile, versionName } from '../src/index.ts';
import { MaskNames, ProbeExit, ProbeOutcome, ProbeRemains } from '../src/constants.ts';
import type { ProbeOptions, ProbeResult } from '../src/probe.ts';
import { cleanup, run } from '../src/probe.ts';

const TESTS = join(ROOT, 'crates/kmipkit-probe/tests');
const SCENARIOS = readdirSync(join(TESTS, 'scenarios')).filter((name) => name.endsWith('.txt'));
const COMMAND = join(import.meta.dirname, '../src/bin/kmipkit-probe.ts');

let server: Server;
let folder: string;
before(async () => {
  server = await Server.start();
  folder = mkdtempSync(join(tmpdir(), 'kmipkit-probe-'));
});
after(async () => {
  await server.stop();
  rmSync(folder, { recursive: true });
});

async function probed(words: string): Promise<{ options: ProbeOptions; tls: number }> {
  const [tls, https] = (await server.tell(`probe ${words}`, 'probe')) as [number, number];
  const { port: _, ...connection } = server.options({ host: '127.0.0.1', serverName: 'localhost' });
  return { options: { connection, tlsPort: tls, httpsPort: https }, tls };
}

/** The result as the README of the scenarios writes it. */
function canonical(result: ProbeResult, state: string): string {
  const line = (...parts: (string | number | null)[]) =>
    parts.map((part) => String(part ?? '')).join('\t') + '\n';
  let out = line('exit', result.exit) + line('stopped', result.stopped ? 'yes' : 'no');
  out += line('run', result.run);
  for (const problem of result.problems) out += line('problem', problem);
  const { vendorIdentification, serverName, productName, serverVersion } = result;
  out += line('identity', vendorIdentification, serverName, productName, serverVersion);
  for (const each of result.findings) {
    const evidence = each.evidence.join(',');
    const details = each.details.join(' / ');
    out += line(
      'finding',
      each.setting,
      each.outcome,
      each.value,
      each.why,
      each.text,
      evidence,
      details,
    );
  }
  for (const each of result.observations) {
    const { subject, transport, verdict } = each;
    const version = versionName(each.version);
    out += line(
      'observation',
      subject,
      transport,
      version,
      verdict,
      each.evidence.join(','),
      each.text,
    );
  }
  for (const each of result.objects) {
    const { uniqueIdentifier, name, kind, remains, remainsText, destroyed } = each;
    out += line('object', uniqueIdentifier, name, kind, remains, remainsText, destroyed);
  }
  for (const each of result.lost) out += line('lost', each.names.join(','), each.why);
  out += line('server', state);
  if (result.profile !== null) out += `profile\n${result.profile}`;
  return out.replace(/kmipkit-probe \d+\.\d+\.\d+/g, 'kmipkit-probe X.Y.Z');
}

test('there are scenarios', () => assert.ok(SCENARIOS.length > 5));

for (const name of SCENARIOS) {
  test(`the scenario ${basename(name, '.txt')} gives what its file says`, async () => {
    const text = readFileSync(join(TESTS, 'scenarios', name), 'utf8');
    const at = text.indexOf('\nexpect\n');
    const [first, ...lines] = text.slice(0, at).split('\n');
    const { options, tls } = await probed(first!.replace(/^server /, ''));
    Object.assign(options, { run: 'ab12cd34', date: '2026-12-10' });
    const stop = new AbortController();
    options.signal = stop.signal;
    let work = run;
    for (const each of lines) {
      const [key, value] = [each.split(' ', 1)[0]!, each.slice(each.indexOf(' ') + 1)];
      if (key === 'vendor') options.vendor = value;
      else if (key === 'product') options.product = value;
      else if (key === 'product-version') options.productVersion = value;
      else if (key === 'product-vendor') options.productVendor = value;
      else if (key === 'read-only') options.readOnly = true;
      else if (key === 'transports') options.transports = value.split(',').map(Number);
      else if (key === 'cleanup') work = cleanup;
      else if (key === 'stop') {
        options.progress = (_, what) => {
          if (what.startsWith(value)) stop.abort();
        };
      } else assert.fail(`not a line of a scenario: ${each}`);
    }
    const result = await work(options);
    const state = await server.say(`state ${String(tls)}`, 'state');
    assert.equal(canonical(result, state), text.slice(at + '\nexpect\n'.length));
    assert.ok(result.report.startsWith('# '));
    assert.deepEqual([result.transcript, result.replayMismatch], [null, null]);
  });
}

test('a run says what it asks, and its profile is one', async () => {
  const { options } = await probed('cosmian');
  const asked: number[] = [];
  const result = await run({
    ...options,
    vendor: 'cosmian',
    product: 'Probed KMS',
    productVersion: '1.0.0',
    record: true,
    progress: (number) => asked.push(number),
  });
  assert.equal(result.exit, ProbeExit.DONE);
  const outcomes = new Map(result.findings.map((each) => [each.setting, each.outcome]));
  assert.equal(outcomes.get('mask_names'), ProbeOutcome.NEEDS);
  assert.ok(result.objects.length > 0);
  assert.ok(result.objects.every((each) => each.remains === ProbeRemains.RECORD));
  assert.deepEqual(
    asked,
    [...new Set(asked)].sort((a, b) => a - b),
  );
  assert.ok(result.transcript !== null && !result.transcript.includes('PRIVATE KEY'));
  const profile = Profile.fromText(result.profile!, '1.0.0');
  assert.equal(profile.settings().maskNames, MaskNames.NUMBER);
});

test('the limits of the connection count', async () => {
  const { options } = await probed('cosmian');
  const connection = { ...options.connection, maxMessageSize: 40, maxDepth: 8 };
  // No answer fits.
  assert.equal((await run({ ...options, connection })).exit, ProbeExit.FAILED);
});

test('what cannot be is refused, before anything is sent', async () => {
  const { options, tls } = await probed('cosmian');
  await assert.rejects(run({ ...options, run: 'not a run' }), (error: Error) => {
    assert.ok(error instanceof InvalidArgument);
    assert.ok(!/kmip_|KMIP_/.test(error.message));
    return true;
  });
  await assert.rejects(run({ ...options, transports: [99] }), InvalidArgument);
  await assert.rejects(run({ ...options, nope: 1 } as never), /nope/);
  await assert.rejects(run({ ...options, signal: 'stop' as never }), TypeError);
  await assert.rejects(run({ ...options, progress: false as never }), TypeError);
  assert.match(await server.say(`state ${String(tls)}`, 'state'), /^untouched 0 0\s*$/);
});

test('stopped before it starts, or while it waits', async () => {
  const before = await probed('slow');
  const stopped = await run({ ...before.options, signal: AbortSignal.abort() });
  assert.ok(stopped.stopped && stopped.exit === ProbeExit.FAILED && stopped.profile === null);
  assert.deepEqual(stopped.objects, []);
  const { options, tls } = await probed('slow');
  const stop = new AbortController();
  // Another listener lets nobody else hear of it.
  stop.signal.addEventListener('abort', (event) => event.stopImmediatePropagation());
  const result = await run({
    ...options,
    signal: stop.signal,
    progress: (_, what) => {
      if (what.startsWith('Create')) setTimeout(() => stop.abort(), 100);
    },
  });
  assert.ok(result.stopped);
  assert.equal(result.objects.length, 1);
  assert.match(await server.say(`state ${String(tls)}`, 'state'), /^untouched 0 0 Create,Destroy/);
});

test('the command writes the files of every language', async () => {
  const [expected, mine] = [join(folder, 'expected'), join(folder, 'mine')];
  mkdirSync(expected);
  mkdirSync(mine);
  await server.say(`replay ${expected}`, 'replayed');
  const words = ['--host', 'localhost', '--vendor', 'cosmian', '--run', 'interop5300'];
  words.push(
    '--date',
    '2026-12-16',
    '--replay',
    join(TESTS, 'transcripts/cosmian-kms-5.30.0.jsonl'),
  );
  const done = spawnSync(process.execPath, [COMMAND, ...words], { cwd: mine, encoding: 'utf8' });
  assert.equal(done.status, 0, done.stderr);
  for (const name of ['profile.yaml', 'report.md']) {
    assert.deepEqual(
      readFileSync(join(mine, `cosmian-kms-5.30.0-${name}`)),
      readFileSync(join(expected, name)),
    );
  }
  const help = spawnSync(process.execPath, [COMMAND, '--help'], { encoding: 'utf8' });
  assert.ok(help.status === 0 && help.stdout.includes('--read-only'));
  const none = spawnSync(process.execPath, [COMMAND], { encoding: 'utf8' });
  assert.ok(none.status === 1 && none.stderr.includes('--host'));
  const lost = spawnSync(process.execPath, [COMMAND, '--help'], {
    encoding: 'utf8',
    env: { ...process.env, KMIPKIT_LIBRARY: join(folder, 'none.so') },
  });
  assert.equal(lost.status, 1);
  assert.match(lost.stderr, /^kmipkit-probe: .*kmipkit_c/);
});

test(
  'the command that is told to end cleans up',
  { skip: process.platform === 'win32' },
  async () => {
    const { tls, options } = await probed('cosmian');
    const words = ['--host', '127.0.0.1', '--server-name', 'localhost'];
    words.push('--ca', server.file('ca.pem'), '--cert', server.file('client.pem'));
    words.push('--key', server.file('client.key'), '--tls-port', String(tls));
    words.push('--https-port', String(options.httpsPort));
    const child = spawn(process.execPath, [COMMAND, ...words], { cwd: folder, stdio: 'pipe' });
    let errors = '';
    child.stderr.on('data', (chunk: Buffer) => (errors += chunk.toString()));
    while (!(await server.say(`state ${String(tls)}`, 'state')).startsWith('untouched 1')) {
      assert.equal(child.exitCode, null, errors);
      await new Promise((done) => setTimeout(done, 5));
    }
    child.kill('SIGTERM');
    const code = await new Promise((done) => child.once('exit', done));
    assert.equal(code, 1, errors);
    assert.match(errors, /interrupted/);
    assert.match(await server.say(`state ${String(tls)}`, 'state'), /^untouched 0 1 /);
  },
);
