// Runs the programs of examples/, as a person would: node, the package as it
// is built (dist), the server in the environment.

import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { text } from 'node:stream/consumers';

import * as k from '../src/index.ts';
import type { Server } from './server.ts';

const PACKAGE = resolve(import.meta.dirname, '..');

/** The environment that names a server of the tests. */
export function environment(server: Server, port: number): Record<string, string> {
  return {
    KMIP_HOST: 'localhost',
    KMIP_PORT: String(port),
    KMIP_CA: server.file('ca.pem'),
    KMIP_CERT: server.file('client.pem'),
    KMIP_KEY: server.file('client.key'),
  };
}

/** Runs `file` of this package and gives what it printed. */
export async function run(
  file: string,
  env: Record<string, string>,
  { args = [], cwd = PACKAGE }: { args?: string[]; cwd?: string } = {},
): Promise<string> {
  const child = spawn(process.execPath, [join(PACKAGE, file), ...args], {
    cwd,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 120_000,
  });
  const [out, err] = await Promise.all([
    text(child.stdout),
    text(child.stderr),
    once(child, 'exit'),
  ]);
  if (child.exitCode !== 0) throw new Error(`${file} failed: ${out}${err}`);
  return out;
}

/** Runs examples/listener.ts, sends it a *Put* and a *Notify* as a server would (with this package's own
 * client), and gives what it printed. */
export async function runListener(server: Server): Promise<string> {
  const free = createServer().listen(0, '127.0.0.1');
  await once(free, 'listening');
  const { port } = free.address() as AddressInfo;
  free.close();
  await once(free, 'close');
  const listener = spawn(process.execPath, ['examples/listener.ts'], {
    cwd: PACKAGE,
    env: {
      ...process.env,
      KMIP_LISTEN: `127.0.0.1:${String(port)}`,
      // The certificate of the tests that is for `localhost`.
      KMIP_CERT: server.file('server.pem'),
      KMIP_KEY: server.file('server.key'),
      KMIP_CA: server.file('ca.pem'),
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const ended = once(listener, 'exit');
  const printed: string[] = [];
  try {
    for await (const line of createInterface({ input: listener.stdout })) {
      printed.push(line);
      if (printed.length === 1) await push(server, port);
      if (line.startsWith('the connection ended')) break;
    }
  } finally {
    // It listens until it is stopped.
    listener.kill();
    await ended;
  }
  return `${printed.join('\n')}\n`;
}

async function push(server: Server, port: number): Promise<void> {
  const client = await k.Client.connect(
    server.options({ port, versions: [k.Version.V2_1], timeoutMs: 10_000 }),
  );
  try {
    await client.put({
      uniqueIdentifier: 'key-1',
      putFunction: k.PutFunction.NEW,
      object: k.symmetricKey({
        cryptographicAlgorithm: k.CryptographicAlgorithm.AES,
        cryptographicLength: 256,
        keyFormatType: k.KeyFormatType.RAW,
        keyMaterial: Buffer.alloc(32, 7),
      }),
    });
    await client.notify({
      uniqueIdentifier: 'key-1',
      attributes: new k.Attributes().addInteger(k.Tag.CRYPTOGRAPHIC_LENGTH, 256),
      deletedAttributes: [k.Item.enumeration(k.Tag.ATTRIBUTE_REFERENCE, k.Tag.NAME)],
    });
  } finally {
    await client.close();
  }
}
