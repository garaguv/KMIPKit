// What the tests share: the libraries and the test server of the core's tests, and a client that
// lets a test look at each request.

import { execFile, execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import type { Batch, BatchResults, Identifier, Options, Request, Response } from 'kmipkit';
import {
  Attributes,
  Client,
  CreateRequest,
  CryptographicAlgorithm,
  Item,
  ObjectType,
  Operation,
  Tag,
} from 'kmipkit';

import type { Server } from '../../node/tests/server.ts';
import { built, closing, ROOT, WINDOWS } from '../../node/tests/server.ts';
import type { Connection, Steps } from '../src/index.ts';
import { AgilityError, Guard, Policy, Mode } from '../src/index.ts';

export { closing, ROOT, Server } from '../../node/tests/server.ts';

const LIBRARY = WINDOWS
  ? 'kmipkit_agility_c.dll'
  : process.platform === 'darwin'
    ? 'libkmipkit_agility_c.dylib'
    : 'libkmipkit_agility_c.so';
// Before the package loads it.
process.env['KMIPKIT_AGILITY_LIBRARY'] = built(
  LIBRARY,
  'kmipkit-agility-ffi',
  'KMIPKIT_AGILITY_LIBRARY',
);

/** A folder of its own, removed after the tests of the file. */
export function folder(): string {
  const made = mkdtempSync(join(tmpdir(), 'kmipkit-node-agility-'));
  after(() => {
    rmSync(made, { recursive: true, force: true });
  });
  return made;
}

/** The options to connect to `server`. */
export function options(server: Server, more: Partial<Options> = {}): Options {
  return { ...(server.options() as unknown as Options), timeoutMs: 10_000, ...more };
}

/** A connection of a store to `port`, as the program "client". */
export function connection(server: Server, port: number): Connection {
  return {
    host: 'localhost',
    port,
    caFile: server.file('ca.pem'),
    certificateFile: server.file('client.pem'),
    keyFile: server.file('client.key'),
  };
}

/** A new EC key pair: the private key, in `name`.key too, and the public one, in PEM. */
export function keys(where: string, name: string): [Buffer, Buffer] {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  writeFileSync(join(where, `${name}.key`), privateKey, { mode: 0o600 });
  return [Buffer.from(privateKey), Buffer.from(publicKey)];
}

/** An AES key of `length` bits, asked for by the program, not by a recipe. */
export function aes(length: number): CreateRequest {
  return new CreateRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length),
  });
}

/** What `task` fails with, which is an `AgilityError` of `status`. */
export async function failed(task: () => unknown, status: number): Promise<AgilityError> {
  try {
    await task();
  } catch (error) {
    if (error instanceof AgilityError && error.status === status) return error;
    throw error;
  }
  throw new Error(`it did not fail with ${String(status)}`);
}

/** A client whose hook is a guard of `policy`. */
export async function connected(
  server: Server,
  policy: string,
  port = server.tls,
): Promise<{ guard: Guard; client: Client }> {
  const read = Policy.fromYaml(policy);
  const guard = new Guard(read, Mode.ENFORCE);
  read.dispose();
  const client = closing(await Client.connect(options(server, { port, requestHook: guard.hook })));
  return { guard, client };
}

/** An Active key, or pair, of `recipe`: its identifier. */
export async function make(
  guard: Guard,
  client: Client,
  recipe: string,
  name: string,
): Promise<Identifier> {
  const { uniqueIdentifier, publicKey } = await guard.createKey(client, recipe, name);
  await client.activate(uniqueIdentifier);
  if (publicKey !== null) await client.activate(publicKey);
  return uniqueIdentifier;
}

type Sent = Request<Response>;

/** What the guard uses of a `Client`: it calls `before` before each request, and may change the
 * payload of the answer. */
export class Between {
  readonly sent: number[] = [];
  readonly version: number;
  readonly #client: Client;
  readonly #before: (request: Sent) => void | Promise<void>;
  readonly #after: (payload: Item) => Item | Promise<Item>;

  constructor(
    client: Client,
    before: (request: Sent) => void | Promise<void> = () => undefined,
    after: (payload: Item) => Item | Promise<Item> = (payload) => payload,
  ) {
    this.#client = client;
    this.#before = before;
    this.#after = after;
    this.version = client.version;
  }

  /** As the methods of a guard take it. */
  get client(): Client {
    return this as unknown as Client;
  }

  async #ask(request: Sent): Promise<void> {
    await this.#before(request);
    this.sent.push(operationOf(request));
  }

  async sendRaw(request: Sent): Promise<Item> {
    await this.#ask(request);
    return await this.#after(await this.#client.sendRaw(request));
  }

  batch(): Batch {
    const batch = this.#client.batch();
    const send = batch.send.bind(batch);
    batch.send = async (): Promise<BatchResults> => {
      for (const request of batch.requests) await this.#ask(request);
      return await send();
    };
    return batch;
  }
}

export function operationOf(request: Sent): number {
  return (request.constructor as unknown as { SPECIFICATION: { operation: number } }).SPECIFICATION
    .operation;
}

export const count = (sent: readonly number[], operation: number): number =>
  sent.filter((each) => each === operation).length;

/** The payload without any *Cryptographic Length*. */
export function withoutLength(payload: Item): Item {
  if (payload.child(Tag.ATTRIBUTES) === null) return payload;
  return Item.structure(
    payload.tag,
    ...[...payload].map((field) =>
      field.tag === Tag.ATTRIBUTES
        ? Item.structure(
            Tag.ATTRIBUTES,
            ...[...field].filter(({ tag }) => tag !== Tag.CRYPTOGRAPHIC_LENGTH),
          )
        : field,
    ),
  );
}

/** How many items of a batch a request message has. */
export function requestsIn(message: Item): number {
  return [...message].filter(({ tag }) => tag === Tag.BATCH_ITEM).length;
}

export { Operation };

/** Waits until `is` says so, for ten seconds at most. */
export async function until(is: () => boolean | Promise<boolean>): Promise<void> {
  const end = Date.now() + 10_000;
  while (!(await is())) {
    if (Date.now() > end) throw new Error('it did not happen in ten seconds');
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

/** What the example `name` prints, run against `server` as a reader would run it. */
export async function runExample(
  server: Server,
  name: string,
  args: string[] = [],
  port = server.tls,
): Promise<string> {
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [join(import.meta.dirname, '../examples', `${name}.ts`), ...args],
    {
      cwd: ROOT,
      env: {
        ...process.env,
        KMIP_HOST: 'localhost',
        KMIP_PORT: String(port),
        KMIP_CA: server.file('ca.pem'),
        KMIP_CERT: server.file('client.pem'),
        KMIP_KEY: server.file('client.key'),
        CENTRAL_CERT: server.file('server.pem'),
        CENTRAL_KEY: server.file('server.key'),
      },
      timeout: 120_000,
    },
  );
  return stdout;
}

/** Does the task to its end with `client`. */
export async function byHand<T>(steps: Steps<T>, client: Client): Promise<T> {
  for (let asked = await steps.next(); asked.length > 0; asked = await steps.next()) {
    if (asked.length === 1) {
      try {
        steps.answer(await client.sendRaw(asked[0]!.request));
      } catch (error) {
        steps.fail(error); // The server may have to refuse it.
      }
      continue;
    }
    const batch = client.batch();
    const receipts = asked.map(({ request, ephemeral }) => {
      const receipt = batch.add(request);
      if (ephemeral) batch.ephemeral(receipt);
      return receipt;
    });
    const results = await batch.send();
    for (const receipt of receipts) steps.answer(results.get(receipt));
  }
  return await steps.result();
}

const INDEX = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;

/** Runs `code`, a module, in a process of its own, where no library is loaded. */
export function alone(code: string, environment: Record<string, string> = {}): string {
  return execFileSync(
    process.execPath,
    ['--input-type=module', '-e', `const agility = await import('${INDEX}');\n${code}`],
    {
      env: { ...process.env, ...environment },
      encoding: 'utf8',
      cwd: join(import.meta.dirname, '..'),
    },
  ).trim();
}

/** Puts a new version in the folder as a whole. */
export async function write(where: string, text: string, name = 'payments.yaml'): Promise<void> {
  const temporary = join(where, `.${name}.new`);
  writeFileSync(temporary, text);
  // Windows refuses to replace a file while the store reads it.
  await until(() => {
    try {
      renameSync(temporary, join(where, name));
      return true;
    } catch (error) {
      const { code } = error as NodeJS.ErrnoException;
      if (code !== 'EPERM' && code !== 'EBUSY') throw error;
      return false;
    }
  });
}
