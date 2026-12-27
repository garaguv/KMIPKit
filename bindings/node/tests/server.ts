// What the tests need of the repository: the C library and the test server,
// built with cargo or named by KMIPKIT_LIBRARY and KMIPKIT_TEST_SERVER.

import type { ChildProcess } from 'node:child_process';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

import { afterEach } from 'node:test';

import type { Options } from '../src/index.ts';

export const ROOT = resolve(import.meta.dirname, '../../..');
export const WINDOWS = process.platform === 'win32';

export function built(name: string, crate: string, variable: string): string {
  const given = process.env[variable];
  if (given) return given;
  const file = join(ROOT, 'target', 'debug', name);
  if (!existsSync(file)) {
    // The cargo of the PATH is the one of who runs the tests, as in their shell. SonarCloud S4036.
    const options = { cwd: ROOT, stdio: 'inherit' } as const;
    execFileSync('cargo', ['build', '--locked', '-p', crate], options); // NOSONAR
  }
  return file;
}

/** Gives `use` a copy of `library` without its function `name`, as a build of less is: its name is
 * another in the table of names. */
export function without(library: string, name: string, use: (file: string) => void): void {
  const folder = mkdtempSync(join(dirname(library), 'less-'));
  try {
    const bytes = readFileSync(library);
    const entry = Buffer.from(`\0${name}\0`);
    for (let at = bytes.indexOf(entry); at >= 0; at = bytes.indexOf(entry, at + 1))
      bytes[at + 1] = 0x4b;
    const file = join(folder, basename(library));
    writeFileSync(file, bytes);
    use(file);
  } finally {
    rmSync(folder, { recursive: true });
  }
}

const LIBRARY = WINDOWS
  ? 'kmipkit_c.dll'
  : process.platform === 'darwin'
    ? 'libkmipkit_c.dylib'
    : 'libkmipkit_c.so';
// Before the package loads it.
process.env['KMIPKIT_LIBRARY'] = built(LIBRARY, 'kmipkit-ffi', 'KMIPKIT_LIBRARY');

/** What the servers of `identity` say they are, in the order of the ports of `Server.identity`. */
export const IDENTITIES = [
  'cosmian|Cosmian KMS|5.30.0',
  'cosmian|Cosmian KMS|5.31.0',
  'acme|Acme KMS|1.0.0',
  'example|Example KMS|1.2.0',
] as const;
export const PROFILE_FILE = join(ROOT, 'crates/kmipkit/tests/profile-files/example-kms.yaml');

/** The test server of the repository: its ports, and the files with its certificates. */
export class Server {
  readonly folder = mkdtempSync(join(tmpdir(), 'kmipkit-node-'));
  readonly identity: number[] = [];
  tls = 0;
  https = 0;
  echo = 0;
  unreadable = 0;
  otherIdentifier = 0;
  forgetsOutput = 0;
  readonly #process: ChildProcess;
  readonly #lines: AsyncIterator<string>;

  private constructor() {
    const given = [this.folder, '--echo', '--unreadable', '--other-identifier'];
    for (const each of IDENTITIES) given.push('--identity', each);
    given.push('--forgets-output');
    const program = built(
      WINDOWS ? 'kmipkit-test-server.exe' : 'kmipkit-test-server',
      'kmipkit-test-server',
      'KMIPKIT_TEST_SERVER',
    );
    this.#process = spawn(program, given, { stdio: ['pipe', 'pipe', 'inherit'] });
    this.#lines = createInterface({ input: this.#process.stdout! })[Symbol.asyncIterator]();
  }

  static async start(): Promise<Server> {
    const server = new Server();
    const ready = await server.#read('ready');
    server.tls = ready[0]!;
    server.https = ready[1]!;
    server.echo = (await server.#read('echo'))[0]!;
    server.unreadable = (await server.#read('unreadable'))[0]!;
    server.otherIdentifier = (await server.#read('other-identifier'))[0]!;
    for (const _ of IDENTITIES) server.identity.push((await server.#read('identity'))[0]!);
    server.forgetsOutput = (await server.#read('forgets-output'))[0]!;
    return server;
  }

  async #line(what: string): Promise<string> {
    const { value, done } = (await this.#lines.next()) as IteratorResult<string, undefined>;
    if (done || value.split(' ', 1)[0] !== what) {
      throw new Error(`the test server said ${String(value)}, not ${what}`);
    }
    return value.slice(what.length + 1);
  }

  async #read(what: string): Promise<number[]> {
    return (await this.#line(what)).split(' ').map(Number);
  }

  /** Tells the server something, and reads the numbers of its answer, which starts with `answer`. */
  async tell(words: string, answer: string): Promise<number[]> {
    this.#process.stdin!.write(`${words}\n`);
    return this.#read(answer);
  }

  /** The same, for an answer that is not numbers. */
  async say(words: string, answer: string): Promise<string> {
    this.#process.stdin!.write(`${words}\n`);
    return this.#line(answer);
  }

  /** The port of the server whose key pairs and signatures are real, and how many objects it holds. */
  async signing(): Promise<[port: number, stored: number]> {
    return (await this.tell('signing', 'signing')) as [number, number];
  }

  /** The port of a new server that wraps keys as `how` says; it writes `wrapping-key.pem`, the public
   * key of a cloud. */
  async wraps(how: 'well' | 'in-clear' | 'only-with-aes'): Promise<number> {
    return (await this.tell(`wraps ${how}`, 'wraps'))[0]!;
  }

  /** The ports of a new source, with objects to move, and of a new target that has *Import* or not. */
  async transfer(how: 'import' | 'register'): Promise<[source: number, target: number]> {
    return (await this.tell(`transfer ${how}`, 'transfer')) as [number, number];
  }

  /** How many objects one of those two holds. */
  async holds(port: number): Promise<number> {
    return (await this.tell(`holds ${String(port)}`, 'holds'))[0]!;
  }

  /** The port of a new server that is a certificate authority and has some certificates. */
  async certificates(): Promise<number> {
    return (await this.tell('certificates', 'certificates'))[0]!;
  }

  /** The port of a new server of the kind of that command (`bindings/node/tests` and those of
   * `kmipkit-agility` share it). */
  async another(kind: string): Promise<number> {
    return (await this.tell(kind, kind))[0]!;
  }

  file(name: string): string {
    return join(this.folder, name);
  }

  /** The options to connect to it. */
  options(more: Partial<Options> = {}): Options {
    return {
      host: 'localhost',
      port: this.tls,
      caFile: this.file('ca.pem'),
      certificateFile: this.file('client.pem'),
      keyFile: this.file('client.key'),
      ...more,
    };
  }

  /** Ends it. */
  async stop(): Promise<void> {
    const ended = new Promise((done) => this.#process.once('exit', done));
    this.#process.stdin!.end();
    this.#process.kill();
    await ended;
    rmSync(this.folder, { recursive: true, force: true });
  }
}

const open: { close(): Promise<void> }[] = [];

/** Closes `each` when the test ends, the last one first: `await using`, which Node.js 22 cannot read. */
export function closing<T extends { close(): Promise<void> }>(each: T): T {
  open.push(each);
  return each;
}

afterEach(async () => {
  for (let each = open.pop(); each !== undefined; each = open.pop()) await each.close();
});
