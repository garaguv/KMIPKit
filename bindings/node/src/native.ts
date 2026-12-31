// The addon, the C library it opens, and the memory of a call.
//
// The library is looked for in this order: the path given to `loadLibrary`;
// the one in the environment variable KMIPKIT_LIBRARY; the copy inside the
// package; the system's loader. Its binary interface must be the one the
// package was generated for; its version is only information
// (docs/releases.md).

import { AsyncLocalStorage } from 'node:async_hooks';
import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import * as ffi from './ffi.ts';

/** An address in the memory of the process. */
export type Pointer = bigint;
/** What a parameter that is a pointer takes. Whoever makes the call keeps what it points to. */
export type Memory = Pointer | null;
/** A `kmip_bytes` the library returns: where the bytes are, and how many. */
export type ByValue = readonly [Pointer | null, number];

/** The functions of a header, on a thread of the addon: each gives a promise. */
export type Waiting<F> = {
  readonly [N in keyof F]: F[N] extends (...given: infer A) => infer R
    ? (...given: A) => Promise<R>
    : never;
};

type Dispatcher = (
  id: number,
  token: Pointer | null,
  call: number,
  kind: number,
  ...given: unknown[]
) => void;

/** What `native/addon.c` exports. */
interface Addon {
  functions(): string[];
  listen(dispatcher: Dispatcher): void;
  open(path: string): Pointer;
  symbol(library: Pointer, name: string): Pointer | null;
  privileged(): boolean;
  call(index: number, address: Pointer, given: readonly unknown[]): unknown;
  start(index: number, address: Pointer, given: readonly unknown[], call: number): Promise<unknown>;
  kept(bytes: number): number;
  hold(): void;
  drop(): void;
  slot(free: Pointer): Pointer;
  unslot(slot: Pointer): void;
  callbacks(): [string, Pointer][];
  callback(id: number, refuse: Pointer | null): Pointer;
  release(user: Pointer): void;
  answer(token: Pointer, result: number): void;
  memory(size: number): ArrayBuffer | null;
  done(memory: Uint8Array): void;
  address(memory: Uint8Array): Pointer;
  read(address: Pointer | null, length: number): Buffer;
  write(address: Pointer, memory: Uint8Array): void;
  text(address: Pointer | null): string | null;
}

/** The library cannot be loaded, or lacks what was asked of it. */
export class LibraryError extends Error {
  override readonly name = 'LibraryError';
  /** Which of the two. */
  readonly code: 'ERR_KMIP_LIBRARY' | 'ERR_KMIP_LIBRARY_FEATURE';

  constructor(message: string, code: LibraryError['code'] = 'ERR_KMIP_LIBRARY') {
    super(message);
    this.code = code;
  }
}

/** The platforms the package has its libraries for (docs/platforms.md). */
const PLATFORM = `${process.platform}-${process.arch}`;

/** The folder of the package at `module` (its `src` or its `dist`) with the libraries. */
export function librariesOf(module: string): string {
  return fileURLToPath(new URL(`../prebuilt/${PLATFORM}/`, module));
}

let opened: Addon | undefined;

/** The addon, opened the first time. */
export function addon(): Addon {
  if (opened === undefined) {
    const file = `${librariesOf(import.meta.url)}kmipkit.node`;
    if (!existsSync(file)) {
      throw new LibraryError(
        `kmipkit has no addon for ${PLATFORM} (${file} is not there): the platforms it is ` +
          'published for are in docs/platforms.md; `npm run build:addon` makes it in a checkout',
      );
    }
    let loaded: Addon;
    try {
      // Not with `require`, which gives the same addon again if this module is loaded twice in a
      // thread (as Jest does for each file of tests), and an addon is of one module.
      const module = { exports: {} };
      process.dlopen(module, file);
      loaded = module.exports as Addon;
    } catch (error) {
      throw new LibraryError(`the addon of kmipkit cannot be loaded: ${(error as Error).message}`);
    }
    loaded.listen(dispatch);
    opened = loaded;
  }
  return opened;
}

// ---------------------------------------------------------------------------
// Libraries
// ---------------------------------------------------------------------------

/** A C library that is loaded. */
export interface Library<F> {
  /** Its functions, on this thread: only for what never waits. */
  readonly now: F;
  /** Its functions, on a thread of the addon. */
  readonly later: Waiting<F>;
  /** The file it was loaded from. */
  readonly path: string;
  /** Whether it was built with a feature: `async`, `probe`. */
  has(feature: string): boolean;
  /** The address of one of its functions, to give to C. */
  address(name: string): Pointer | null;
}

/** Which library, and where it is. */
export interface Wanted {
  /** `kmipkit_c`. */
  readonly name: string;
  /** The environment variable that names its file. */
  readonly variable: string;
  /** The folder of the package that carries it. */
  readonly folder: string;
  /** The function that gives its binary interface, and the one expected. */
  readonly abiFunction: string;
  readonly abi: number;
  /** Which functions of the addon are its own. */
  readonly owns: (name: string) => boolean;
  /** Those of a feature it may be built without, and the feature. */
  readonly optional?: Readonly<Record<string, string>>;
  /** How it is built, for the message of one that is not there. */
  readonly build: string;
}

/** The environment variable `name`, which chooses a library: undefined in a program with more rights
 * than who started it (setuid, capabilities of its own), who wrote its environment. */
export function variable(name: string): string | undefined {
  return addon().privileged() ? undefined : process.env[name];
}

/** Which OpenSSL the libraries the packages carry were loaded with: the next takes it too. */
let flavour: string | undefined;

function flavours(): string[] {
  const forced = variable('KMIPKIT_OPENSSL');
  const linux = process.platform === 'linux';
  if (forced !== undefined && forced !== '' && forced !== 'system' && forced !== 'bundled') {
    throw new LibraryError(
      `the environment variable KMIPKIT_OPENSSL is ${JSON.stringify(forced)}: it must be system ` +
        'or bundled (docs/configuration.md)',
    );
  }
  if (forced === 'system' && !linux) {
    throw new LibraryError(
      'KMIPKIT_OPENSSL=system: on this system the package carries the library with OpenSSL built ' +
        'in only; unset it, or name a library built with the OpenSSL you want with ' +
        'KMIPKIT_LIBRARY (docs/configuration.md)',
    );
  }
  if (flavour !== undefined) return [flavour];
  if (forced) return [forced];
  return linux ? ['system', 'bundled'] : ['bundled'];
}

function fileName(name: string, platform: string = process.platform): string {
  if (platform === 'win32') return `${name}.dll`;
  return platform === 'darwin' ? `lib${name}.dylib` : `lib${name}.so`;
}

/** Whether `folder` is root's, and nobody else may write in it. */
export function trusted(folder: string): boolean {
  const its = statSync(folder, { throwIfNoEntry: false });
  return its !== undefined && its.isDirectory() && its.uid === 0 && (its.mode & 0o022) === 0;
}

/** Where one that an administrator installed is looked for: the file named for its ABI first, as the
 * link of development (libkmipkit_c.so) may be of another. `folder` is that of macOS. */
export function installed(
  name: string,
  abi: number,
  platform: string = process.platform,
  folder = '/usr/local/lib',
): string[] {
  const plain = fileName(name, platform);
  if (platform === 'win32') return [plain];
  if (platform !== 'darwin') return [`${plain}.${abi}`, plain];
  // dyld would look for a name alone in the working folder too.
  if (addon().privileged() && !trusted(folder)) return [];
  return [`${folder}/lib${name}.${abi}.dylib`, `${folder}/${plain}`];
}

/** Why a library of ABI `found` cannot be used where `expected` is, or null. */
export function abiProblem(found: number | null, expected: number, name: string): string | null {
  if (found === expected) return null;
  if (found === null) {
    return `it is not ${name}, or one older than this package can use (it needs ABI ${expected})`;
  }
  return (
    `it has ABI ${found} of ${name}, and this package needs ABI ${expected}: use a release of ` +
    `${name} with ABI ${expected} (docs/releases.md)`
  );
}

/** Loads the library `wanted`, from `path` if it is given. */
export function openLibrary<F>(
  wanted: Wanted,
  path: string | undefined,
  checkAbi: boolean,
): Library<F> {
  const bridge = addon();
  const forced = flavours();
  const named = path ?? (variable(wanted.variable) || undefined);
  const candidates: { file: string; flavour?: string; strict: boolean }[] = [];
  if (named !== undefined) {
    candidates.push({ file: named, strict: true });
  } else {
    for (const each of forced) {
      const file = fileName(`${wanted.name}-${each}`);
      candidates.push({ file: `${wanted.folder}${file}`, flavour: each, strict: false });
    }
    for (const file of installed(wanted.name, wanted.abi)) {
      candidates.push({ file, strict: false });
    }
  }
  const problems: string[] = [];
  for (const candidate of candidates) {
    let handle: Pointer;
    try {
      // Windows takes only a whole path when it looks beside the library for what it needs.
      const whole = process.platform === 'win32' && /[\\/]/.test(candidate.file);
      handle = bridge.open(whole ? resolve(candidate.file) : candidate.file);
    } catch (error) {
      problems.push(`${candidate.file}: ${(error as Error).message}`);
      continue;
    }
    // Before the functions are looked for: a library of another ABI may
    // lack some, and the number says more than a missing name.
    if (checkAbi) {
      const index = bridge.functions().indexOf(wanted.abiFunction);
      const address = bridge.symbol(handle, wanted.abiFunction);
      const found = address === null ? null : (bridge.call(index, address, []) as number);
      const problem = abiProblem(found, wanted.abi, wanted.name);
      if (problem !== null) {
        if (candidate.strict) throw new LibraryError(`${candidate.file}: ${problem}`);
        problems.push(`${candidate.file}: ${problem}`);
        continue;
      }
    }
    if (candidate.flavour !== undefined) flavour = candidate.flavour;
    return bind(wanted, handle, candidate.file);
  }
  throw new LibraryError(
    `the C library ${wanted.name} cannot be loaded; build it with \`${wanted.build}\` and name ` +
      `it in ${wanted.variable}, or give its path to loadLibrary(). Tried: ${problems.join('; ')}`,
  );
}

/** What runs a function in the context (`AsyncLocalStorage`) there was when it was made. */
export type Context = ReturnType<typeof AsyncLocalStorage.snapshot>;

/** The context (`AsyncLocalStorage`) each call in progress was made in: what the library calls back
 * during it runs in it too. */
const contexts = new Map<number, Context>();
let lastCall = 0;

/** The context each request of an asynchronous pool with a trace was made in, by the `user` of its
 * completion, until it is answered: its events come from the thread of the pool, with that `user`. */
const requestContexts = new Map<Pointer, Context>();

/** Keeps `context` for the request given to C with `user`, until what this returns is called. */
export function madeIn(user: Pointer, context: Context): () => void {
  requestContexts.set(user, context);
  return () => requestContexts.delete(user);
}

/** Runs `body` in the context the request of `user` was made in, if it is kept. */
export function asWhereMade(user: Pointer | null, body: () => void): void {
  const context = user === null ? undefined : requestContexts.get(user);
  if (context === undefined) body();
  else context(body);
}

async function start(index: number, address: Pointer, given: unknown[]): Promise<unknown> {
  lastCall += 1;
  const call = lastCall;
  contexts.set(call, AsyncLocalStorage.snapshot());
  try {
    return await addon().start(index, address, given, call);
  } finally {
    contexts.delete(call);
  }
}

function bind<F>(wanted: Wanted, handle: Pointer, path: string): Library<F> {
  const bridge = addon();
  const now: Record<string, unknown> = {};
  const later: Record<string, unknown> = {};
  const missing = new Set<string>();
  const absent = (name: string, feature: string) => () => {
    throw new LibraryError(
      `the library ${wanted.name} was built without its feature ${feature} (${name})`,
      'ERR_KMIP_LIBRARY_FEATURE',
    );
  };
  for (const [index, name] of bridge.functions().entries()) {
    if (!wanted.owns(name)) continue;
    const address = bridge.symbol(handle, name);
    if (address === null) {
      const feature = wanted.optional?.[name];
      if (feature === undefined) {
        throw new LibraryError(
          `${path} has no function ${name}: it is not the library this package was generated for`,
        );
      }
      missing.add(feature);
      now[name] = later[name] = absent(name, feature);
      continue;
    }
    now[name] = (...given: unknown[]) => bridge.call(index, address, given);
    later[name] = (...given: unknown[]) => start(index, address, given);
  }
  return {
    now: now as F,
    later: later as Waiting<F>,
    path,
    has: (feature) => !missing.has(feature),
    address: (name) => bridge.symbol(handle, name),
  };
}

const CORE: Wanted = {
  name: 'kmipkit_c',
  variable: 'KMIPKIT_LIBRARY',
  folder: librariesOf(import.meta.url),
  abiFunction: 'kmip_abi_version',
  abi: ffi.KMIP_ABI_VERSION,
  owns: (name) => !name.startsWith('kmip_agility_'),
  optional: ffi.OPTIONAL,
  build: 'cargo build -p kmipkit-ffi',
};

let core: Library<ffi.Functions> | undefined;

/**
 * Loads the C library from `path`, or from where it is looked for.
 *
 * Not needed: the library is loaded the first time it is used. A program
 * calls this first to say which file to use, or to find out at start that it
 * cannot be found. Once it is loaded, naming another file is an error.
 *
 * A library of another binary interface (`abiVersion()`) is refused, with a
 * `LibraryError` that names the file and both numbers, unless `checkAbi` is
 * false.
 */
export function loadLibrary(path?: string, options: { checkAbi?: boolean } = {}): void {
  if (path !== undefined && typeof path !== 'string') {
    throw new TypeError(`the path of the library is a string, not ${typeof path}`);
  }
  const { checkAbi = true } = options;
  if (typeof checkAbi !== 'boolean') {
    throw new TypeError(`checkAbi is true or false, not ${typeof checkAbi}`);
  }
  if (core !== undefined) {
    if (path === undefined) return;
    throw new LibraryError('the KMIPKit library is already loaded');
  }
  core = openLibrary(CORE, path, checkAbi);
  for (const function_ of others) core.now.kmip_loaded_also(function_);
}

/** The `kmip_loaded_function` of the other libraries of KMIPKit in the program. */
const others: Memory[] = [];

/** Another library of KMIPKit is given, by its `kmip_loaded_function`, the server profiles and the
 * vendors that the program has loaded into this one, and from now on each that it loads. */
export function loadedToo(function_: Memory): void {
  others.push(function_);
  core?.now.kmip_loaded_also(function_);
}

/** The library, loaded the first time. */
export function library(): Library<ffi.Functions> {
  if (core === undefined) loadLibrary();
  return core!;
}

/** The functions of `kmipkit.h` on this thread: only what never waits. */
export function lib(): ffi.Functions {
  return library().now;
}

/** The functions of `kmipkit.h` on a thread of the addon. */
export function off(): Waiting<ffi.Functions> {
  return library().later;
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

type Letter = 'p' | 'u' | 'h' | 'i' | 'z' | 'c' | 'b' | 'l' | 'U';
/** A structure of C: its size, and the offset and the type of each field. */
export interface Layout {
  readonly size: number;
  readonly fields: Readonly<Record<string, readonly [number, Letter | Layout]>>;
}
type Read<T> = T extends 'p'
  ? Pointer | null
  : T extends 'l' | 'U'
    ? bigint
    : T extends 'b'
      ? boolean
      : T extends Layout
        ? Struct<T>
        : number;

/** A structure in memory of JavaScript, and its address for C. */
export class Struct<L extends Layout> {
  readonly layout: L;
  readonly address: Pointer;
  readonly #memory: Buffer;
  readonly #at: number;

  constructor(layout: L, memory: Buffer, at: number, address: Pointer) {
    this.layout = layout;
    this.address = address;
    this.#memory = memory;
    this.#at = at;
  }

  #field(name: string): readonly [number, Letter | Layout] {
    const field = this.layout.fields[name];
    if (field === undefined) throw new Error(`the structure has no field ${name}`);
    return field;
  }

  get<N extends keyof L['fields'] & string>(name: N): Read<L['fields'][N][1]> {
    const [offset, kind] = this.#field(name);
    const at = this.#at + offset;
    const memory = this.#memory;
    const read = (): unknown => {
      switch (kind) {
        case 'p':
          return memory.readBigUInt64LE(at) || null;
        case 'u':
          return memory.readUInt32LE(at);
        case 'i':
          return memory.readInt32LE(at);
        case 'h':
          return memory.readUInt16LE(at);
        case 'c':
          return memory.readUInt8(at);
        case 'b':
          return memory.readUInt8(at) !== 0;
        case 'z':
          return Number(memory.readBigUInt64LE(at));
        case 'l':
          return memory.readBigInt64LE(at);
        case 'U':
          return memory.readBigUInt64LE(at);
        default:
          return new Struct(kind, memory, at, this.address + BigInt(offset));
      }
    };
    return read() as Read<L['fields'][N][1]>;
  }

  set<N extends keyof L['fields'] & string>(
    name: N,
    value: number | bigint | boolean | null,
  ): this {
    const [offset, kind] = this.#field(name);
    const at = this.#at + offset;
    const memory = this.#memory;
    switch (kind) {
      case 'p':
      case 'U':
        memory.writeBigUInt64LE(BigInt(value ?? 0), at);
        break;
      case 'z':
        memory.writeBigUInt64LE(BigInt(value as number), at);
        break;
      case 'l':
        memory.writeBigInt64LE(BigInt(value as number), at);
        break;
      case 'u':
        memory.writeUInt32LE(value as number, at);
        break;
      case 'i':
        memory.writeInt32LE(value as number, at);
        break;
      case 'h':
        memory.writeUInt16LE(value as number, at);
        break;
      case 'c':
      case 'b':
        memory.writeUInt8(Number(value), at);
        break;
      default:
        throw new Error(`${name} is a structure: its fields are set one by one`);
    }
    return this;
  }

  /** Copies the bytes of `other`, a structure of the same layout. */
  copy(other: Struct<L>): void {
    other.#memory.copy(this.#memory, this.#at, other.#at, other.#at + this.layout.size);
  }
}

const CHUNK = 4096;

/**
 * The memory of one call: what the structures given to C point to, and what C
 * fills. It does not move, and lives as long as something refers to the
 * arena: whoever makes the call wipes it after, in a `finally`, which is what
 * keeps it until then. Every copy made here of what the program gave (keys,
 * passwords, plaintext) is erased then.
 *
 * For a call on a thread of the addon (`waits`) it is memory of the addon's:
 * if this thread of JavaScript ends first, it stays until the call ends.
 */
export class Arena {
  readonly #waits: boolean;
  /** What was taken, and whether it is the addon's. */
  #chunks: [Buffer, boolean][] = [];
  #memory: Buffer | undefined;
  #address = 0n;
  #used = CHUNK;

  constructor(waits = false) {
    this.#waits = waits;
  }

  #chunk(size: number): Buffer {
    // shortcut: where memory of C cannot be a Buffer (Electron), a worker that ends during a call
    // frees what the call uses: copy in and out of memory of C if Electron is ever supported.
    const own = this.#waits ? addon().memory(size) : null;
    const memory = own === null ? Buffer.alloc(size) : Buffer.from(own);
    this.#chunks.push([memory, own !== null]);
    return memory;
  }

  /** `size` bytes of zeros, aligned for any type. */
  #take(size: number): { memory: Buffer; at: number; address: Pointer } {
    if (size > CHUNK / 4) {
      const memory = this.#chunk(size);
      return { memory, at: 0, address: addon().address(memory) };
    }
    if (this.#memory === undefined || this.#used + size > CHUNK) {
      this.#memory = this.#chunk(CHUNK);
      this.#address = addon().address(this.#memory);
      this.#used = 0;
    }
    const at = this.#used;
    this.#used = (at + size + 7) & ~7;
    return { memory: this.#memory, at, address: this.#address + BigInt(at) };
  }

  /** A structure of zeros; one that starts with its `size` has it set. */
  struct<L extends Layout>(layout: L): Struct<L> {
    const { memory, at, address } = this.#take(layout.size);
    const made = new Struct(layout, memory, at, address);
    if ('size' in layout.fields) made.set('size', layout.size);
    return made;
  }

  /** `count` structures one after another; at least one, so that there is an address. */
  structs<L extends Layout>(layout: L, count: number): Struct<L>[] {
    const { memory, at, address } = this.#take(layout.size * Math.max(count, 1));
    return Array.from({ length: Math.max(count, 1) }, (_, index) => {
      const offset = index * layout.size;
      const made = new Struct(layout, memory, at + offset, address + BigInt(offset));
      if ('size' in layout.fields) made.set('size', layout.size);
      return made;
    });
  }

  /** A copy of `bytes`: of at least one byte, since empty is not absent. */
  bytes(bytes: Uint8Array): Pointer {
    const { memory, at, address } = this.#take(bytes.length + 1);
    memory.set(bytes, at);
    return address;
  }

  /** `text` as C has it: UTF-8, with a zero byte at its end. */
  text(text: string): Pointer {
    const size = Buffer.byteLength(text);
    const { memory, at, address } = this.#take(size + 1);
    memory.write(text, at, size);
    return address;
  }

  /** One value of a type, behind a pointer. */
  cell<T extends Letter>(kind: T): Struct<{ size: 8; fields: { value: [0, T] } }> {
    return this.struct({ size: 8, fields: { value: [0, kind] } });
  }

  /** An array of values of one type. */
  array(kind: 'p' | 'u', values: readonly (number | Pointer | null)[]): Pointer {
    const size = kind === 'p' ? 8 : 4;
    const { memory, at, address } = this.#take(size * Math.max(values.length, 1));
    for (const [index, value] of values.entries()) {
      const place = at + index * size;
      if (kind === 'p') memory.writeBigUInt64LE(BigInt(value ?? 0), place);
      else memory.writeUInt32LE(value as number, place);
    }
    return address;
  }

  /** Erases all of it. */
  wipe(): void {
    for (const [chunk, own] of this.#chunks) {
      if (own) addon().done(chunk);
      else chunk.fill(0);
    }
    this.#chunks = [];
    this.#memory = undefined;
    this.#used = CHUNK;
  }
}

/** A copy of `length` bytes of C, or null if there is no pointer. */
export function readBytes(at: Pointer | null, length: number): Buffer | null {
  return at === null ? null : addon().read(at, length);
}

/** The bytes of a `kmip_bytes` the library returned, copied, or null. */
export function readValue([at, length]: ByValue): Buffer | null {
  return readBytes(at, length);
}

/** The text of C at `at`, or null. */
export function readText(at: Pointer | null): string | null {
  return addon().text(at);
}

/** The texts of a list of C. */
export function readTexts(of: Struct<typeof ffi.kmip_text_list>): string[] {
  const count = of.get('count');
  const at = of.get('items');
  if (at === null) return [];
  const memory = addon().read(at, count * 8);
  return Array.from(
    { length: count },
    (_, index) => readText(memory.readBigUInt64LE(index * 8)) ?? '',
  );
}

/** A copy of the structure at `at`. */
export function readStruct<L extends Layout>(layout: L, at: Pointer): Struct<L> {
  return new Struct(layout, addon().read(at, layout.size), 0, at);
}

/**
 * A copy of a structure that starts with its `size`, set by the library: an
 * older one has fewer fields, and those it lacks are read as zero.
 */
export function readSized<L extends Layout>(layout: L, at: Pointer): Struct<L> {
  const size = Number(addon().read(at, 8).readBigUInt64LE());
  const memory = Buffer.alloc(layout.size);
  addon().read(at, Math.min(size, layout.size)).copy(memory);
  return new Struct(layout, memory, 0, at);
}

/** Copies of the structures of a list of C, each of which starts where the one before ends. */
export function readList<L extends Layout>(
  layout: L,
  of: Struct<{
    readonly size: number;
    readonly fields: {
      readonly items: readonly [number, 'p'];
      readonly count: readonly [number, 'z'];
    };
  }>,
): Struct<L>[] {
  const at = of.get('items');
  if (at === null) return [];
  return Array.from({ length: of.get('count') }, (_, index) =>
    readStruct(layout, at + BigInt(index * layout.size)),
  );
}

/** The numbers of a list of C. */
export function readNumbers(of: Struct<typeof ffi.kmip_u32_list>): number[] {
  const count = of.get('count');
  const at = of.get('items');
  if (at === null) return [];
  const memory = addon().read(at, count * 4);
  return Array.from({ length: count }, (_, index) => memory.readUInt32LE(index * 4));
}

/** Writes `bytes` in memory of C. */
export function writeBytes(at: Pointer, bytes: Uint8Array): void {
  addon().write(at, bytes);
}

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------

type Handler = (...given: never[]) => unknown;

type Handlers = Readonly<Record<string, Handler>>;

/** The functions of JavaScript of each `user` given to C, by the callback of the headers. */
const handlers = new Map<number, Handlers | WeakRef<Handlers>>();
let lastId = 0;
let functions: [string, Pointer][] = [];

/**
 * Every call of the library to JavaScript, of the callback `kind`, from the
 * thread of `call` (0: a thread of the library's own). With a token that
 * thread waits for the answer, a number; what the pointers point to is lent
 * until then. Without one nobody waits, and it is lent until this returns.
 */
function dispatch(
  id: number,
  token: Pointer | null,
  call: number,
  kind: number,
  ...given: unknown[]
): void {
  // What the library said before it was released has been told.
  if (kind === RELEASED) {
    handlers.delete(id);
    return;
  }
  const found = handlers.get(id);
  const handler = (found instanceof WeakRef ? found.deref() : found)?.[functions[kind]![0]] as
    ((...given: unknown[]) => unknown) | undefined;
  const run = contexts.get(call) ?? withoutContext;
  if (token === null) {
    if (handler !== undefined) run(handler, ...given);
    return;
  }
  // The handlers that are asked never fail: each turns what the function of
  // the program throws into the answer its callback has for it.
  void (async () => {
    // For a function that is gone, what is no answer: a hook that is gone refuses.
    let result: unknown = -1;
    try {
      if (handler !== undefined) result = await run(handler, ...given);
    } finally {
      addon().answer(token, typeof result === 'number' ? result : 0);
    }
  })();
}

const withoutContext = AsyncLocalStorage.snapshot();

/** The kind of the last message of a callback, in addon.c. */
const RELEASED = -1;

/** Functions of JavaScript that C can call, with the same `user`. */
export interface Callbacks {
  /** The function of C of each callback. */
  function(kind: string): Pointer;
  readonly user: Pointer;
  /** The library does not call them any more. It does not keep the functions. */
  readonly release: () => void;
  readonly handlers: Handlers;
}

/** What says to the library, by the callback, that the program has no answer for it. */
const REFUSE: Readonly<Record<string, string>> = {
  kmip_request_hook: 'kmip_verdict_refuse',
  'kmip_async_transport.exchange': 'kmip_async_reply_fail',
};

/** Apart, so that it refers to nothing else. */
function releaser(id: number, user: Pointer): () => void {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const found = handlers.get(id);
    // Kept until what the library already said is told, which may be all that the caller is after.
    const given = found instanceof WeakRef ? found.deref() : found;
    if (given !== undefined) handlers.set(id, given);
    addon().release(user);
  };
}

/** Functions of JavaScript as the callbacks of the headers of those names. They are kept until they
 * are released or, with `weak`, as long as what this returns: a trace may refer to its client, which
 * must still be collected. */
export function callbacks(given: Handlers, weak = false): Callbacks {
  if (functions.length === 0) functions = addon().callbacks();
  lastId += 1;
  const id = lastId;
  // What the addon calls when this thread has ended.
  const without = Object.keys(REFUSE).find((kind) => kind in given);
  const refuse = without === undefined ? null : library().address(REFUSE[without]!);
  const user = addon().callback(id, refuse);
  handlers.set(id, weak ? new WeakRef(given) : given);
  return {
    function: (kind) => functions.find(([name]) => name === kind)![1],
    user,
    release: releaser(id, user),
    handlers: given,
  };
}

/** One function of JavaScript that C can call. */
export interface Callback {
  readonly function: Pointer;
  readonly user: Pointer;
  /** The library does not call it any more. It does not keep the function. */
  readonly release: () => void;
  readonly handlers: Handlers;
}

/** A function of JavaScript as the callback `kind` of the headers. */
export function callback(kind: string, handler: Handler, weak = false): Callback {
  const { user, release, handlers, ...made } = callbacks({ [kind]: handler }, weak);
  return { function: made.function(kind), user, release, handlers };
}

/** The event loop goes on until what this returns is called. */
export function hold(): () => void {
  addon().hold();
  let held = true;
  return () => {
    if (held) addon().drop();
    held = false;
  };
}
