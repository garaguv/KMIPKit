// The addon and the library it opens: which one, its ABI and its OpenSSL.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

import { ROOT, without } from './server.ts';
import * as kmipkit from '../src/index.ts';
import {
  abiProblem,
  addon,
  installed,
  lib,
  library,
  loadLibrary,
  openLibrary,
  trusted,
} from '../src/native.ts';
import * as ffi from '../src/ffi.ts';
import { Life, tell } from '../src/life.ts';

/** Runs `code`, a module, in a process of its own, where no library is loaded. */
function alone(code: string, environment: Record<string, string> = {}, cwd?: string): string {
  const index = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  return execFileSync(
    process.execPath,
    ['--input-type=module', '-e', `const kmipkit = await import('${index}');\n${code}`],
    { env: { ...process.env, ...environment }, encoding: 'utf8', cwd },
  ).trim();
}

test('the library is the one named, of the ABI the package was generated for', () => {
  assert.equal(kmipkit.libraryPath(), process.env['KMIPKIT_LIBRARY']);
  assert.equal(kmipkit.abiVersion(), ffi.KMIP_ABI_VERSION);
  assert.match(kmipkit.libraryVersion(), /^\d+\.\d+\.\d+/);
});

test('every function of the headers is bound', () => {
  const names = new Set(addon().functions());
  for (const header of [
    'crates/kmipkit-ffi/include/kmipkit.h',
    'crates/kmipkit-agility-ffi/include/kmipkit_agility.h',
  ]) {
    const text = readFileSync(join(ROOT, header), 'utf8').replace(/\/\*[^]*?\*\//g, '');
    // `static inline` ones are in the header, not in the library.
    const declared = [...text.matchAll(/^(?!static )[a-z][\w *]*?\b(kmip_\w+)\(/gm)].map(
      ([, name]) => name!,
    );
    assert.ok(declared.length > 80, `${String(declared.length)} functions in ${header}`);
    for (const name of declared) assert.ok(names.has(name), `${name} is not bound`);
  }
  // And found in the library, but for those that may be missing.
  for (const name of names) {
    if (name.startsWith('kmip_agility_') || name in ffi.OPTIONAL) continue;
    assert.notEqual(library().address(name), null, name);
  }
});

test('another ABI is refused, with both numbers', () => {
  assert.equal(abiProblem(1, 1, 'kmipkit_c'), null);
  assert.match(abiProblem(2, 1, 'kmipkit_c')!, /it has ABI 2 of kmipkit_c.*needs ABI 1/);
  assert.match(abiProblem(null, 1, 'kmipkit_c')!, /it is not kmipkit_c/);
  // At load, and the message says what to install.
  const wanted = {
    name: 'kmipkit_c',
    variable: 'KMIPKIT_LIBRARY',
    folder: '',
    abiFunction: 'kmip_abi_version',
    abi: 99,
    owns: () => false,
    build: '',
  };
  // What turned the check off is gone.
  const before = loadLibrary as (path: string, options: object) => void;
  assert.throws(() => before(library().path, { checkAbi: false }), /always checked/);
  assert.throws(() => openLibrary(wanted, library().path), {
    code: 'ERR_KMIP_LIBRARY',
    message: /it has ABI \d+ of .*: use a release of kmipkit_c with ABI 99/,
  });
});

test(
  'the library uses the OpenSSL it was linked to, not the one of Node.js',
  { skip: process.platform !== 'linux' },
  () => {
    // `node` exports its own OpenSSL: without RTLD_DEEPBIND this would be its version.
    const system = execFileSync('openssl', ['version'], { encoding: 'utf8' }).split(' ')[1];
    assert.match(kmipkit.opensslVersion(), /^OpenSSL \d+\./);
    if (system !== process.versions.openssl) {
      assert.equal(kmipkit.opensslVersion().includes(process.versions.openssl), false);
    }
  },
);

test('the state of the FIPS module is what OpenSSL says', (t) => {
  const state = kmipkit.fipsState();
  assert.equal(state.inUse, state.fipsByDefault && state.providerLoaded);
  assert.equal(state.providerLoaded, state.providerVersion !== null);
  // The properties alone are not the module.
  const folder = mkdtempSync(join(tmpdir(), 'kmipkit-fips-'));
  t.after(() => rmSync(folder, { recursive: true }));
  const configuration = join(folder, 'openssl.cnf');
  writeFileSync(
    configuration,
    'openssl_conf = init\n[init]\nalg_section = algorithms\n[algorithms]\ndefault_properties = fips=yes\n',
  );
  const said = alone('console.log(JSON.stringify(kmipkit.fipsState()));', {
    OPENSSL_CONF: configuration,
  });
  assert.deepEqual(JSON.parse(said), {
    inUse: false,
    opensslVersion: kmipkit.opensslVersion(),
    fipsByDefault: true,
    providerLoaded: false,
    providerName: null,
    providerVersion: null,
  });
});

test('a library that is not there says where it was looked for', () => {
  const said = alone(
    `try { kmipkit.libraryVersion(); } catch (error) { console.log(error.code, error.message); }`,
    { KMIPKIT_LIBRARY: '/nowhere/libkmipkit_c.so' },
  );
  assert.match(said, /^ERR_KMIP_LIBRARY the C library kmipkit_c cannot be loaded; build it with/);
  assert.match(said, /\/nowhere\/libkmipkit_c\.so/);
});

test('a library in the working folder or in PATH is not loaded', () => {
  // The one of the tests, under its own name.
  const folder = dirname(library().path);
  const said = alone(
    `try { console.log(kmipkit.libraryPath()); } catch (error) { console.log(error.code); }`,
    { KMIPKIT_LIBRARY: '', ...(process.platform === 'win32' ? { PATH: folder } : {}) },
    folder,
  );
  // One inside the package, if it was put there, is another matter.
  if (!said.includes('prebuilt')) assert.equal(said, 'ERR_KMIP_LIBRARY');
});

test('the environment does not choose the library of a program with more rights', () => {
  const native = pathToFileURL(join(import.meta.dirname, '../src/native.ts')).href;
  const [has, chosen, none] = alone(`
    const { addon, variable } = await import('${native}');
    console.log(addon().privileged());
    console.log(variable('KMIPKIT_LIBRARY'));
    addon().privileged = () => true;
    try { console.log(kmipkit.libraryPath()); } catch (error) { console.log(error.code); }`).split(
    '\n',
  );
  assert.equal(has, 'false');
  assert.equal(chosen, process.env['KMIPKIT_LIBRARY']);
  // One inside the package, if it was put there, is another matter.
  if (!none!.includes('prebuilt')) assert.equal(none, 'ERR_KMIP_LIBRARY');
});

test('the file of the ABI is looked for first', () => {
  assert.deepEqual(installed('kmipkit_c', 7, 'linux'), ['libkmipkit_c.so.7', 'libkmipkit_c.so']);
  assert.deepEqual(installed('kmipkit_c', 7, 'win32'), ['kmipkit_c.dll']);
  assert.deepEqual(installed('kmipkit_c', 7, 'darwin'), [
    '/usr/local/lib/libkmipkit_c.7.dylib',
    '/usr/local/lib/libkmipkit_c.dylib',
  ]);
});

test(
  'on macOS a program with more rights loads only from a folder of root',
  { skip: process.platform === 'win32' },
  (t) => {
    const folder = mkdtempSync(join(tmpdir(), 'kmipkit-trusted-'));
    t.after(() => rmSync(folder, { recursive: true }));
    chmodSync(folder, 0o777);
    assert.equal(trusted(folder), false);
    assert.equal(trusted(join(folder, 'nothing')), false);
    assert.equal(trusted('/usr'), true);
    assert.equal(installed('kmipkit_c', 7, 'darwin', folder).length, 2);
    t.mock.method(addon(), 'privileged', () => true);
    assert.deepEqual(installed('kmipkit_c', 7, 'darwin', folder), []);
    assert.equal(installed('kmipkit_c', 7, 'darwin', '/usr').length, 2);
  },
);

test('loadLibrary takes a path, once', () => {
  const said = alone(
    `kmipkit.loadLibrary(${JSON.stringify(process.env['KMIPKIT_LIBRARY'])});
     kmipkit.loadLibrary();
     try { kmipkit.loadLibrary('/other'); } catch (error) { console.log(error.message); }
     console.log(kmipkit.abiVersion());`,
    { KMIPKIT_LIBRARY: '' },
  );
  assert.equal(said, `the KMIPKit library is already loaded\n${ffi.KMIP_ABI_VERSION}`);
});

test('KMIPKIT_OPENSSL is system or bundled, whatever the library', () => {
  const code = `try { kmipkit.libraryVersion(); } catch (error) { console.log(error.message); }`;
  assert.match(alone(code, { KMIPKIT_OPENSSL: 'other' }), /KMIPKIT_OPENSSL is "other"/);
  if (process.platform !== 'linux') {
    assert.match(alone(code, { KMIPKIT_OPENSSL: 'system' }), /KMIPKIT_OPENSSL=system/);
  }
});

test('CommonJS loads the same package', () => {
  const said = execFileSync(
    process.execPath,
    [
      '-e',
      `const { Client, Tag } = require(${JSON.stringify(join(import.meta.dirname, '../src/index.ts'))});
       console.log(typeof Client.connect, Tag.STATE);`,
    ],
    { encoding: 'utf8' },
  );
  assert.equal(said.trim(), `function ${String(kmipkit.Tag.STATE)}`);
});

test('a worker thread uses the library too', () => {
  const said = alone(`
    const { Worker } = await import('node:worker_threads');
    const index = ${JSON.stringify(pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href)};
    const worker = new Worker(
      "import('" + index + "').then((k) => console.log(k.abiVersion()))", { eval: true });
    await new Promise((done) => worker.once('exit', done));
    console.log(kmipkit.abiVersion());`);
  assert.equal(said, `${ffi.KMIP_ABI_VERSION}\n${ffi.KMIP_ABI_VERSION}`);
});

test(
  'a library without a function that no build leaves out is another library',
  { skip: process.platform !== 'linux' },
  () => {
    without(process.env['KMIPKIT_LIBRARY']!, 'kmip_jws_jwk_set', (file) => {
      const said = alone(
        `try { kmipkit.libraryVersion(); } catch (error) { console.log(error.code, error.message); }`,
        { KMIPKIT_LIBRARY: file },
      );
      assert.match(said, /^ERR_KMIP_LIBRARY .* has no function kmip_jws_jwk_set/);
    });
  },
);

test('a library without a feature says so', { skip: process.platform !== 'linux' }, () => {
  const native = pathToFileURL(join(import.meta.dirname, '../src/native.ts')).href;
  const code = `const { library } = await import('${native}');
      console.log(library().has('probe'), library().has('async'));
      try { library().now.kmip_async_pool_in_use(); } catch (error) { console.log(error.message); }`;
  without(process.env['KMIPKIT_LIBRARY']!, 'kmip_async_pool_in_use', (file) => {
    const [has, said] = alone(code, { KMIPKIT_LIBRARY: file }).split('\n');
    assert.equal(has, 'true false');
    assert.match(said!, /was built without its feature async /);
  });
});

test('a path of the library may be relative', () => {
  const file = process.env['KMIPKIT_LIBRARY']!;
  const relative = join('..', basename(dirname(file)), basename(file));
  const said = alone(
    `kmipkit.loadLibrary(${JSON.stringify(relative)}); console.log(kmipkit.abiVersion());`,
    { KMIPKIT_LIBRARY: '' },
    dirname(file),
  );
  assert.equal(said, String(ffi.KMIP_ABI_VERSION));
});

test('the package can be loaded twice in a process', async () => {
  // Another copy of its modules, as Jest makes for each file of tests.
  const again = `${pathToFileURL(join(import.meta.dirname, '../src/native.ts')).href}?again`;
  const other = (await import(again)) as { addon: typeof addon };
  assert.notEqual(other.addon(), addon());
  assert.deepEqual(other.addon().functions(), addon().functions());
});

test('a receipt above 2^53 is a number of C as any other', () => {
  // Of no batch: the library refuses it, and not the way to it.
  assert.notEqual(lib().kmip_batch_set_ephemeral(null, 2n ** 60n, null), 0);
  assert.throws(() => lib().kmip_batch_set_ephemeral(null, 2n ** 64n, null), /argument 2/);
});

test('what `using` ends is what `dispose` and `close` end', async () => {
  const ended: string[] = [];
  for (const [name, one] of Object.entries(kmipkit)) {
    if (typeof one !== 'function') continue;
    const made = one.prototype as Partial<Disposable & AsyncDisposable> | undefined;
    if (made === undefined) continue;
    const calls: string[] = [];
    const each = {
      dispose: () => calls.push('dispose'),
      close: () => {
        calls.push('close');
        return Promise.resolve();
      },
    };
    const now = made[Symbol.dispose];
    const later = made[Symbol.asyncDispose];
    if (now === undefined && later === undefined) continue;
    now?.call(each as unknown as Disposable);
    await later?.call(each as unknown as AsyncDisposable);
    assert.equal(calls.length, 1, name);
    ended.push(name);
  }
  assert.ok(ended.length >= 8, ended.join(' '));
});

test('what is only told something is not inside the call that tells it, also after a wait', async () => {
  const freed = () => Promise.resolve();
  const life = new Life({}, 1n, freed, 'thing');
  const told: boolean[] = [];
  await life.during(
    () =>
      new Promise<void>((resolve) => {
        tell('a listener', async () => {
          told.push(life.inside);
          await life.use(freed);
          told.push(life.inside);
          resolve();
        });
      }),
  );
  assert.deepEqual(told, [false, false]);
  await life.close();
});

test('what listens to a warning, or to the end of an exchange, may close the client', async () => {
  const life = new Life({}, 1n, () => Promise.resolve(), 'thing');
  const heard = await life.during(
    () =>
      new Promise<boolean>((resolve) => {
        process.once('warning', () => {
          resolve(life.inside);
        });
        tell('a listener', () => {
          throw new Error('it is gone');
        });
      }),
  );
  assert.equal(heard, false);
  await life.close();

  let closed: Promise<void> | undefined;
  const client = await kmipkit.Client.over(
    {
      exchange: (_request, signal) => {
        signal.addEventListener('abort', () => {
          closed = client.close();
          closed.catch(() => undefined);
        });
        throw new Error('it is gone');
      },
    },
    kmipkit.Version.V2_1,
  );
  await assert.rejects(client.discoverVersions(), kmipkit.ConnectionFailure);
  assert.ok(closed);
  await closed;
});
