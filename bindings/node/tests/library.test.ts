// The addon and the library it opens: which one, its ABI and its OpenSSL.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

import { ROOT, without } from './server.ts';
import * as kmipkit from '../src/index.ts';
import { abiProblem, addon, library } from '../src/native.ts';
import * as ffi from '../src/ffi.ts';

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
});

test(
  'the library uses the OpenSSL it was linked to, not the one of Node.js',
  { skip: process.platform !== 'linux' },
  () => {
    // `node` exports its own OpenSSL: without RTLD_DEEPBIND this would be its version.
    const system = execFileSync('openssl', ['version'], { encoding: 'utf8' }).split(' ')[1];
    assert.match(kmipkit.opensslVersion(), /^OpenSSL 3\./);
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
  'an older library says which one is needed, and does the rest',
  { skip: process.platform !== 'linux' },
  () => {
    without(process.env['KMIPKIT_LIBRARY']!, 'kmip_jws_jwk_set', (file) => {
      const said = alone(
        `console.log(kmipkit.libraryVersion());
         try { kmipkit.jwkSet([]); } catch (error) { console.log(error.code, error.message); }`,
        { KMIPKIT_LIBRARY: file },
      );
      const [version, refused] = said.split('\n');
      assert.equal(version, kmipkit.libraryVersion());
      assert.match(refused!, /^ERR_KMIP_LIBRARY_TOO_OLD .*1\.3\.0/);
    });
  },
);

test(
  'a library without a feature is not an older one',
  { skip: process.platform !== 'linux' },
  () => {
    const native = pathToFileURL(join(import.meta.dirname, '../src/native.ts')).href;
    const code = `const { library } = await import('${native}');
      console.log(library().has('1.2.0'), library().has('async'));
      try { library().now.kmip_async_pool_in_use(); } catch (error) { console.log(error.message); }`;
    // Of the functions of the feature, one that needs it alone and one that needs a release too.
    without(process.env['KMIPKIT_LIBRARY']!, 'kmip_async_pool_new', (one) => {
      without(one, 'kmip_async_pool_in_use', (file) => {
        const [has, said] = alone(code, { KMIPKIT_LIBRARY: file }).split('\n');
        assert.equal(has, 'true false');
        assert.match(said!, /was built without its feature async /);
      });
    });
  },
);

test('an empty list of ciphers is an option that an older library lacks', async (t) => {
  const opened = library() as { has(needs: string): boolean };
  const { has } = opened;
  t.after(() => (opened.has = has));
  opened.has = (needs) => needs !== '1.2.0';
  await assert.rejects(kmipkit.Listener.bind({ cipherList: '' } as never), {
    code: 'ERR_KMIP_LIBRARY_TOO_OLD',
  });
  // Nor does it send every request without the credentials of the options.
  const { Item, Tag } = kmipkit;
  const credential = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, kmipkit.CredentialType.DEVICE),
    Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, 'SN-0042')),
  );
  await assert.rejects(kmipkit.Client.connect({ host: 'localhost', credentials: [credential] }), {
    code: 'ERR_KMIP_LIBRARY_TOO_OLD',
    message: /Options\.credentials: use 1\.4\.0/,
  });
  // Zero is the default, as a bigint too.
  await assert.rejects(kmipkit.Listener.bind({ messageTimeoutMs: 0n } as never), {
    message: /address is required/,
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
