// The library the package opens, and that all of it is bound.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

import { openLibrary } from 'kmipkit/internal';

import { ROOT } from './helpers.ts';
import * as ffi from '../src/ffi.ts';
import * as agility from '../src/index.ts';
import { lib, library } from '../src/library.ts';

const INDEX = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;

/** Runs `code`, a module, in a process of its own, where no library is loaded. */
function alone(code: string, environment: Record<string, string> = {}): string {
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

test('every function of the header is bound, and found in the library', () => {
  const header = join(ROOT, 'crates/kmipkit-agility-ffi/include/kmipkit_agility.h');
  const text = readFileSync(header, 'utf8').replace(/\/\*[^]*?\*\//g, '');
  // `static inline` ones are in the header, not in the library.
  const declared = [...text.matchAll(/^(?!static )[a-z][\w *]*?\b(kmip_agility_\w+)\(/gm)];
  assert.ok(declared.length > 80, String(declared.length));
  for (const [, name] of declared) {
    assert.equal(typeof (lib() as unknown as Record<string, unknown>)[name!], 'function', name);
    assert.notEqual(library().address(name!), null, name);
  }
  assert.equal(lib().kmip_agility_abi_version(), ffi.KMIP_AGILITY_ABI_VERSION);
});

test('a library that is not there says where it was looked for', () => {
  const said = alone(
    "try { agility.Policy.fromYaml('x'); } catch (e) { console.log(e.code, e.message); }",
    { KMIPKIT_AGILITY_LIBRARY: '/nowhere/lib.so' },
  );
  assert.match(said, /^ERR_KMIP_LIBRARY the C library kmipkit_agility_c cannot be loaded/);
  assert.match(said, /cargo build -p kmipkit-agility-ffi.*\/nowhere\/lib\.so/);
});

test('a library of another ABI is refused, and the message says what to install', () => {
  const wanted = {
    name: 'kmipkit_agility_c',
    variable: 'KMIPKIT_AGILITY_LIBRARY',
    folder: '',
    abiFunction: 'kmip_agility_abi_version',
    abi: 99,
    owns: () => false,
    build: '',
  };
  assert.throws(() => openLibrary(wanted, library().path, true), {
    code: 'ERR_KMIP_LIBRARY',
    message: /it has ABI \d+ of .*: use a release of kmipkit_agility_c with ABI 99/,
  });
});

test("the core's library is not taken for this one", () => {
  const said = alone(
    `try { agility.loadLibrary(${JSON.stringify(process.env['KMIPKIT_LIBRARY'])}); }
     catch (e) { console.log(e.message); }`,
  );
  assert.match(said, /it is not kmipkit_agility_c/);
});

test('loadLibrary takes a path, once', () => {
  const said = alone(
    `agility.loadLibrary(${JSON.stringify(process.env['KMIPKIT_AGILITY_LIBRARY'])});
     agility.loadLibrary();
     try { agility.loadLibrary('/other'); } catch (e) { console.log(e.message); }`,
    { KMIPKIT_AGILITY_LIBRARY: '' },
  );
  assert.equal(said, 'the kmipkit-agility library is already loaded');
});

test('what `using` ends is what `dispose` and `close` end', async () => {
  const ended: string[] = [];
  for (const [name, one] of Object.entries(agility)) {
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
  assert.ok(ended.length >= 5, ended.join(' '));
});
