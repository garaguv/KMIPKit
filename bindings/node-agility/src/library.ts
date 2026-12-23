// The library of kmipkit-agility: found as the core's is (`native.ts` of
// `kmipkit`), through the same addon.

import type { Library, Waiting } from 'kmipkit/internal';
import { kindOf, LibraryError, librariesOf, openLibrary } from 'kmipkit/internal';

import * as ffi from './ffi.ts';

const WANTED = {
  name: 'kmipkit_agility_c',
  variable: 'KMIPKIT_AGILITY_LIBRARY',
  folder: librariesOf(import.meta.url),
  abiFunction: 'kmip_agility_abi_version',
  abi: ffi.KMIP_AGILITY_ABI_VERSION,
  owns: (name: string) => name.startsWith('kmip_agility_'),
  optional: ffi.OPTIONAL,
  build: 'cargo build -p kmipkit-agility-ffi',
};

let opened: Library<ffi.Functions> | undefined;

/**
 * Loads the C library of kmipkit-agility from `path`, or from where it is looked for: the file the
 * environment variable `KMIPKIT_AGILITY_LIBRARY` names, the copy inside the package, the system's
 * loader.
 *
 * Not needed: it is loaded the first time it is used. A program calls this first to say which file
 * to use. One of another binary interface is refused, with a `LibraryError`, unless `checkAbi` is
 * false.
 */
export function loadLibrary(path?: string, options: { checkAbi?: boolean } = {}): void {
  if (path !== undefined && typeof path !== 'string') {
    throw new TypeError(`the path of the library is a string, not ${kindOf(path)}`);
  }
  const { checkAbi = true } = options;
  if (typeof checkAbi !== 'boolean') {
    throw new TypeError(`checkAbi is true or false, not ${kindOf(checkAbi)}`);
  }
  if (opened !== undefined) {
    if (path === undefined) return;
    throw new LibraryError('the kmipkit-agility library is already loaded');
  }
  opened = openLibrary(WANTED, path, checkAbi);
}

/** The library, loaded the first time. */
export function library(): Library<ffi.Functions> {
  if (opened === undefined) loadLibrary();
  return opened!;
}

/** The functions of `kmipkit_agility.h` on this thread: only what never waits. */
export function lib(): ffi.Functions {
  return library().now;
}

/** The functions of `kmipkit_agility.h` on a thread of the addon. */
export function off(): Waiting<ffi.Functions> {
  return library().later;
}

/** Fails if the library is older than `release`, which added `what`: it would pass over it without
 * a word. */
export function needs(release: string, what: string): void {
  if (library().has(release)) return;
  throw new LibraryError(
    `the library kmipkit_agility_c is older than ${what}, and would ignore it: use ${release} or ` +
      'later',
    'ERR_KMIP_LIBRARY_TOO_OLD',
  );
}
