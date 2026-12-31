// Profiles: what is known of how a product at a version differs from the
// standard (docs/profiles.md).

import type { Negotiation, VersionFrom } from './constants.ts';
import type { Settings } from './core.ts';
import { SETTINGS } from './core.ts';
import { keepingNow, loose, responseToC } from './convert.ts';
import { attempt, setReadSent, withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import type { Arena, Pointer, Struct } from './native.ts';
import { lib, readSized, readStruct, readText } from './native.ts';
import { QueryResponse } from './operations.ts';
import type { Vendor } from './options.ts';
import { camel, kindOf, knownEncoding, text } from './values.ts';

/** Why a profile sets a setting: the fields of the `INTEROP` note the library keeps with it
 * (docs/interop.md in the repository). */
export interface ProfileNote {
  /** When the behaviour of the server was observed, `YYYY-MM-DD`. */
  readonly date: string;
  /** What the client does with the setting that it would not do without. */
  readonly change: string;
  /** What the server does, as observed. */
  readonly reason: string;
  /** What the specification or the KMIP Profiles say, with the section. */
  readonly standard: string;
  /** What shows it: the test that shows what the setting does without the server, or the request
   * that measured it. */
  readonly tested: string;
}

/** One setting of a profile, with why. */
export interface ProfileEntry {
  /** The setting, as `Options` names it: `'maskNames'`, `'negotiation'`... */
  readonly setting: string;
  /** The value the profile gives it: the member of that setting's constants (`MaskNames.NUMBER`). */
  readonly value: number;
  /** The first version of the product that needs it: `'5.30.0'`. */
  readonly since: string;
  /** The last version that needs it, or null if the later ones the profile knows need it too. */
  readonly until: string | null;
  /** Why: the server's behaviour, the standard and the test. */
  readonly note: ProfileNote;
}

/** How a server says it is the product of a profile, in its answer to *Query*
 * (`Profile.identifies`). Each text is compared whole, without regard to case. */
export interface ProfileIdentity {
  /** The *Vendor Identification* the server gives: `'cosmian'`. */
  readonly vendorIdentification: string;
  /** The *Server Name* of its *Server Information*, or null if the profile does not compare it. */
  readonly serverName: string | null;
  /** The *Product Name* of its *Server Information*, or null if the profile does not compare it. */
  readonly productName: string | null;
  /** Where the version of the product is read (`VersionFrom.SERVER_VERSION`). */
  readonly versionFrom: VersionFrom;
}

const said = (at: Pointer | null) => readText(at) ?? '';

/** The settings a structure of C holds; what is 0 is left out. */
export function settingsFromC(c: Struct<typeof ffi.kmip_settings>): Settings {
  const from = loose(c);
  const found: Record<string, number> = {};
  for (const name of SETTINGS) {
    const value = Number(from.get(name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)));
    // Of what is kept of an answer, -1 is that nothing is: here a 0.
    if (value !== 0) found[name] = Math.max(value, 0);
  }
  return found;
}

/**
 * A server's profile: one product at one version, whose settings the library keeps, built in or
 * loaded from a file (docs/profiles.md in the repository). Given to `Options.profile`, its settings
 * apply where the options say nothing, and the product is declared as `Options.vendors` would.
 *
 * Made with `Profile.find`, which says at once if the library has no profile for it, listed with
 * `Profile.all`, loaded with `Profile.fromFile`, or suggested for a server by
 * `Client.detectProfile`.
 */
export class Profile {
  /** The product, as people call it: `'Cosmian KMS'`. */
  readonly product: string;
  /** Its version: `'5.30.0'`. Only the versions the profile was prepared for are known. */
  readonly version: string;

  /** One made directly is checked when it connects, and by what reads it. */
  constructor(product: string, version: string) {
    this.product = text(product, 'Profile.product');
    this.version = text(version, 'Profile.version');
    Object.freeze(this);
  }

  static {
    setReadSent((error) => {
      const at = lib().kmip_error_sent(error);
      if (at === null) return null;
      const c = readSized(ffi.kmip_sent, at);
      const profile = c.get('profile');
      return {
        operation: c.get('operation') || null,
        encoding: knownEncoding(c.get('encoding')),
        settings: settingsFromC(readSized(ffi.kmip_settings, c.get('settings')!)),
        profile: profile === null ? null : Profile.#of(profile),
      };
    });
  }

  static #of(handle: Pointer): Profile {
    return new Profile(
      said(lib().kmip_profile_product(handle)),
      said(lib().kmip_profile_version(handle)),
    );
  }

  /** Every profile the library has, one per product and version: the built-in ones, then those
   * loaded, in the order they were loaded. Read again at each call. */
  static all(): Profile[] {
    const count = lib().kmip_profile_count();
    return Array.from({ length: count }, (_, index) => Profile.#of(lib().kmip_profile_at(index)!));
  }

  /** The profile of `product` at `version`: the product as people call it (`'Cosmian KMS'`, in any
   * case) or its name, in lower case with `_` between its words (`'cosmian_kms'`); the profile
   * found has the product's own name. An `InvalidArgument`, whose message names the products or the
   * versions the library knows, if it has none: a newer version may have fixed what the profile
   * works around, or broken something else, and only the program can decide to use the profile of
   * another one. */
  static find(product: string, version: string): Profile {
    return Profile.#of(new Profile(product, version).#handle());
  }

  // The profiles of the library live as long as the process.
  #handle(): Pointer {
    return found((arena, out, error) =>
      lib().kmip_profile_find(arena.text(this.product), arena.text(this.version), out, error),
    );
  }

  /** The product in lower case with `_` between its words, which `find` also accepts:
   * `'cosmian_kms'`. */
  get name(): string {
    return said(lib().kmip_profile_name(this.#handle()));
  }

  /** The product whose extensions a connection with this profile is told, at the profile's version
   * (as `Options.vendors` would), or null if the library has no extensions of it. */
  get vendor(): Vendor | null {
    const product = readText(lib().kmip_profile_vendor(this.#handle()));
    if (product === null) return null;
    const version = this.version.split('.').map(Number) as [number, number, number];
    return { product, version };
  }

  /** What the profile sets, each setting with why. */
  entries(): ProfileEntry[] {
    const handle = this.#handle();
    const count = lib().kmip_profile_entry_count(handle);
    return Array.from({ length: count }, (_, index) => {
      const c = readStruct(ffi.kmip_profile_entry, lib().kmip_profile_entry_at(handle, index)!);
      return {
        setting: camel(said(c.get('setting'))),
        value: c.get('value'),
        since: said(c.get('since')),
        until: readText(c.get('until')),
        note: {
          date: said(c.get('date')),
          change: said(c.get('change')),
          reason: said(c.get('reason')),
          standard: said(c.get('standard')),
          tested: said(c.get('tested')),
        },
      };
    });
  }

  /** What the profile sets, as `Settings`: only what it says. */
  settings(): Settings {
    return withArena((arena) => {
      const c = arena.struct(ffi.kmip_settings);
      const handle = this.#handle();
      attempt(arena, (error) => lib().kmip_profile_settings(handle, c.address, error));
      return settingsFromC(c);
    });
  }

  /** What the profile says of the agreement on the KMIP version, or 0 if it says nothing. */
  get negotiation(): Negotiation {
    return lib().kmip_profile_negotiation(this.#handle());
  }

  /** Where what the profile sets was measured: the `source` of its file, as its author wrote it (for
   * Cosmian KMS, the reports of its verification). */
  get source(): string {
    return said(lib().kmip_profile_source(this.#handle()));
  }

  /** Whether the profile is built into the library or was loaded from a file or a text. */
  get builtIn(): boolean {
    return lib().kmip_profile_built_in(this.#handle());
  }

  /** How a server says it is the product of the profile, in its answer to *Query*: what
   * `Client.detectProfile` compares. Null if the profile does not say: it cannot be detected. */
  get identifies(): ProfileIdentity | null {
    return withArena((arena) => {
      const c = arena.struct(ffi.kmip_profile_identity);
      if (!lib().kmip_profile_identifies(this.#handle(), c.address)) return null;
      return {
        vendorIdentification: said(c.get('vendor_identification')),
        serverName: readText(c.get('server_name')),
        productName: readText(c.get('product_name')),
        versionFrom: c.get('version_from'),
      };
    });
  }

  /** Which profile the server that gave `answer` (an answer to *Query* the program already has)
   * as `Client.detectProfile` says it. Only its *Vendor Identification* and *Server
   * Information* are read. It suggests and applies nothing. */
  static identify(answer: QueryResponse): DetectedProfile {
    if (!(answer instanceof QueryResponse)) {
      throw new TypeError(`answer is a QueryResponse, not ${kindOf(answer)}`);
    }
    return keepingNow((keep) => {
      const c = keep.struct(ffi.kmip_query_response);
      // Only the two fields read: a value elsewhere that no structure of C
      // could hold is no error of this.
      responseToC(answer, c, keep, new Set(['vendorIdentification', 'serverInformation']));
      const detected = keep.cell('p');
      attempt(keep, (error) => lib().kmip_profile_identify(c.address, detected.address, error));
      return takeDetected(detected.get('value')!);
    });
  }

  /** Loads the profile in the file at `path` (docs/profiles/format.md in the repository), as `load`
   * does, and gives it at `version`. A version the file does not have is an `InvalidArgument`, and
   * leaves the profile loaded at the versions it has. */
  static fromFile(path: string, version: string): Profile {
    const [file, of] = [text(path, 'path'), text(version, 'version')];
    return Profile.#of(
      found((arena, out, error) =>
        lib().kmip_profile_load_file(arena.text(file), arena.text(of), out, error),
      ),
    );
  }

  /** Loads the profile in `source`, as `loadText` does, and gives it at `version`. */
  static fromText(source: string, version: string): Profile {
    const [given, of] = [text(source, 'text'), text(version, 'version')];
    return Profile.#of(
      found((arena, out, error) =>
        lib().kmip_profile_load_text(arena.text(given), arena.text(of), out, error),
      ),
    );
  }

  /** Loads the profile in the file at `path`, in the format of the built-in ones
   * (docs/profiles/format.md in the repository), for the rest of the process: from then on `find`,
   * `all`, `Options.profile`, the detection and the hints know it, at every version it was prepared
   * for. Nothing is applied by itself.
   *
   * The file is checked strictly, as a built-in profile is: it is refused with `InvalidArgument`,
   * whose message says the file, the line, the column and the key, if it is not in the format, if it
   * sets what a profile never sets (TLS, credentials, the server's address, `identifier_check`,
   * `keep_unread_answer`), if it says something else than a profile the library has for the same
   * product and version (but for a built-in one that sets nothing: the one loaded wins), or once
   * the process has loaded 256. The same profile loaded again is the
   * one loaded first; a loaded profile is never freed nor changed. */
  static load(path: string): void {
    const file = text(path, 'path');
    withArena((arena) => {
      attempt(arena, (error) => lib().kmip_profile_load_file(arena.text(file), null, null, error));
    });
  }

  /** Loads the profile in `source`, as `load` does from a file: for a program that keeps its
   * profiles elsewhere. */
  static loadText(source: string): void {
    const given = text(source, 'text');
    withArena((arena) => {
      attempt(arena, (error) => lib().kmip_profile_load_text(arena.text(given), null, null, error));
    });
  }

  /** Checks the text of a profile as `loadText` would, without loading it: an `InvalidArgument`,
   * whose message says where and what is wrong, if it would be refused. It does not compare it with
   * the profiles the library has. */
  static validate(source: string): void {
    const given = text(source, 'text');
    withArena((arena) => {
      attempt(arena, (error) => lib().kmip_profile_validate(arena.text(given), error));
    });
  }

  /** `'Cosmian KMS 5.30.0'`. */
  toString(): string {
    return `${this.product} ${this.version}`;
  }
}

/** The handle a function of the library leaves in its `out`. */
function found(call: (arena: Arena, out: Pointer, error: Pointer) => number): Pointer {
  return withArena((arena) => {
    const out = arena.cell('p');
    attempt(arena, (error) => call(arena, out.address, error));
    return out.get('value')!;
  });
}

/**
 * What a server says it is, and the profiles there are for it (`Client.detectProfile`,
 * `Profile.identify`). A suggestion for the program, which decides: nothing applies a profile by
 * itself. `String()` says it in one sentence: `the server is Cosmian KMS 5.30.0; its profile: Cosmian
 * KMS 5.30.0`.
 */
export class DetectedProfile {
  /** The *Vendor Identification* the server gave, or null. */
  readonly vendorIdentification: string | null;
  /** The *Server Name* of its *Server Information*, or null. */
  readonly serverName: string | null;
  /** The *Product Name* of its *Server Information*, or null. */
  readonly productName: string | null;
  /** The *Server Version* of its *Server Information*, as it wrote it but for the spaces around it,
   * or null. */
  readonly serverVersion: string | null;
  /** The version of the product (`'5.30.0'`), when its *Server Version* is `major.minor.patch`; null
   * otherwise. */
  readonly version: string | null;
  /** The product, as a profile names it (`'Cosmian KMS'`), when a profile identifies the server;
   * null when none does. */
  readonly product: string | null;
  /** The profiles prepared for this product at this version: those loaded first, then the built-in
   * one. Mostly one, or none. */
  readonly profiles: readonly Profile[];
  /** When no profile was prepared for this version: the profile of the nearest older version the
   * library knows, or null. Never a profile for this server: it may have fixed what that one works
   * around, or broken something else. Only the program can decide to try it. */
  readonly nearest: Profile | null;
  readonly #text: string;

  /** A copy of a `kmip_detected`. @internal */
  constructor(handle: Pointer) {
    const c = lib();
    const profile = (at: Pointer) =>
      new Profile(said(c.kmip_profile_product(at)), said(c.kmip_profile_version(at)));
    this.vendorIdentification = readText(c.kmip_detected_vendor_identification(handle));
    this.serverName = readText(c.kmip_detected_server_name(handle));
    this.productName = readText(c.kmip_detected_product_name(handle));
    this.serverVersion = readText(c.kmip_detected_server_version(handle));
    this.version = readText(c.kmip_detected_version(handle));
    this.product = readText(c.kmip_detected_product(handle));
    this.profiles = Array.from({ length: c.kmip_detected_profile_count(handle) }, (_, index) =>
      profile(c.kmip_detected_profile_at(handle, index)!),
    );
    const nearest = c.kmip_detected_nearest(handle);
    this.nearest = nearest === null ? null : profile(nearest);
    this.#text = said(c.kmip_detected_text(handle));
  }

  /** The first of `profiles`: the profile for the server, if there is one. */
  get profile(): Profile | null {
    return this.profiles[0] ?? null;
  }

  toString(): string {
    return this.#text;
  }
}

/** A copy of a `kmip_detected`, which is freed. */
export function takeDetected(handle: Pointer): DetectedProfile {
  try {
    return new DetectedProfile(handle);
  } finally {
    lib().kmip_detected_free(handle);
  }
}
