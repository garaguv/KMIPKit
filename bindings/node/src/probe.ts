/**
 * The probe: what a KMIP server needs beyond the standard, measured setting by setting and written as
 * a profile, with nothing of its own left on the server (docs/node/probe.md in the repository).
 *
 *     import { run } from 'kmipkit/probe';
 *
 *     const result = await run({ connection: { host: 'kms.example.com' } });
 *     console.log(result.profile);
 *
 * `run` measures from a program's own code, `cleanup` finishes what a run that was killed left, and
 * `command` is the whole command `kmipkit-probe`, which the package brings.
 *
 * Whatever ends a run, its objects are destroyed before the promise is settled: its end, a failure or
 * `ProbeOptions.signal`. A process that is killed meanwhile (Ctrl-C does it, unless the program
 * listens to `SIGINT`) leaves them: give a `signal`, and a `ledger` for `cleanup`.
 *
 * @module
 */

import type {
  ProbeExit,
  ProbeOutcome,
  ProbeRemains,
  ProbeTransport,
  ProbeVerdict,
  Version,
} from './constants.ts';
import { keeping, loose } from './convert.ts';
import { attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import { tell } from './life.ts';
import type { Callback, Pointer, Struct } from './native.ts';
import { addon, callback, lib, library, LibraryError, off, readSized, readText } from './native.ts';
import type { Options } from './options.ts';
import { numbersToC, optionsToC, scalarsToC } from './options.ts';
import { callable, fields, kindOf, list, text } from './values.ts';

/** What a run of the probe is told. Only `connection` is required: what is 0, empty or not given is
 * the default. */
export interface ProbeOptions {
  /** The server and how to reach it: `host`, the fields of TLS, the waiting (`timeoutMs`,
   * `connectTimeoutMs`, `exchangeTimeoutMs`), `username` and `password`, `httpsPath`, and in
   * `versions` the versions of KMIP to measure (none: every one the server answers in). The probe
   * opens every connection and tries every setting itself, so any other field that is set is an
   * `InvalidArgument` that names it. */
  connection: Options;
  /** The port of KMIP over TLS. 0: 5696. */
  tlsPort?: number | undefined;
  /** The port of KMIP over HTTPS. 0: 9998. */
  httpsPort?: number | undefined;
  /** The ways of talking to the server to measure. None of them: the four. Keep one in TTLV: JSON and
   * XML are compared with it. */
  transports?: readonly ProbeTransport[] | undefined;
  /** The vendor tables of the product (`'cosmian'`): `extensionNames` is measured with them. Not
   * given: it is not. */
  vendor?: string | null | undefined;
  /** The product's name in the profile. Not given: what the server says it is. If the server does not
   * say it, the run measures nothing without this: `ProbeExit.FAILED`, and `ProbeResult.problems` says
   * what to give. */
  product?: string | null | undefined;
  /** Its version in the profile. Not given: the server's, and required in the same way if it gives
   * none. */
  productVersion?: string | null | undefined;
  /** Who makes it. Not given: the *Vendor Identification* the server gives, and required in the same
   * way if it gives none. It is not `vendor`, which names tables of the library. */
  productVendor?: string | null | undefined;
  /** The identifier of the run, in the names of its objects (`kmipkit-probe-<run>-<n>`): letters and
   * digits, at most 32. Not given: a new one. `cleanup` takes that of the run to clean up. */
  run?: string | null | undefined;
  /** The date of the notes of the profile, `YYYY-MM-DD`. Not given: today, in UTC. */
  date?: string | null | undefined;
  /** A file, which must not be there, where the run lists its objects as it goes: the only file it
   * writes. `cleanup` reads it. Not given: none, and then nothing lists what a run that was killed had
   * made. */
  ledger?: string | null | undefined;
  /** Send nothing that creates or changes anything: the settings that need an object are not
   * measured. */
  readOnly?: boolean | undefined;
  /** Keep every exchange, without credentials or key material: `ProbeResult.transcript`. */
  record?: boolean | undefined;
  /** A transcript to play back instead of talking to a server, with the `run` and the `date` of its
   * run. */
  replay?: string | null | undefined;
  /** Told each request before it is sent: its number and what it asks. */
  progress?: ((request: number, what: string) => void) | null | undefined;
  /** Stops the run when it is aborted: the request under way is waited for, its objects are destroyed,
   * and `run` gives its result with `ProbeResult.stopped`, `ProbeExit.FAILED` and no profile. */
  signal?: AbortSignal | null | undefined;
}

/** What was found for one setting. */
export interface ProbeFinding {
  /** The setting, by its name in a profile: `mask_names`. */
  readonly setting: string;
  /** What was found. */
  readonly outcome: ProbeOutcome;
  /** The value the server needs, by its name in a profile (`ProbeOutcome.NEEDS`); null otherwise. */
  readonly value: string | null;
  /** Why (`ProbeOutcome.NOT_PROBED`, `CONFLICT`); null otherwise. */
  readonly why: string | null;
  /** The outcome in the words of the report. */
  readonly text: string;
  /** The numbers of the requests that show it in the report. */
  readonly evidence: readonly number[];
  /** What was found on each transport and version. */
  readonly details: readonly string[];
}

/** Something seen of the server that no setting changes: what it answers to a *Query Function*,
 * whether it has an operation it lists, which attributes it sends otherwise than KMIP defines them. */
export interface ProbeObservation {
  /** What was looked at, by its name in KMIP: `Query Extension Map`. */
  readonly subject: string;
  /** The way of talking to the server. */
  readonly transport: ProbeTransport;
  /** The version of KMIP of the messages. */
  readonly version: Version;
  /** What KMIP says of it. */
  readonly verdict: ProbeVerdict;
  /** What was seen, in one line. */
  readonly text: string;
  /** The numbers of the requests that show it in the report. */
  readonly evidence: readonly number[];
}

/** An object the probe made, and what remains of it. */
export interface ProbeObject {
  /** Its *Unique Identifier*. */
  readonly uniqueIdentifier: string;
  /** Its name, `kmipkit-probe-<run>-<n>`. */
  readonly name: string;
  /** What it is, in a few words. */
  readonly kind: string;
  /** What the server answered to *Destroy*. */
  readonly destroyed: string;
  /** What remains of it. Only `ProbeRemains.LEFT` may still be usable: `cleanup` tries again. */
  readonly remains: ProbeRemains;
  /** The same in words, with what the server said. */
  readonly remainsText: string;
}

/** Objects that may be on the server although the probe cannot say so: the answer to the request that
 * made them was lost, and the server does not tell them from others. */
export interface ProbeLost {
  /** The names they would have. */
  readonly names: readonly string[];
  /** Why it is not known. */
  readonly why: string;
}

/** What `run` or `cleanup` found and did. */
export interface ProbeResult {
  /** How it ended: `ProbeExit.DONE`, `FAILED` or `NEEDS_PERSON`, the exit codes of the command. */
  readonly exit: ProbeExit;
  /** Whether it was stopped before it had measured everything. */
  readonly stopped: boolean;
  /** The identifier of the run. */
  readonly run: string;
  /** Why it did not end with `DONE`, for people. */
  readonly problems: readonly string[];
  /** The *Vendor Identification* the server gave, or null. This and the three after it are null after
   * a cleanup. */
  readonly vendorIdentification: string | null;
  /** The *Server Name* it gave, or null. */
  readonly serverName: string | null;
  /** The *Product Name* it gave, or null. */
  readonly productName: string | null;
  /** The *Server Version* it gave, or null. */
  readonly serverVersion: string | null;
  /** What was found for each setting; none after a cleanup. */
  readonly findings: readonly ProbeFinding[];
  /** What was seen of the server that no setting changes; none after a cleanup. */
  readonly observations: readonly ProbeObservation[];
  /** Each object of the run, and what remains of it. */
  readonly objects: readonly ProbeObject[];
  /** Where the probe cannot say whether an object is there. */
  readonly lost: readonly ProbeLost[];
  /** The profile, as text: for a file, or for `Profile.loadText`. Null if it could not be written. */
  readonly profile: string | null;
  /** The report, in Markdown: every request and what it showed. */
  readonly report: string;
  /** Every exchange, if `record` asked for them. */
  readonly transcript: string | null;
  /** Where a run played back differed from its transcript, or null. */
  readonly replayMismatch: string | null;
}

/**
 * Measures what the server needs beyond the standard. It takes from some seconds to minutes, and opens
 * its own connections.
 *
 * Whatever was found is a result, not an error: so is a run that could not be done
 * (`ProbeResult.exit`, `problems`). Options that cannot be are an `InvalidArgument`, before anything is
 * sent.
 */
export async function run(options: ProbeOptions): Promise<ProbeResult> {
  return await measure('kmip_probe_run', options, options.signal);
}

/** Destroys what a run that was killed left, and nothing else: the objects `options.ledger` lists, or
 * those with the names of `options.run`. Of the other options it reads `connection`, the ports and
 * `transports`, which are those of the run. It can be repeated. Nothing stops it. */
export async function cleanup(options: ProbeOptions): Promise<ProbeResult> {
  return await measure('kmip_probe_cleanup', options, null);
}

/** The command `kmipkit-probe`, whole, with its options (docs/probe.md) and the variables
 * `KMIPKIT_PROBE_*`, where the passwords go: it writes on the standard output and error of the process
 * (its file descriptors, not `process.stdout`) and the files of the run. Gives its exit code.
 * `signal` stops it: it cleans up first. */
export async function command(
  given: readonly string[],
  options: { signal?: AbortSignal | null | undefined } = {},
): Promise<number> {
  const texts = list(given, 'the arguments').map((each) => text(each, 'an argument'));
  return await stoppable(options.signal, (stop) =>
    keeping(async (keep) => {
      const array = keep.array(
        'p',
        texts.map((each) => keep.text(each)),
      );
      const code = keep.cell('i').set('value', 1);
      await attemptOff(keep, (error) =>
        off().kmip_probe_command(array, texts.length, stop, code.address, error),
      );
      return code.get('value');
    }),
  );
}

/** Runs `body` with what stops a run of the probe, told when `signal` is aborted. */
async function stoppable<T>(
  signal: AbortSignal | null | undefined,
  body: (stop: Pointer) => Promise<T>,
): Promise<T> {
  if (!library().has('probe')) {
    throw new LibraryError(
      'the KMIPKit library was built without the probe',
      'ERR_KMIP_LIBRARY_TOO_OLD',
    );
  }
  if (signal !== undefined && signal !== null && !(signal instanceof AbortSignal)) {
    throw new TypeError(`signal is an AbortSignal, not ${kindOf(signal)}`);
  }
  const stop = lib().kmip_probe_stop_new();
  if (stop === null) throw new Error('kmip_probe_stop_new gave nothing');
  const now = () => {
    lib().kmip_probe_stop_now(stop);
  };
  if (signal?.aborted === true) now();
  signal?.addEventListener('abort', now);
  try {
    return await body(stop);
  } finally {
    signal?.removeEventListener('abort', now);
    lib().kmip_probe_stop_free(stop);
  }
}

const SCALARS = {
  texts: [
    'vendor',
    'product',
    'productVersion',
    'productVendor',
    'run',
    'date',
    'ledger',
    'replay',
  ],
  bytes: [],
  flags: ['readOnly', 'record'],
  numbers: { tlsPort: 'uint16_t', httpsPort: 'uint16_t' },
} as const;
const FIELDS: ReadonlySet<string> = new Set([
  ...SCALARS.texts,
  ...SCALARS.flags,
  ...Object.keys(SCALARS.numbers),
  'connection',
  'transports',
  'progress',
  'signal',
]);

async function measure(
  name: 'kmip_probe_run' | 'kmip_probe_cleanup',
  options: ProbeOptions,
  signal: AbortSignal | null | undefined,
): Promise<ProbeResult> {
  const given = fields(options, FIELDS, 'ProbeOptions');
  return await stoppable(signal, (stop) =>
    keeping(async (keep) => {
      const { address, callbacks } = optionsToC(given.connection, keep);
      try {
        const c = keep.struct(ffi.kmip_probe_options).set('connection', address).set('stop', stop);
        scalarsToC(loose(c), given, SCALARS, keep, 'ProbeOptions');
        numbersToC(loose(c.get('transports')), given.transports, keep, 'ProbeOptions.transports');
        if (given.progress) {
          const told = progressCallback(callable(given.progress, 'ProbeOptions.progress'));
          callbacks.push(told);
          c.set('progress', told.function).set('progress_user', told.user);
        }
        const out = keep.cell('p');
        await attemptOff(keep, (error) => off()[name](c.address, out.address, error));
        const result = out.get('value')!;
        try {
          return read(result);
        } finally {
          lib().kmip_probe_result_free(result);
        }
      } finally {
        for (const each of callbacks) each.release();
      }
    }),
  );
}

function progressCallback(progress: (request: number, what: string) => void): Callback {
  return callback('kmip_probe_progress', (request: bigint, what: Pointer) => {
    tell('ProbeOptions.progress', progress, Number(request), readText(what) ?? '');
  });
}

const said = (at: Pointer | null) => readText(at) ?? '';

/** The numbers of a list of C. */
function numbers(of: Struct<typeof ffi.kmip_u32_list>): number[] {
  const count = of.get('count');
  const at = of.get('items');
  if (at === null) return [];
  const memory = addon().read(at, count * 4);
  return Array.from({ length: count }, (_, index) => memory.readUInt32LE(index * 4));
}

/** The texts of a list of C. */
function texts(of: Struct<typeof ffi.kmip_text_list>): string[] {
  const count = of.get('count');
  const at = of.get('items');
  if (at === null) return [];
  const memory = addon().read(at, count * 8);
  return Array.from({ length: count }, (_, index) => said(memory.readBigUInt64LE(index * 8)));
}

/** A copy of a `kmip_probe_result`. */
function read(result: Pointer): ProbeResult {
  const c = lib();
  function each<T>(
    count: (result: Pointer) => number,
    at: (result: Pointer, index: number) => Pointer | null,
    one: (at: Pointer) => T,
  ): T[] {
    return Array.from({ length: count(result) }, (_, index) => one(at(result, index)!));
  }
  return {
    exit: c.kmip_probe_result_exit(result),
    stopped: c.kmip_probe_result_stopped(result),
    run: said(c.kmip_probe_result_run(result)),
    problems: each(c.kmip_probe_result_problem_count, c.kmip_probe_result_problem_at, said),
    vendorIdentification: readText(c.kmip_probe_result_vendor_identification(result)),
    serverName: readText(c.kmip_probe_result_server_name(result)),
    productName: readText(c.kmip_probe_result_product_name(result)),
    serverVersion: readText(c.kmip_probe_result_server_version(result)),
    findings: each(c.kmip_probe_result_finding_count, c.kmip_probe_result_finding_at, (at) => {
      const found = readSized(ffi.kmip_probe_finding, at);
      return {
        setting: said(found.get('setting')),
        outcome: found.get('outcome'),
        value: readText(found.get('value')),
        why: readText(found.get('why')),
        text: said(found.get('text')),
        evidence: numbers(found.get('evidence')),
        details: texts(found.get('details')),
      };
    }),
    observations: each(
      c.kmip_probe_result_observation_count,
      c.kmip_probe_result_observation_at,
      (at) => {
        const seen = readSized(ffi.kmip_probe_observation, at);
        return {
          subject: said(seen.get('subject')),
          transport: seen.get('transport'),
          version: seen.get('version'),
          verdict: seen.get('verdict'),
          text: said(seen.get('text')),
          evidence: numbers(seen.get('evidence')),
        };
      },
    ),
    objects: each(c.kmip_probe_result_object_count, c.kmip_probe_result_object_at, (at) => {
      const made = readSized(ffi.kmip_probe_object, at);
      return {
        uniqueIdentifier: said(made.get('unique_identifier')),
        name: said(made.get('name')),
        kind: said(made.get('kind')),
        destroyed: said(made.get('destroyed')),
        remains: made.get('remains'),
        remainsText: said(made.get('remains_text')),
      };
    }),
    lost: each(c.kmip_probe_result_lost_count, c.kmip_probe_result_lost_at, (at) => {
      const missing = readSized(ffi.kmip_probe_lost, at);
      return { names: texts(missing.get('names')), why: said(missing.get('why')) };
    }),
    profile: readText(c.kmip_probe_result_profile(result)),
    report: said(c.kmip_probe_result_report(result)),
    transcript: readText(c.kmip_probe_result_transcript(result)),
    replayMismatch: readText(c.kmip_probe_result_replay_mismatch(result)),
  };
}
