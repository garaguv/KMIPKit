/**
 * Moving the keys and other objects of a KMIP server to another, with their attributes, state and
 * links: a rehearsal, a run that goes on after a stop, and a report with the old and the new
 * identifier of each. docs/transfer.md has what is moved, what each way loses, how to put the wrapping
 * key in both servers and what does not work. It is not the migration of `kmipkit-agility`, which
 * moves data to a new key in one server.
 *
 * @module
 */

import { Client } from './client.ts';
import type { TransferMaterial, TransferOutcome, TransferWay } from './constants.ts';
import { keeping } from './convert.ts';
import { attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import type { Pointer } from './native.ts';
import { lib, off, readSized, readText, readTexts } from './native.ts';
import { fields, flag, list, present, text } from './values.ts';

/** What a transfer moves, `everything` or `only`, and how. */
export interface TransferOptions {
  /** A rehearsal: asks both servers and says what would happen to each object. Nothing is written in
   * either, nor is the journal written. */
  dryRun?: boolean | undefined;
  /** All that the client of the source can see. Either this or `only` has to be given, and not both.
   * From 2.0.0 on. */
  everything?: boolean | undefined;
  /** Only these objects, by their *Unique Identifier* in the source; an empty array moves none. */
  only?: readonly string[] | null | undefined;
  /** The key that wraps the others on the way, an AES key *Active* in both servers: its identifier in
   * the source and that in the target. */
  wrappingKey?: { source: string; target: string } | null | undefined;
  /** Lets secret material pass in clear through the memory of this process, where it cannot go
   * wrapped. Without it, such an object is not moved. */
  allowClearMaterial?: boolean | undefined;
  /** Uses *Register* also if the target has *Import*. */
  registerOnly?: boolean | undefined;
  /**
   * Uses each key: the target encrypts or signs, and the key of the source decrypts or
   * verifies.
   */
  checkUse?: boolean | undefined;
}
const OPTIONS: ReadonlySet<string> = new Set([
  'dryRun',
  'everything',
  'only',
  'wrappingKey',
  'allowClearMaterial',
  'registerOnly',
  'checkUse',
]);
const WRAPPING_KEY: ReadonlySet<string> = new Set(['source', 'target']);

/** What became of an object of the source. */
export interface TransferredObject {
  /** Its *Unique Identifier* in the source; empty if it has a zero character, and `reason` says so. */
  readonly sourceId: string;
  /** That in the target, or null if it is not there, or if it has a zero character, and `reason`
   * says so. */
  readonly targetId: string | null;
  /** Its *Object Type*, by its name in KMIP; null if the source did not say. */
  readonly objectType: string | null;
  /** Its first *Name*, or null. */
  readonly name: string | null;
  /** What happened to it. */
  readonly outcome: TransferOutcome;
  /** Why it was not moved, or differs; null otherwise. */
  readonly reason: string | null;
  /** How it is made in the target; null if it did not get there. */
  readonly way: TransferWay | null;
  /** How its material travels; null if it did not get there. */
  readonly material: TransferMaterial | null;
  /** What the target does not have of it, each with its reason. */
  readonly lost: readonly string[];
  /** What both servers say the same of. Only `Digest` and `Use` say that it is the same key. */
  readonly compared: readonly string[];
  /** What could not be compared, and why. */
  readonly notCompared: readonly string[];
}

/** What `run` did. */
export interface TransferReport {
  /** Whether the run got to its end, every object is in the target (or would be, in a rehearsal) and
   * the servers say nothing different of any. What was lost on the way, and what could not be
   * compared, is in each object. */
  readonly complete: boolean;
  /** Why the run stopped before its end, or null if it did not. A connection that was lost or a
   * journal that could not be written, and then run it again; a source that gave in clear a key it was
   * asked for wrapped, or that does not list all of its objects. */
  readonly stopped: string | null;
  /** Whether it was a rehearsal. */
  readonly dryRun: boolean;
  /** The name the source was given. */
  readonly source: string;
  /** What there is to say of the run as a whole. */
  readonly notes: readonly string[];
  /** Each object, in the order they were moved. */
  readonly objects: readonly TransferredObject[];
  /** The report for people. */
  readonly text: string;
  /** The report as one JSON document. */
  readonly json: string;
  /** The table of identifiers, `source_id,target_id,object_type,name,outcome`, with a line for each
   * object that is in the target, but for one with a zero character in an identifier. What a
   * spreadsheet would run as a formula has a `'` before it. */
  readonly csv: string;
}

/**
 * Moves the objects of the server of `source` to that of `target`. Nothing is written in the source.
 * Neither client does anything else meanwhile, and nothing stops it but the end of the process.
 *
 *     const report = await transfer.run(old, now, 'old-kms', 'old-kms.journal', { everything: true });
 *     console.log(report.text);
 *
 * `sourceName` is a name for the source, that you choose and keep: 1 to 64 letters, digits, `-`, `_`
 * or `.`. Every object that is made has it in an *Alternative Name*, by which a later run knows it.
 * `journal` is a file with what was done, by identifiers and with no key: the same one to run it again
 * after a stop. It is made if it does not exist.
 *
 * An object that cannot be moved is in the report with its reason, and the others go on; so is a
 * connection that is lost once it has begun (`TransferReport.stopped`). It fails if none can be
 * moved: an `InvalidArgument` if both clients are the same one, or if the options say neither
 * `everything` nor `only`, or both; a `ConfigurationError` if the name,
 * the journal or the wrapping key cannot be used, or the target makes no objects; or what listing the
 * source failed with.
 */
export async function run(
  source: Client,
  target: Client,
  sourceName: string,
  journal: string,
  options: TransferOptions,
): Promise<TransferReport> {
  const given = fields(options, OPTIONS, 'TransferOptions');
  // What to move is never taken from the prototype of the options.
  const own = <K extends 'everything' | 'only'>(name: K) =>
    Object.hasOwn(given, name) ? given[name] : undefined;
  const [everything, only] = [own('everything'), own('only')];
  return await keeping(async (keep) => {
    const [name, file] = [
      keep.text(text(sourceName, 'sourceName')),
      keep.text(text(journal, 'journal')),
    ];
    const c = keep
      .struct(ffi.kmip_transfer_options)
      .set('dry_run', flag(given.dryRun ?? false, 'dryRun'))
      .set('everything', flag(everything ?? false, 'everything'))
      .set('allow_clear_material', flag(given.allowClearMaterial ?? false, 'allowClearMaterial'))
      .set('register_only', flag(given.registerOnly ?? false, 'registerOnly'))
      .set('check_use', flag(given.checkUse ?? false, 'checkUse'));
    if (present(given.wrappingKey)) {
      const wrapping = fields(given.wrappingKey, WRAPPING_KEY, 'wrappingKey');
      c.set('wrapping_key_in_source', keep.text(text(wrapping.source, 'wrappingKey.source')));
      c.set('wrapping_key_in_target', keep.text(text(wrapping.target, 'wrappingKey.target')));
    }
    if (present(only)) {
      const ids = list(only, 'only').map((each) => keep.text(text(each, 'only')));
      // With none it is still an array: none of them, not all of them.
      c.get('only').set('items', keep.array('p', ids)).set('count', ids.length);
    }
    return await withBoth(source, target, async (from, to) => {
      const out = keep.cell('p');
      await attemptOff(keep, (error) =>
        off().kmip_transfer(from, to, name, file, c.address, out.address, error),
      );
      const report = out.get('value')!;
      try {
        return read(report);
      } finally {
        lib().kmip_transfer_report_free(report);
      }
    });
  });
}

/** Runs `body` with both clients, that nothing else uses meanwhile. */
async function withBoth<T>(
  source: Client,
  target: Client,
  body: (source: Pointer, target: Pointer) => Promise<T>,
): Promise<T> {
  // The same one twice is for the library to refuse.
  if (source === target) return await Client.within(source, (one) => body(one, one));
  // `Client.within` says it of the source at once; of the target, only once the source is free,
  // which could be waiting for a transfer that waits for the call this one is in.
  target.life.outside();
  // Both turns are asked for now, and not one inside the other: two transfers
  // in opposite ways would wait for each other for ever.
  const ready = Promise.withResolvers<Pointer>();
  const done = Promise.withResolvers<void>();
  const other = Client.within(target, async (handle) => {
    ready.resolve(handle);
    await done.promise;
  });
  other.catch(ready.reject);
  ready.promise.catch(() => undefined);
  try {
    return await Client.within(source, async (handle) => {
      const to = await ready.promise;
      // A hook of the target cannot use it either.
      return await target.life.during(() => body(handle, to));
    });
  } finally {
    done.resolve();
  }
}

/** A copy of a `kmip_transfer_report`. */
function read(report: Pointer): TransferReport {
  const c = lib();
  const said = (at: Pointer | null) => readText(at) ?? '';
  return {
    complete: c.kmip_transfer_report_complete(report),
    stopped: readText(c.kmip_transfer_report_stopped(report)),
    dryRun: c.kmip_transfer_report_dry_run(report),
    source: said(c.kmip_transfer_report_source(report)),
    notes: Array.from({ length: c.kmip_transfer_report_note_count(report) }, (_, index) =>
      said(c.kmip_transfer_report_note(report, index)),
    ),
    objects: Array.from({ length: c.kmip_transfer_report_object_count(report) }, (_, index) =>
      objectOf(c.kmip_transfer_report_object(report, index)!),
    ),
    text: said(c.kmip_transfer_report_text(report)),
    json: said(c.kmip_transfer_report_json(report)),
    csv: said(c.kmip_transfer_report_csv(report)),
  };
}

function objectOf(at: Pointer): TransferredObject {
  const c = readSized(ffi.kmip_transferred_object, at);
  return {
    sourceId: readText(c.get('source_id')) ?? '',
    targetId: readText(c.get('target_id')),
    objectType: readText(c.get('object_type')),
    name: readText(c.get('name')),
    outcome: c.get('outcome'),
    reason: readText(c.get('reason')),
    way: c.get('way') || null,
    material: c.get('material') || null,
    lost: readTexts(c.get('lost')),
    compared: readTexts(c.get('compared')),
    notCompared: readTexts(c.get('not_compared')),
  };
}
