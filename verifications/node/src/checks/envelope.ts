// Envelope encryption (`Envelope` of kmipkit, docs/envelope.md) against the
// server: data sealed here with a data key that a KMS key protects with
// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
// moved to another KMS key, one message or a folder of files at once. The
// library does the work: a check that does not pass says what a program that
// seals data cannot do on this server.
//
// The counterpart of verifications/rust/src/checks/envelope.rs: the same
// checks, in the same order, with the same rows, variants and texts.

import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Client } from 'kmipkit';
import { Envelope, Integrity, KmipError } from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { isTransportFailure } from '../harness.ts';
import * as kit from '../kit.ts';

const AREA = Area.ENVELOPE;

// The data the checks seal.
const PLAINTEXT = Buffer.from('kmipkit envelope');
// The context the data is sealed with.
const CONTEXT = Buffer.from('table=users;column=iban');

/** The check ends here: its failure is recorded in the session. */
class Stop extends Error {}

/** What a step of `kit` gave; the check ends if it failed. */
function need<T>(value: T | null): T {
  if (value === null) throw new Stop();
  return value;
}

function ensure(s: Session, condition: boolean, what: string): void {
  if (!s.ensure(condition, what)) throw new Stop();
}

/** An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends. */
async function kmsKey(s: Session): Promise<string> {
  return need(await kit.activeAes(s, 256, kit.CIPHER_USAGE));
}

async function stepFailed(s: Session, name: string, error: unknown): Promise<never> {
  if (!(error instanceof KmipError)) throw error;
  if (isTransportFailure(error.kind)) await s.reconnect();
  s.failStep(name, error);
  throw new Stop();
}

/** A step of the envelope on the session's client. */
async function step<T>(s: Session, name: string, call: (client: Client) => Promise<T>): Promise<T> {
  const client = need(await s.client());
  try {
    return await call(client);
  } catch (error) {
    return stepFailed(s, name, error);
  }
}

function seal(s: Session, envelope: Envelope): Promise<Buffer> {
  return step(s, 'Seal', (c) => envelope.seal(c, PLAINTEXT, CONTEXT));
}

/** What must be refused as not authentic, and not for another reason. */
async function refused(
  s: Session,
  name: string,
  call: (client: Client) => Promise<unknown>,
): Promise<void> {
  const client = need(await s.client());
  try {
    await call(client);
  } catch (error) {
    if (error instanceof Integrity) return;
    await stepFailed(s, name, error);
  }
  s.failWrong(`${name} was not refused`);
  throw new Stop();
}

/** The body of a check: `body` with envelopes it opens through `envelope()`, closed when it ends. */
function checked(
  body: (s: Session, envelope: (key: string, accept?: string) => Envelope) => Promise<void>,
) {
  return async (s: Session): Promise<boolean> => {
    const opened: Envelope[] = [];
    try {
      await body(s, (key, accept) => {
        const envelope = new Envelope(key, { accept: accept === undefined ? [] : [accept] });
        opened.push(envelope);
        return envelope;
      });
      return true;
    } catch (error) {
      if (error instanceof Stop) return false;
      throw error;
    } finally {
      await Promise.all(opened.map((envelope) => envelope.close()));
    }
  };
}

const sealAndOpen = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await seal(s, envelope);
  const opened = await step(s, 'Open', (c) => envelope.open(c, sealed, CONTEXT));
  ensure(s, opened.equals(PLAINTEXT), 'the data opened is not the data sealed');
});

const changed = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await seal(s, envelope);
  await refused(s, 'Open with another context', (c) =>
    envelope.open(c, sealed, Buffer.from('another context')),
  );
  sealed[sealed.length - 1]! ^= 1;
  await refused(s, 'Open of a changed byte', (c) => envelope.open(c, sealed, CONTEXT));
});

const rewrap = checked(async (s, envelopeWith) => {
  const firstKey = await kmsKey(s);
  const secondKey = await kmsKey(s);
  const [first, second] = [envelopeWith(firstKey), envelopeWith(secondKey)];
  const sealed = await seal(s, first);
  const rewrapped = await step(s, 'Rewrap', (c) => first.rewrap(c, sealed, secondKey));
  const opened = await step(s, 'Open with the second key', (c) =>
    second.open(c, rewrapped, CONTEXT),
  );
  ensure(s, opened.equals(PLAINTEXT), 'the data opened after the rewrap is not the data sealed');
});

/** Seals three files with one key, rewraps them to another, and runs the rewrap again. */
const rewrapFiles = checked(async (s, envelopeWith) => {
  const oldKey = await kmsKey(s);
  const newKey = await kmsKey(s);
  const [first, moving] = [envelopeWith(oldKey), envelopeWith(newKey, oldKey)];
  const folder = await mkdtemp(join(tmpdir(), 'kmipkit-verify-'));
  try {
    const files = ['0.sealed', '1.sealed', '2.sealed'].map((name) => join(folder, name));
    for (const file of files) await writeFile(file, await seal(s, first));
    const report = await step(s, 'Rewrap the files', (c) => moving.rewrapFiles(c, files));
    const [failed] = report.failed;
    ensure(
      s,
      failed === undefined,
      `${report.failed.size} of the files failed, ${failed?.[0]}: ${failed?.[1].message}`,
    );
    ensure(
      s,
      report.rewrapped === files.length,
      `${report.rewrapped} files rewrapped of ${files.length}`,
    );
    const again = await step(s, 'Rewrap the files again', (c) => moving.rewrapFiles(c, files));
    ensure(
      s,
      again.rewrapped === 0 && again.failed.size === 0,
      `the second run rewrapped ${again.rewrapped} files and failed ${again.failed.size}`,
    );
    const sealed = await readFile(files[0]!);
    const onlyNew = envelopeWith(newKey);
    const opened = await step(s, 'Open with the new key', (c) => onlyNew.open(c, sealed, CONTEXT));
    ensure(s, opened.equals(PLAINTEXT), 'a file opened after the rewrap is not the data sealed');
  } finally {
    await rm(folder, { recursive: true });
  }
});

export async function run(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Envelope: seal and open',
    'an Active AES-256 key',
    'Create; Activate; Encrypt (the data key, AES-GCM); Decrypt',
    sealAndOpen,
  );
  await s.check(
    AREA,
    'Envelope: a changed byte or another context is refused',
    'an Active AES-256 key',
    'Create; Activate; Encrypt; Decrypt (twice)',
    changed,
  );
  await s.check(
    AREA,
    'Envelope: rewrap to another key',
    'two Active AES-256 keys',
    'Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); ' + 'Decrypt',
    rewrap,
  );
  await s.check(
    AREA,
    'Envelope: rewrap of files, resumable',
    'three files sealed with one Active AES-256 key, moved to another',
    'Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each ' +
      'file); Decrypt',
    rewrapFiles,
  );
}
