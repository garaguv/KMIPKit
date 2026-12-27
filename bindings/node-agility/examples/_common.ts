// What the examples share: how to connect to the server the environment names,
// as the examples of the core do, a unique name, how to leave nothing behind,
// and the central server of the examples that have one. Not an example itself.
//
//     KMIP_HOST              Host name of the server.            localhost
//     KMIP_PORT              Port.                               5696
//     KMIP_CA                PEM file with the authority that    the system's
//                            signed the server's certificate.
//     KMIP_CERT, KMIP_KEY    PEM files with the client           none
//                            certificate and its key.
//     CENTRAL_CERT,          PEM files with the central          none
//     CENTRAL_KEY            server's certificate, for
//                            localhost, and its key.

import { copyFileSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';

import type { Client, Identifier, Options, RequestHook } from 'kmipkit';
import {
  Attributes,
  CreateRequest,
  KmipError,
  ObjectType,
  revocationReason,
  RevocationReasonCode,
  Tag,
} from 'kmipkit';
import type { Change } from 'kmipkit-agility';
import { CentralServer, ChangeKind, Source } from 'kmipkit-agility';

/** The sample policy. */
export const SAMPLE = join(import.meta.dirname, '../../../docs/agility/samples/payments.yaml');

/** A variable of the environment, or undefined if it is not set or is empty. */
export function variable(name: string): string | undefined {
  return process.env[name] || undefined;
}

/** A variable that must be set; the program ends if it is not. */
export function required(name: string): string {
  const value = variable(name);
  if (value === undefined) {
    console.error(`error: ${name} is not set`);
    process.exit(1);
  }
  return value;
}

/** How to connect to the server the environment names, every request going through
 * `requestHook`. */
export function options(requestHook?: RequestHook): Options {
  return {
    host: variable('KMIP_HOST') ?? 'localhost',
    port: Number(variable('KMIP_PORT') ?? 0),
    caFile: variable('KMIP_CA'),
    certificateFile: variable('KMIP_CERT'),
    keyFile: variable('KMIP_KEY'),
    requestHook,
  };
}

/** Runs `body` with a folder of its own, which is removed after. */
export async function inFolder(
  what: string,
  body: (folder: string) => Promise<void>,
): Promise<void> {
  const folder = mkdtempSync(join(tmpdir(), `kmipkit-example-${what}-`));
  try {
    await body(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

/** Makes `folder` the folder of a central server: the sample policy, and a clients.yaml that gives it
 * to every program. */
export function centralFolder(folder: string): void {
  copyFileSync(SAMPLE, join(folder, 'payments.yaml'));
  writeFileSync(
    join(folder, 'clients.yaml'),
    'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n',
  );
}

/** Puts a new version in the folder as a whole: written apart, then renamed over the old one. Windows
 * does not replace a file while somebody reads it: it is tried for a second. */
export async function write(folder: string, text: string, name = 'payments.yaml'): Promise<void> {
  const temporary = join(folder, `.${name}.new`);
  writeFileSync(temporary, text);
  for (let left = 99; ; left -= 1) {
    try {
      renameSync(temporary, join(folder, name));
      return;
    } catch (inUse) {
      if (left === 0 || (inUse as NodeJS.ErrnoException).code !== 'EPERM') throw inUse;
      await setTimeout(10);
    }
  }
}

/** A central server of `folder` on a free port, which reads it five times a second. It asks the
 * programs for a certificate signed by the authority of KMIP_CA. */
export async function centralServer(folder: string): Promise<CentralServer> {
  return await CentralServer.start({
    folder,
    certificateFile: required('CENTRAL_CERT'),
    keyFile: required('CENTRAL_KEY'),
    caFile: required('KMIP_CA'),
    address: '127.0.0.1:0',
    everyMs: 200,
  });
}

/** What the program reads its policies from: `central`, with the certificate of KMIP_CERT. */
export function centralSource(central: CentralServer): Source {
  return Source.central({
    host: 'localhost',
    port: central.port,
    caFile: required('KMIP_CA'),
    certificateFile: required('KMIP_CERT'),
    keyFile: required('KMIP_KEY'),
  });
}

/** Waits until the program listens to the server. */
export async function waitListening(central: CentralServer): Promise<void> {
  for (let tries = 0; tries < 100; tries += 1) {
    const clients = (await central.status())['clients'] as { connected: boolean }[];
    if (clients.some(({ connected }) => connected)) return;
    await setTimeout(100);
  }
  throw new Error('the program does not listen');
}

/** The name of a kind of change: "APPLIED". */
export function kindName(kind: number): string {
  return Object.entries(ChangeKind).find(([, value]) => value === kind)?.[0] ?? String(kind);
}

/** Waits for the next change the store tells, which must be of `kind`. */
export async function expect(changes: Change[], kind: ChangeKind): Promise<Change> {
  for (let tries = 0; tries < 500 && changes.length === 0; tries += 1) await setTimeout(20);
  const change = changes.shift();
  if (change?.kind !== kind) {
    throw new Error(`expected ${kindName(kind)}, and the store told ${JSON.stringify(change)}`);
  }
  return change;
}

/** A name no other run of the example has. */
export function uniqueName(what: string): string {
  return `kmipkit-example-${what}-${String(process.pid)}`;
}

/** A symmetric key of `algorithm`, written by the program, not by a recipe. */
export function symmetricKey(algorithm: number, length: number): CreateRequest {
  return new CreateRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length),
  });
}

/** Why the examples revoke what they made. */
export const reason = () => revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);

/** Removes an object from the server whatever state it is in. */
export async function retire(client: Client, identifier: Identifier): Promise<void> {
  try {
    await client.retire(String(identifier), reason());
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    console.error(`could not destroy ${String(identifier)}: ${error.message}`);
  }
}
