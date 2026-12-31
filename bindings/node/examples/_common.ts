// What every example shares: where the server is, and what to do when a call
// fails. Not an example itself.
//
// The server is named with environment variables, so that the examples run
// against any KMIP server without editing them:
//
//     KMIP_HOST              Host name of the server.            localhost
//     KMIP_PORT              Port.                               5696
//     KMIP_CA                PEM file with the authority that    the system's
//                            signed the server's certificate.
//     KMIP_CERT, KMIP_KEY    PEM files with the client           none
//                            certificate and its key.
//     KMIP_PROFILE           The product and version of the      none
//                            server, if the library has a
//                            profile for it: "Cosmian KMS
//                            5.30.0".
//     KMIP_CONNECTION        "per-request" opens a connection    one that
//                            for each request, for a server      stays open
//                            that closes it after each answer.
//     KMIP_TRACE             Set to anything to print every      off
//                            message exchanged.

import type { Event, Identifier, Item, Options } from 'kmipkit';
import {
  Client,
  Connection,
  KeyPurpose,
  KmipError,
  Profile,
  revocationReason,
  RevocationReasonCode,
  statusName,
  Tag,
  valueName,
} from 'kmipkit';

/** A variable of the environment, or undefined if it is not set or is empty. */
export function variable(name: string): string | undefined {
  return process.env[name] || undefined;
}

/** The trace function of KMIP_TRACE: every event, as text, to the standard error. */
export function trace(event: Event): void {
  console.error(event.text);
}

/** How to connect to the server the environment names. connect.ts does the same step by step. */
export function options(): Options {
  const settings: Options = {
    host: variable('KMIP_HOST') ?? 'localhost',
    port: Number(variable('KMIP_PORT') ?? 5696),
    caFile: variable('KMIP_CA'),
    certificateFile: variable('KMIP_CERT'),
    keyFile: variable('KMIP_KEY'),
  };
  const profile = variable('KMIP_PROFILE');
  if (profile !== undefined) {
    // A server that reads only some of the forms KMIP allows gets them from
    // its profile.
    const at = profile.lastIndexOf(' ');
    settings.profile =
      at < 0
        ? Profile.find(profile, '')
        : Profile.find(profile.slice(0, at), profile.slice(at + 1));
  }
  const connection = variable('KMIP_CONNECTION') ?? 'persistent';
  if (connection === 'per-request') settings.connection = Connection.PER_REQUEST;
  else if (connection !== 'persistent') {
    throw new Error(`KMIP_CONNECTION is persistent or per-request, not ${connection}`);
  }
  if (variable('KMIP_TRACE') !== undefined) settings.trace = trace;
  return settings;
}

/** The name the specification gives to a value of the enumeration that the tag holds ("Create" for
 * Tag.OPERATION and Operation.CREATE), or "?" for a value the standard does not define. */
export function nameOf(tag: Tag, value: number): string {
  return valueName(tag, value) ?? '?';
}

/** Says why a call failed: the kind of error, what happened, what the server gave as its reason if it
 * was the server that refused, and, when the library knows, what may fix it. `error.toString()` says
 * all of it in one go; here it is spelled out. */
export function report(error: KmipError): void {
  console.error(`error (${statusName(error.kind) ?? '?'}): ${error.message}`);
  if (error.resultReason !== 0) {
    console.error(`result reason: ${nameOf(Tag.RESULT_REASON, error.resultReason)}`);
  }
  if (error.hint !== null) console.error(`hint: ${error.hint}`);
  process.exitCode = 1;
}

/** Runs the body of an example, reporting its error if a call fails. Any other error is a fault of the
 * program: Node.js prints it. */
export async function main(body: () => Promise<void>): Promise<void> {
  try {
    await body();
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    report(error);
  }
}

/** Connects, runs an example with the client, and closes it. */
export async function run(example: (client: Client) => Promise<void>): Promise<void> {
  await main(async () => {
    const client = await Client.connect(options());
    try {
      await example(client);
    } finally {
      await client.close();
    }
  });
}

/** A name no other run of the examples uses. */
export function uniqueName(what: string): string {
  return `kmipkit-example-${what}-${String(process.pid)}`;
}

/** Why an object is revoked: the *Revocation Reason* structure Revoke takes. The examples always give
 * the same code. */
export function reason(message?: string): Item {
  return revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, message);
}

/** Creates an AES key of 256 bits called `name` that may do what `usage` says
 * (`CryptographicUsageMask`), and gives its identifier: the shortcut `client.createAesKey`, as
 * key-lifecycle.ts explains. */
export async function createAesKey(
  client: Client,
  name: string,
  usage: number,
): Promise<Identifier> {
  const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT, { name, usage });
  return uniqueIdentifier;
}

/** Removes an object from the server whatever state it is in, so that an example leaves nothing
 * behind: `client.retire` revokes it if it is Active, then destroys it. If the server refuses
 * that, it is asked again without a reason, which KMIP 3.0 lets a *Deactivate* leave out. Undefined
 * is accepted: an object that was never created. */
export async function retire(client: Client, identifier: Identifier | undefined): Promise<void> {
  if (identifier === undefined) return;
  try {
    await client.retire(identifier, reason());
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    await client.deactivate({ uniqueIdentifier: identifier }).catch(() => undefined);
    const gone = await client.destroy(identifier).catch(() => undefined);
    if (gone === undefined) {
      console.error(`could not destroy ${String(identifier)}: ${error.message}`);
    }
  }
}
