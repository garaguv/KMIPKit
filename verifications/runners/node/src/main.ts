#!/usr/bin/env node
// Verifies what a KMIP server does: tries everything KMIP defines against it
// with KMIPKit, through its Node.js package, check by check, and writes what
// it found as a report.
//
//     kmipkit-verify-node --host kms.example.com \
//         --ca ca.crt --cert client.crt --key client.key
//
// --help lists the options (in options.ts); every one can be given in the
// environment too. One run tries every check in each KMIP version (--versions;
// those the server offers by default) over each transport (--transports; TTLV
// over TLS by default).
//
// Every check is tried two ways. First the standard way: the library as it is
// by default, which is what KMIP says and nothing else. If that does not pass,
// the flexible way: with the options the library has to adapt to a server
// (enumerations in hexadecimal in JSON and XML, unreadable attributes kept
// instead of failing, the items of the product --vendor names by name). A check
// that passes either way passes, and the report says which; only one that fails
// both ways fails.
//
// A check never stops the run: its outcome is recorded (pass, the server
// refuses, the library fails, the result is wrong) and the next one starts.
// --suite says what is tried (--list-suites): what KMIP defines, by default.
// Each suite has its own result. A check that needs an option or an operation
// that is not there is not run, which is no failure.
//
// Every object a check creates has a name starting with `kmipkit-interop-` and
// is destroyed when the check ends.
//
// The report is `<name>-results.md` in --output. With --claims, it compares the
// outcomes with what the server's documentation says, which a file in
// verifications/vendors holds as data. With --profile, the flexible way is the
// settings of that profile.
//
// The process ends with 0 when the verification was done, whatever the server
// supports; with 1 when it could not be done (the server cannot be reached, an
// option is wrong), left objects on the server, or the constraints or the
// defaults of the server are not those of before.
//
// This is the Node.js counterpart of verifications/runners/rust and verifications/runners/c:
// the same options, the same checks and the same report, so that they can be
// compared.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, isAbsolute, join } from 'node:path';

import type { Client, Profile } from 'kmipkit';
import { KmipError, QueryFunction, Tag, vendorProduct, vendorProducts } from 'kmipkit';

import * as agility from './checks/agility.ts';
import * as algorithms from './checks/algorithms.ts';
import * as attributes from './checks/attributes.ts';
import * as client from './checks/client.ts';
import * as vendor from './checks/vendor.ts';
import * as connection from './checks/connection.ts';
import * as data from './checks/data.ts';
import * as envelope from './checks/envelope.ts';
import * as messages from './checks/messages.ts';
import * as objects from './checks/objects.ts';
import * as operations from './checks/operations.ts';
import * as policies from './checks/policies.ts';
import * as policyPlaces from './checks/policyPlaces.ts';
import * as signing from './checks/signing.ts';
import * as transfer from './checks/transfer.ts';
import * as versions from './checks/versions.ts';
import { Claims, ClaimsError } from './claims.ts';
import type { Config, Record, Transport } from './harness.ts';
import {
  ALL_VERSIONS,
  configLabel,
  Kind,
  Session,
  transportConnect,
  TRANSPORTS,
  TTLV_TLS,
  versionFromLabel,
  versionLabel,
  Way,
} from './harness.ts';
import {
  option,
  OptionError,
  optionList,
  parse,
  profile,
  PROGRAM,
  suitesText,
  usage,
} from './options.ts';
import type { ServerIdentity, Tally } from './report.ts';
import { askedSuites, MAY_BE_THEIRS, render, tallyOf } from './report.ts';
import { before, changed, look } from './settings.ts';

/** Why the verification could not be done at all. */
class Problem extends Error {}

/** The transports --transports names; TTLV over TLS, which every KMIP server has, when it is not set. */
function selectedTransports(): Transport[] {
  const keys = optionList('transports');
  if (keys === null) return [TTLV_TLS];
  const selected = keys.map((key) => {
    const found = TRANSPORTS.find((transport) => transport.key === key);
    if (found !== undefined) return found;
    const known = TRANSPORTS.map((transport) => transport.key).join(', ');
    throw new Problem(`--transports ${key}: it is one of ${known}`);
  });
  return [...new Set(selected)];
}

/** The versions --versions names; empty if it is not set. */
function askedVersions(): number[] {
  const asked = (optionList('versions') ?? []).map((label) => {
    const version = versionFromLabel(label);
    if (version !== 0) return version;
    throw new Problem(`--versions ${label}: KMIPKit speaks 2.0, 2.1 and 3.0`);
  });
  return [...new Set(asked)];
}

/** Asks the server who it is and which versions it has. */
async function identify(transport: Transport, version: number): Promise<ServerIdentity> {
  const server = { name: '', version: '', vendor: '', versions: '' };
  let client: Client;
  try {
    client = await transportConnect(transport, version, Way.STANDARD);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    const hint = error.hint === null ? '' : `. ${error.hint}`;
    throw new Problem(`cannot connect over ${transport.label}: ${error.message}${hint}`);
  }
  try {
    const { protocolVersions } = await client.discoverVersions();
    server.versions = (protocolVersions ?? [])
      .map((item) =>
        [Tag.PROTOCOL_VERSION_MAJOR, Tag.PROTOCOL_VERSION_MINOR]
          .map((tag) => item.child(tag)?.getInteger() ?? 0)
          .join('.'),
      )
      .join(', ');
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
  }
  try {
    const answer = await client.query({
      queryFunctions: [QueryFunction.QUERY_SERVER_INFORMATION],
    });
    const information = answer.serverInformation;
    server.vendor = answer.vendorIdentification ?? '';
    server.name = information?.child(Tag.SERVER_NAME)?.getText() ?? '';
    server.version = information?.child(Tag.SERVER_VERSION)?.getText() ?? '';
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
  }
  await client.close();
  return server;
}

/** The name of the report file: letters, digits, dots and hyphens. */
function fileName(server: ServerIdentity): string {
  const name = option('name') ?? `${server.name} ${server.version}`;
  const slug = name.toLowerCase().replaceAll(/[^a-z0-9.]+/g, '-');
  return slug.replaceAll(/^-|-$/g, '') || 'kmip-server';
}

/** The options that say what was verified, as a command line: no files and no secrets, so that the report
 * can show it. */
function command(): string {
  const shown = [
    'host',
    'transports',
    'versions',
    'tls-port',
    'https-port',
    'https-path',
    'connection',
    'vendor',
    'name',
    'suite',
    'file-size',
    'concurrency',
    'server-settings',
    'profile',
    'claims',
  ];
  const parts = shown.flatMap((name) => {
    const value = option(name);
    if (value === null) return [];
    if (name === 'server-settings') return ['--server-settings'];
    // An absolute path says where the files of whoever ran it are.
    const file = name === 'profile' || name === 'claims';
    return [`--${name} ${file && isAbsolute(value) ? basename(value) : value}`];
  });
  return parts.join(' ');
}

function readClaims(path: string): Claims {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new Problem(`${path}: ${(error as NodeJS.ErrnoException).code ?? 'cannot be read'}`);
  }
  try {
    return Claims.parse(text);
  } catch (error) {
    if (!(error instanceof ClaimsError)) throw error;
    throw new Problem(`${path}: ${error.message}`);
  }
}

/** The checks, by the part of KMIP they try. */
const CHECKS = [
  operations,
  messages,
  connection,
  objects,
  algorithms,
  attributes,
  versions,
  agility,
  policies,
  policyPlaces,
  envelope,
  data,
  signing,
  transfer,
  client,
  vendor,
];

/** The result of a suite in a line. */
function sentence({ passed, tried, flexible, notRun }: Tally): string {
  return (
    `${passed} of ${tried} checks pass, ${flexible} of them only the flexible way; ` +
    `${notRun} not run`
  );
}

/** The run. Resolves to 0 if the verification was done, 1 if it left something undone; rejects with a
 * Problem if it could not be done at all. */
async function run(): Promise<number> {
  if (option('help') !== null) {
    process.stdout.write(usage());
    return 0;
  }
  if (option('list-suites') !== null) {
    process.stdout.write(suitesText());
    return 0;
  }
  if (option('host') === null) {
    throw new Problem('--host is required (--help lists the options)');
  }
  // The product --vendor names, among those KMIPKit has tables for.
  const vendor = option('vendor');
  const product = vendor === null ? null : vendorProduct(vendor);
  if (vendor !== null && product === null) {
    throw new Problem(`--vendor ${vendor}: KMIPKit has tables for ${vendorProducts().join(', ')}`);
  }
  const adapted: Profile | null = profile();
  profile('to-profile');
  const claimsPath = option('claims');
  const documented = claimsPath === null ? null : readClaims(claimsPath);

  const transports = selectedTransports();
  let asked = askedVersions();
  const server = await identify(transports[0]!, asked[0] ?? 0);
  console.log(`server: ${server.name} ${server.version}`);
  if (asked.length === 0) {
    // Those of the versions KMIPKit speaks that the server offers.
    const offered = server.versions.split(', ');
    asked = ALL_VERSIONS.filter((version) => offered.includes(versionLabel(version)));
    if (asked.length === 0) {
      throw new Problem(
        'the server offers no KMIP version KMIPKit speaks (Discover Versions: ' +
          `${server.versions}); --versions says which to try anyway`,
      );
    }
  }

  // Every version over every transport, in the order of the report.
  const configs: Config[] = asked.flatMap((version) =>
    transports.map((transport) => ({ version, transport })),
  );

  // Before anything else is asked, whatever the suites.
  const had = await look(configs);
  const told = before(had);
  for (const text of told.notes) console.log(text);
  for (const text of told.warnings) console.log(`WARNING: ${text}`);

  const records: Record[] = [];
  const leftBehind: string[] = [];
  for (const config of configs) {
    const label = configLabel(config);
    console.log(`--- KMIP ${label} ---`);
    const session = new Session(config);
    try {
      for (const checks of CHECKS) await checks.run(session);
    } finally {
      await session.close();
    }
    for (const suite of askedSuites()) {
      console.log(`${suite.key}, ${label}: ${sentence(tallyOf(session.records, suite, config))}`);
    }
    records.push(...session.records);
    leftBehind.push(...session.leftBehind);
  }

  const others = changed(had, await look(configs));
  told.warnings.push(...others);
  const doubt = told.warnings.length > 0;
  console.log('--- result of each suite ---');
  for (const suite of askedSuites()) {
    const tally = tallyOf(records, suite);
    const theirs = doubt && tally.failed > 0 ? MAY_BE_THEIRS : '';
    console.log(`${suite.key}: ${sentence(tally)}${theirs}`);
  }
  for (const text of others) console.log(`WARNING: ${text}`);

  const document = render({
    records,
    configs,
    server,
    leftBehind,
    settings: told,
    doubt,
    claims: documented,
    vendor: product,
    profile: adapted,
    command: command(),
  });
  if (option('only') !== null) console.log('partial run (--only): the report is not written');
  else {
    const directory = option('output') ?? '.';
    const path = join(directory, `${fileName(server)}-results.md`);
    try {
      mkdirSync(directory, { recursive: true });
      writeFileSync(path, document);
    } catch (error) {
      throw new Problem(`${path}: ${(error as NodeJS.ErrnoException).code ?? 'cannot be written'}`);
    }
    console.log(`report written to ${path}`);
  }

  let result = others.length > 0 ? 1 : 0;
  if (leftBehind.length > 0) {
    console.error(`objects left on the server: ${leftBehind.join(', ')}`);
    result = 1;
  }
  // A check that could not even reach the server says nothing about it.
  const unreachable = records.filter(
    ({ outcome }) => outcome.kind === Kind.TRANSPORT && outcome.step === 'connect',
  ).length;
  if (unreachable > 0) {
    console.error(`${unreachable} checks could not connect`);
    result = 1;
  }
  return result;
}

try {
  parse(process.argv.slice(2));
  process.exitCode = await run();
} catch (problem) {
  if (!(problem instanceof OptionError || problem instanceof Problem)) throw problem;
  console.error(`${PROGRAM}: ${problem.message}`);
  process.exitCode = 1;
}
