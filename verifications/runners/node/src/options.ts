// The options of a run: flags on the command line, or the same names in the
// environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.
//
// The counterpart of verifications/runners/c/options.c and
// verifications/runners/rust/src/options.rs.

import { isIPv4, isIPv6 } from 'node:net';

import { InvalidArgument, Profile, vendorProduct } from 'kmipkit';

import type { Area, Table } from './catalogue.ts';
import { ONLY_RUST, places, SUITES, tableOf } from './catalogue.ts';

export const PROGRAM = 'kmipkit-verify-node';

// What a run may ask of a machine or of a server: past it, an option is refused
// before anything is done.
const MOST: Readonly<Record<string, number>> = { 'file-size': 2 ** 30, concurrency: 256 };

// Every option, in the order --help lists them: its flag, the placeholder of
// its value (empty for a switch) and what it is for.
const FLAGS: readonly (readonly [name: string, value: string, help: string])[] = [
  ['host', 'HOST', 'The server. The only option that is required.'],
  [
    'suite',
    'LIST',
    'What is tried, separated by commas: kmip (the default), post-quantum, agility, data, signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but load. --list-suites says what each one tries and needs.',
  ],
  [
    'list-suites',
    '',
    'Print the suites, their parts, what each needs of the server and its options.',
  ],
  [
    'transports',
    'LIST',
    'How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. ' +
      'Every check runs once over each. Default: ttlv-tls.',
  ],
  [
    'versions',
    'LIST',
    'The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of ' +
      'them the server lists in Discover Versions.',
  ],
  ['tls-port', 'PORT', 'The port of KMIP over TLS. Default: 5696.'],
  ['https-port', 'PORT', 'The port of KMIP over HTTPS. Default: 5696.'],
  ['https-path', 'PATH', 'The path of KMIP over HTTPS. Default: /kmip.'],
  ['ca', 'FILE', 'The CA certificates the server is verified with (PEM).'],
  ['cert', 'FILE', 'The client certificate (PEM), with --key.'],
  ['key', 'FILE', 'The client private key (PEM), with --cert.'],
  ['pkcs12', 'FILE', 'The client certificate and key as a PKCS#12 archive.'],
  ['pkcs12-password', 'TEXT', 'The password of the PKCS#12 archive.'],
  ['server-name', 'NAME', 'The name the server certificate is checked against.'],
  ['cipher-list', 'LIST', 'The TLS 1.2 cipher suites, as OpenSSL names them.'],
  [
    'allow-common-name',
    '',
    'Take the server certificate by its Common Name, if it has no other name.',
  ],
  ['insecure', '', 'Do not verify the server certificate.'],
  [
    'ipv6-host',
    'ADDRESS',
    'An IPv6 address of the server, for the IPv6 check. Default: one --host has.',
  ],
  [
    'connection',
    'MODE',
    'The connection: persistent (one kept open, the default) or per-request (one for each ' +
      'request, for a server that closes it after each answer).',
  ],
  ['timeout', 'SECONDS', 'How long to wait for the server in each read and write. Default: 30.'],
  ['username', 'TEXT', 'A Username and Password credential for every request.'],
  ['password', 'TEXT', 'Its password. Better in the environment than as a flag.'],
  [
    'vendor',
    'NAME',
    'The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are ' +
      'written by name in the flexible way, and the suite vendor runs too.',
  ],
  [
    'profile',
    'FILE',
    'A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible ' +
      'way is then its settings, at the newest version it lists, instead of every option ' +
      'that adapts to a server.',
  ],
  [
    'claims',
    'FILE',
    "What the server's documentation says it supports, to compare with what is measured " +
      '(see verifications/vendors for the format).',
  ],
  [
    'name',
    'NAME',
    "The name of the report file. Default: the server's name and version from Query.",
  ],
  ['output', 'DIR', 'Where the report is written. Default: the current directory.'],
  ['only', 'TEXT', 'Run only the rows whose name contains this. No report is written.'],
  [
    'server-settings',
    '',
    'Also try what changes the whole server for a moment, for every client: Set Constraints and Set Defaults. What the server says it had is put back after each check, also if the check fails; not if the run is stopped (Ctrl-C). Not on a server that others use.',
  ],
  [
    'policy',
    'PATH',
    "agility: policies of your own, a file or a folder, in place of the program's. Keys are made by their recipes.",
  ],
  ['policy-signers', 'FILE', 'agility: the public keys (PEM) that sign the policies of --policy.'],
  [
    'issuer',
    'ID',
    'agility: the certificate of the authority in the server that issues certificates. The private ' +
      'key of that authority has to be Active.',
  ],
  ['file-size', 'BYTES', 'data: the size of the large file. Default: 5242881, up to 1073741824.'],
  [
    'pkcs11-module',
    'FILE',
    'signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it.',
  ],
  [
    'cloud-key',
    'FILE',
    'transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made here, with which the result is opened and compared.',
  ],
  [
    'to-host',
    'HOST',
    'transfer: the second server, which gets copies of keys that this program makes, and destroys them. KMIP in TTLV over TLS.',
  ],
  ['to-port', 'PORT', 'transfer: its port. Default: 5696.'],
  ['to-ca', 'FILE', 'transfer: the CA certificates it is verified with (PEM).'],
  ['to-cert', 'FILE', 'transfer: the client certificate for it (PEM), with --to-key.'],
  ['to-key', 'FILE', 'transfer: the client private key for it (PEM), with --to-cert.'],
  ['to-profile', 'FILE', 'transfer: its server profile, as --profile.'],
  ['concurrency', 'NUMBER', 'client: how many threads, or calls at once. Default: 8, up to 256.'],
  [
    'listen',
    'ADDRESS:PORT',
    'client: where to wait for the requests of the server, an address it can reach. The certificate shown there is that of --cert.',
  ],
  ['verbose', '', 'Print the checks that pass too.'],
  ['help', '', 'Print this.'],
];

const SWITCHES: ReadonlySet<string> = new Set(
  FLAGS.filter(([, value]) => !value).map(([name]) => name),
);
const NAMES: ReadonlySet<string> = new Set(FLAGS.map(([name]) => name));

// The values given on the command line.
const given = new Map<string, string>();

/** What is wrong in the command line or the options. */
export class OptionError extends Error {}

/** Reads the command line (without the program name). */
export function parse(words: readonly string[]): void {
  given.clear();
  const rest = [...words];
  for (let word = rest.shift(); word !== undefined; word = rest.shift()) {
    if (!word.startsWith('--')) throw new OptionError(`${word}: options start with --`);
    const at = word.indexOf('=');
    const name = at < 0 ? word.slice(2) : word.slice(2, at);
    let value = at < 0 ? undefined : word.slice(at + 1);
    if (!NAMES.has(name)) throw new OptionError(`--${name}: no such option`);
    if (SWITCHES.has(name)) {
      if (value !== undefined) throw new OptionError(`--${name} takes no value`);
      value = 'yes';
    } else value ??= rest.shift();
    if (value === undefined) throw new OptionError(`--${name} needs a value`);
    given.set(name, value);
  }
  for (const [name, placeholder] of FLAGS) {
    const port = placeholder === 'PORT' ? valueOf(name) : undefined;
    if (port && !(/^[0-9]+$/.test(port) && Number(port) > 0 && Number(port) <= 65535)) {
      throw new OptionError(`--${name} ${port}: a port is a number from 1 to 65535`);
    }
  }
  for (const name of ['suite', 'transports', 'versions']) {
    if (optionList(name)?.length === 0) {
      throw new OptionError(`--${name} ${option(name) ?? ''}: the list is empty`);
    }
  }
  const address = option('ipv6-host');
  if (address !== null && !isOnlyIPv6(address)) {
    throw new OptionError(`--ipv6-host ${address}: not an IPv6 address`);
  }
  const mode = valueOf('connection');
  if (mode !== undefined && mode !== 'persistent' && mode !== 'per-request') {
    throw new OptionError(`--connection ${mode}: persistent or per-request`);
  }
  // Whatever is wrong with a switch is said before anything is done.
  for (const name of SWITCHES) {
    const said = valueOf(name);
    if (said && switchOf(said) === null) {
      throw new OptionError(
        `${variable(name)} is "${said}": a switch is 1, true, yes or on, or 0, false, no or off`,
      );
    }
  }
  asked = askedSuites();
  for (const name of new Set(SUITES.flatMap((suite) => suite.options))) {
    const of = SUITES.filter((suite) => suite.options.includes(name)).map((suite) => suite.key);
    if (option(name) !== null && !of.some(asksSuite)) {
      throw new OptionError(`--${name} is only for --suite ${of.join(',')}`);
    }
  }
  for (const [name, most] of Object.entries(MOST)) {
    const value = option(name);
    if (value && !(/^[0-9]+$/.test(value) && Number(value) >= 1 && Number(value) <= most)) {
      throw new OptionError(`--${name} ${value}: a number from 1 to ${most}`);
    }
  }
  const listen = option('listen');
  if (listen !== null && listenAddress() === null) {
    throw new OptionError(`--listen ${listen}: an IP address and a port`);
  }
  for (const [name, other] of [
    ['policy-signers', 'policy'],
    ['to-port', 'to-host'],
    ['to-ca', 'to-host'],
    ['to-cert', 'to-host'],
    ['to-key', 'to-host'],
    ['to-profile', 'to-host'],
    ['to-cert', 'to-key'],
    ['to-key', 'to-cert'],
  ] as const) {
    if (option(name) !== null && option(other) === null) {
      throw new OptionError(`--${name} needs --${other}`);
    }
  }
}

/** A suite, with its part if it names one. */
type Asked = readonly [suite: string, part: string | null];

// Those of --suite, once the options are read.
let asked: readonly Asked[] = [];

function askedSuites(): Asked[] {
  const vendor = option('vendor') !== null;
  const suites = optionList('suite') ?? (vendor ? ['kmip', 'vendor'] : ['kmip']);
  return suites.flatMap((name): Asked[] => {
    if (name === 'all') {
      const all = SUITES.filter((suite) => vendor || suite.key !== 'vendor');
      return all.map((suite) => [suite.key, null]);
    }
    const colon = name.indexOf(':');
    const key = colon < 0 ? name : name.slice(0, colon);
    const part = colon < 0 ? null : name.slice(colon + 1);
    if (ONLY_RUST.includes(key)) {
      throw new OptionError(
        `--suite ${name}: only the program of Rust has it (verifications/runners/rust)`,
      );
    }
    const suite = SUITES.find((one) => one.key === key);
    if (suite === undefined) {
      const known = SUITES.map((one) => one.key).join(', ');
      throw new OptionError(`--suite ${name}: it is one of ${known}, or all`);
    }
    const parts = suite.parts.map(([known]) => known);
    if (key === 'vendor' && !vendor) {
      const products = parts.filter((known) => known !== 'cases').join(', ');
      throw new OptionError(`--suite ${name} needs --vendor NAME: ${products}`);
    }
    if (part !== null && !parts.includes(part)) {
      throw new OptionError(`--suite ${name}: the parts of ${key} are ${parts.join(', ')}`);
    }
    if (key === 'vendor' && part !== null && part !== 'cases' && !vendorIs(part)) {
      throw new OptionError(`--suite ${name} needs --vendor ${part}`);
    }
    return [[key, part]];
  });
}

/** Whether --vendor names this product, which is a part of `vendor`. */
export function vendorIs(product: string): boolean {
  const known = vendorProduct(option('vendor') ?? '');
  return known !== null && known.toLowerCase().startsWith(product);
}

/** Whether the run is asked for something of this suite. */
export function asksSuite(suite: string): boolean {
  return asked.some(([key]) => key === suite);
}

/** Whether a row counts in this suite, in a part that the run asks for. */
export function asksIn(suite: string, table: Table, row: string): boolean {
  // Of the products, only the one the server is.
  if (table.suite === 'vendor' && table.part !== 'cases' && !vendorIs(table.part)) return false;
  return places(table, row).some(
    ([key, part]) =>
      key === suite && asked.some(([of, only]) => of === key && (only === null || only === part)),
  );
}

/** Whether a row of an area counts in a suite that the run is asked for. */
export function asksRow(area: Area, row: string): boolean {
  return SUITES.some((suite) => asksIn(suite.key, tableOf(area), row));
}

/** Whether the run is asked for a row: some suite of it is, and --only does not leave it out. */
export function asks(area: Area, row: string): boolean {
  return row.includes(option('only') ?? '') && asksRow(area, row);
}

/** A number given in an option, which was checked when they were read. */
export function numberOf(name: string, fallback: number): number {
  return Number(option(name) ?? fallback);
}

/** The address and the port of --listen; null if it is not one. */
export function listenAddress(): { host: string; port: number } | null {
  // An IPv6 address is between brackets.
  const [, six, four, port] =
    /^(?:\[([^\]]*)\]|([^:]*)):([0-9]+)$/.exec(option('listen') ?? '') ?? [];
  const host = six ?? four ?? '';
  const number = Number(port);
  if (!(six === undefined ? isIPv4(host) : isIPv6(host)) || !(number > 0 && number <= 65535)) {
    return null;
  }
  return { host, port: number };
}

/** The text of --list-suites: that of verifications/catalog/suites.txt. */
export function suitesText(): string {
  const lines = [
    'The suites of --suite LIST, separated by commas. SUITE:PART runs one part.',
    'The default is kmip, and vendor too with --vendor. all is every suite but load, and has',
    'vendor only with --vendor.',
  ];
  for (const suite of SUITES) {
    lines.push('', suite.key, `  ${suite.tries}`, `  Needs of the server: ${suite.needs}.`);
    if (suite.options.length > 0) {
      lines.push(`  Options of its own: ${suite.options.map((one) => `--${one}`).join(' ')}`);
    }
    lines.push(...suite.parts.map(([part, tries]) => `    ${part}: ${tries}`));
  }
  return `${lines.join('\n')}\n`;
}

/** Whether it is an IPv6 address, and not an IPv4 one written as IPv6. */
function isOnlyIPv6(address: string): boolean {
  if (!isIPv6(address)) return false;
  // A URL writes every address in its one short form, without the zone of a
  // link-local address, which is the system's.
  const { hostname } = new URL(`http://[${address.split('%', 1)[0]!}]`);
  return !hostname.startsWith('[::ffff:');
}

/** What the value of a switch says; null if it says nothing. */
function switchOf(value: string): boolean | null {
  const said = value.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(said)) return true;
  return ['0', 'false', 'no', 'off'].includes(said) ? false : null;
}

function variable(name: string): string {
  return `KMIPKIT_INTEROP_${name.toUpperCase().replaceAll('-', '_')}`;
}

/** What an option was given, on the command line or in the environment. */
function valueOf(name: string): string | undefined {
  return given.get(name) ?? process.env[variable(name)];
}

/** The value of an option, from its flag or from the environment. Null if it is not set, is empty, or is a
 * switch that says no. */
export function option(name: string): string | null {
  const value = valueOf(name);
  if (value && SWITCHES.has(name) && switchOf(value) !== true) return null;
  return value || null;
}

/** The items of an option that is a list separated by commas; null if the option is not set. */
export function optionList(name: string): string[] | null {
  const items = option(name)?.split(',') ?? null;
  return items && items.map((item) => item.trim()).filter((item) => item !== '');
}

const read = new Map<string, Profile | null>();

/** The profile in the file --profile names (or --to-profile, for the second server), at the newest version
 * it lists; null if the option is not set. Read once. */
export function profile(name: 'profile' | 'to-profile' = 'profile'): Profile | null {
  if (!read.has(name)) read.set(name, readProfile(name));
  return read.get(name) ?? null;
}

function readProfile(name: string): Profile | null {
  const path = option(name);
  if (path === null) return null;
  try {
    Profile.load(path);
  } catch (error) {
    if (!(error instanceof InvalidArgument)) throw error;
    throw new OptionError(`--${name} ${path}: ${error.message.replace(/^KMIPKit: /, '')}`);
  }
  // Profile.load does not say which versions the file lists, but they are now
  // among those the library knows: the newest the file accepts is its newest.
  const known = [...new Set(Profile.all().map((one) => one.version))];
  known.sort((a, b) => b.localeCompare(a, 'en', { numeric: true }));
  for (const version of known) {
    try {
      return Profile.fromFile(path, version);
    } catch (error) {
      if (!(error instanceof InvalidArgument)) throw error;
    }
  }
  throw new OptionError(`--${name} ${path}: it lists no version`);
}

/** The text of --help. */
export function usage(): string {
  const lines = FLAGS.map(
    ([name, value, help]) => `  --${name}${value && ` ${value}`}\n      ${help}\n`,
  );
  return (
    `${PROGRAM}: tries everything KMIP defines against a server and writes what it ` +
    `found as a report.\n\nUsage: ${PROGRAM} --host HOST [options]\n\n` +
    'Every option can also be given in the environment: --tls-port is ' +
    'KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or ' +
    `off.\n\n${lines.join('')}`
  );
}
