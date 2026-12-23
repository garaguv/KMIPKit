// The options of a run: flags on the command line, or the same names in the
// environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.
//
// The counterpart of verifications/c/options.c and
// verifications/rust/src/options.rs.

import { isIPv6 } from 'node:net';

import { InvalidArgument, Profile } from 'kmipkit';

export const PROGRAM = 'kmipkit-verify-node';

// Every option, in the order --help lists them: its flag, the placeholder of
// its value (empty for a switch) and what it is for.
const FLAGS: readonly (readonly [name: string, value: string, help: string])[] = [
  ['host', 'HOST', 'The server. The only option that is required.'],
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
  ['https-port', 'PORT', 'The port of KMIP over HTTPS. Default: 9998.'],
  ['https-path', 'PATH', 'The path of KMIP over HTTPS. Default: /kmip.'],
  ['ca', 'FILE', 'The CA certificates the server is verified with (PEM).'],
  ['cert', 'FILE', 'The client certificate (PEM), with --key.'],
  ['key', 'FILE', 'The client private key (PEM), with --cert.'],
  ['pkcs12', 'FILE', 'The client certificate and key as a PKCS#12 archive.'],
  ['pkcs12-password', 'TEXT', 'The password of the PKCS#12 archive.'],
  ['server-name', 'NAME', 'The name the server certificate is checked against.'],
  ['cipher-list', 'LIST', 'The TLS 1.2 cipher suites, as OpenSSL names them.'],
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
      'written by name in the flexible way, and the checks of its extensions run.',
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
      '(see verifications/claims for the format).',
  ],
  [
    'name',
    'NAME',
    "The name of the report file. Default: the server's name and version from Query.",
  ],
  ['output', 'DIR', 'Where the report is written. Default: the current directory.'],
  ['only', 'TEXT', 'Run only the rows whose name contains this. No report is written.'],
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
  for (const name of ['transports', 'versions']) {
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

let read: Profile | null | undefined;

/** The profile in the file --profile names, at the newest version it lists; null if the option is not set.
 * Read once. */
export function profile(): Profile | null {
  read ??= readProfile();
  return read;
}

function readProfile(): Profile | null {
  const path = option('profile');
  if (path === null) return null;
  try {
    Profile.load(path);
  } catch (error) {
    if (!(error instanceof InvalidArgument)) throw error;
    throw new OptionError(`--profile ${path}: ${error.message.replace(/^KMIPKit: /, '')}`);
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
  throw new OptionError(`--profile ${path}: it lists no version`);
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
