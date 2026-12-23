// The connection itself: the versions of TLS the server accepts, the hybrid
// post-quantum key exchange, and whether the server can be reached at an IPv6
// address. The KMIP Profiles require TLS 1.2 or later; the library offers
// nothing older.
//
// The counterpart of verifications/c/checks_connection.c and
// verifications/rust/src/checks/connection.rs.

import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

import { opensslVersion, QueryFunction, QueryRequest, TlsVersion } from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { option } from '../options.ts';

async function query(s: Session): Promise<boolean> {
  const request = new QueryRequest({ queryFunctions: [QueryFunction.QUERY_SERVER_INFORMATION] });
  return (await s.go('Query', request)) !== null;
}

/** --ipv6-host, else --host if it is an IPv6 address or a name with one. */
async function ipv6Address(): Promise<string | null> {
  const address = option('ipv6-host');
  if (address !== null) return address;
  const host = option('host');
  if (host === null) return null;
  if (isIP(host) !== 0) return isIP(host) === 6 ? host : null;
  // Every address of the name, as when connecting, and the first of IPv6:
  // asking for IPv6 only would make some up (::1 for localhost).
  try {
    const found = await lookup(host, { all: true, order: 'verbatim' });
    return found.find(({ family }) => family === 6)?.address ?? null;
  } catch {
    return null;
  }
}

async function tls12(s: Session): Promise<boolean> {
  await s.reach({ maximumTls: TlsVersion.TLS_1_2 });
  return query(s);
}

async function tls13(s: Session): Promise<boolean> {
  await s.reach({ minimumTls: TlsVersion.TLS_1_3 });
  return query(s);
}

const GROUP = 'X25519MLKEM768';

/** Whether the OpenSSL of the library is 3.5 or later, which has the group. */
function hasTheGroup(): boolean {
  const [, major, minor] = /(\d{1,3})\.(\d{1,3})/.exec(opensslVersion()) ?? [];
  // Where the version cannot be read the check is tried: an OpenSSL without
  // the group fails it when connecting.
  return major === undefined || Number(major) * 100 + Number(minor) >= 305;
}

async function hybrid(s: Session): Promise<boolean> {
  await s.reach({ minimumTls: TlsVersion.TLS_1_3, groups: GROUP });
  if (!(await query(s))) return false;
  const client = await s.client();
  if (client === null) return false;
  const group = (await client.tlsDetails())?.group ?? null;
  // As the Rust verifier prints an Option: Some("x25519") or None.
  const agreed = group === null ? 'None' : `Some("${group}")`;
  return s.ensure(group === GROUP, `the connection agreed on ${agreed}`);
}

async function ipv6(s: Session, address: string): Promise<boolean> {
  await s.reach({ address });
  s.note(`address: ${address}`);
  return query(s);
}

const told = new Set<string>();

/** Prints, once in a run, that a row of the table is not tried, unless --only leaves it out. */
function notTried(row: string, why: string): void {
  const only = option('only');
  if ((only !== null && !row.includes(only)) || told.has(row)) return;
  told.add(row);
  console.log(`${row}: not tried: ${why}`);
}

export async function run(s: Session): Promise<void> {
  const area = Area.CONNECTION;
  await s.check(
    area,
    'TLS 1.2',
    'nothing newer offered',
    'Query (Server Information), offering TLS 1.2 at most',
    tls12,
  );
  await s.check(
    area,
    'TLS 1.3',
    'nothing older accepted',
    'Query (Server Information), accepting TLS 1.3 only',
    tls13,
  );
  const row = 'TLS 1.3 with X25519MLKEM768';
  if (hasTheGroup()) {
    await s.check(
      area,
      row,
      'the hybrid post-quantum group alone',
      'Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only',
      hybrid,
    );
  } else notTried(row, 'this OpenSSL is older than 3.5');
  const address = await ipv6Address();
  if (address === null) {
    notTried('IPv6', '--host has no IPv6 address, and --ipv6-host gives none');
    return;
  }
  await s.check(
    area,
    'IPv6',
    'an IPv6 address of the server',
    'Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)',
    ipv6,
    address,
  );
}
