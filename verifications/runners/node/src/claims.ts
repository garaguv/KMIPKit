// What a server's documentation says it supports, read from a file, so that
// the report can compare it with what the checks measure. The format is
// described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it is
// the same file the verifiers of the other languages read.

import type { Area, Table } from './catalogue.ts';
import { TABLES } from './catalogue.ts';
import { versionFromLabel } from './harness.ts';

/** What the documentation says about one row, for one KMIP version. */
export const Claim = {
  YES: 'yes',
  NO: 'no',
  NOT_APPLICABLE: 'n/a',
  UNLISTED: '-',
  /** The file says nothing of that KMIP version, or has no section for the table: nothing is
   * compared. Never written in a file. */
  NOT_COVERED: 'not covered',
} as const;
export type Claim = (typeof Claim)[keyof typeof Claim];

const WRITTEN: readonly string[] = [Claim.YES, Claim.NO, Claim.NOT_APPLICABLE, Claim.UNLISTED];

/** A claims file that is not well formed: the message says the line. */
export class ClaimsError extends Error {}

/** What is before and after the first `separator`; null if there is none. */
export function partition(text: string, separator: string): [string, string] | null {
  const at = text.indexOf(separator);
  return at < 0 ? null : [text.slice(0, at), text.slice(at + separator.length)];
}

export class Claims {
  /** The product and version the claims are about. */
  product = '';
  /** Where they were read. */
  source = '';
  readonly #versions: number[] = [];
  readonly #sources = new Map<Area, string>();
  /** The tables the file has a section for. */
  readonly #tables = new Set<Area>();
  readonly #rows = new Map<string, { claims: Claim[]; remark: string }>();

  static parse(text: string): Claims {
    const claims = new Claims();
    let current: Table | null = null;
    for (const [index, raw] of text.split('\n').entries()) {
      const line = raw.trim();
      if (line === '' || line.startsWith('#')) continue;
      try {
        current = claims.#readLine(current, line);
      } catch (wrong) {
        if (!(wrong instanceof ClaimsError)) throw wrong;
        throw new ClaimsError(`line ${index + 1}: ${wrong.message}`);
      }
    }
    if (claims.#versions.length === 0) throw new ClaimsError('no "versions:" line');
    return claims;
  }

  #readLine(current: Table | null, line: string): Table | null {
    if (line.startsWith('[') && line.endsWith(']')) {
      const key = line.slice(1, -1).trim();
      const found = TABLES.find((table) => table.key === key);
      if (found === undefined) throw new ClaimsError(`no table is called ${key}`);
      this.#tables.add(found.area);
      return found;
    }
    const row = partition(line, ' = ');
    if (row !== null) {
      if (current === null) throw new ClaimsError('a row before any [table]');
      this.#readRow(current, row[0], row[1]);
      return current;
    }
    const [key, value] = partition(line, ':') ?? ['', ''];
    if (key === 'source') {
      if (current === null) this.source = value.trim();
      else this.#sources.set(current.area, value.trim());
      return current;
    }
    if (key === 'product' && current === null) {
      this.product = value.trim();
      return current;
    }
    if (key === 'versions' && current === null) {
      for (const label of value.trim().split(/\s+/)) {
        const version = versionFromLabel(label);
        if (version === 0) throw new ClaimsError(`${label} is not a KMIP version`);
        if (this.#versions.length === 3) throw new ClaimsError('more versions than KMIPKit speaks');
        this.#versions.push(version);
      }
      return current;
    }
    throw new ClaimsError(`cannot read "${line}"`);
  }

  #readRow(table: Table, name: string, rest: string): void {
    if (!table.rows.includes(name)) {
      throw new ClaimsError(`the table ${table.key} has no row ${name}`);
    }
    const [values, remark] = partition(rest, ' | ') ?? [rest, ''];
    let read = values
      .trim()
      .split(/\s+/)
      .map((word) => {
        if (!WRITTEN.includes(word)) throw new ClaimsError(`${word} is not yes, no, n/a or -`);
        return word as Claim;
      });
    // One claim counts for every version.
    if (read.length === 1) read = this.#versions.map(() => read[0]!);
    if (read.length !== this.#versions.length) {
      throw new ClaimsError(`${read.length} claims for ${this.#versions.length} versions`);
    }
    this.#rows.set(`${table.area} ${name}`, { claims: read, remark: remark.trim() });
  }

  /** What is claimed about a row in a KMIP version: NOT_COVERED if the file does not have the version or
   * a section for the table, UNLISTED if it has both and not the row. */
  claim(area: Area, row: string, version: number): Claim {
    const at = this.#versions.indexOf(version);
    if (at < 0 || !this.#tables.has(area)) return Claim.NOT_COVERED;
    return this.#rows.get(`${area} ${row}`)?.claims[at] ?? Claim.UNLISTED;
  }

  remark(area: Area, row: string): string {
    return this.#rows.get(`${area} ${row}`)?.remark ?? '';
  }

  sourceOf(area: Area): string | null {
    return this.#sources.get(area) ?? null;
  }
}
