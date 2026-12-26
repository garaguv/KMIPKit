// The data of the common tests (tests/common/cases.txt), for those of this package and of
// kmipkit-agility.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const LIST = resolve(import.meta.dirname, '../../../tests/common/cases.txt');

/** The bytes that a line has in hexadecimal; `-` is none. */
export const unhex = (digits: string) => Buffer.from(digits === '-' ? '' : digits, 'hex');

/** The fields of each `data` line of the case `name`. */
export function rows(name: string): string[][] {
  const lines = readFileSync(LIST, 'utf8').split(/\r?\n/);
  const start = lines.indexOf(`case ${name}`) + 1;
  const end = lines.findIndex((line, at) => at >= start && line.startsWith('case '));
  const found = lines
    .slice(start, end < 0 ? undefined : end)
    .filter((line) => line.startsWith('data '))
    .map((line) => line.split(' ').slice(1));
  if (start === 0 || found.length === 0) throw new Error(`no data of ${name}`);
  return found;
}
