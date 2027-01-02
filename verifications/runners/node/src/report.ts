// Writes the results file: the claims next to what was measured, table by
// table, and the detail of every check that did not pass.
//
// The document has the structure and the words of the one
// verifications/runners/rust/src/report.rs and verifications/runners/c/report.c write, so that
// the reports can be compared line by line. Only the lines that say which
// program wrote it differ.

import type { Profile } from 'kmipkit';
import * as kmipkit from 'kmipkit';

import type { Area, Suite, Table } from './catalogue.ts';
import { SUITES, TABLES, tableOf } from './catalogue.ts';
import type { Claims } from './claims.ts';
import { Claim } from './claims.ts';
import type { Config, Record, Transport } from './harness.ts';
import {
  addressOf,
  configLabel,
  counts,
  fatal,
  isPass,
  Kind,
  TRANSPORTS,
  versionLabel,
} from './harness.ts';
import { asksIn, asksRow, asksSuite, PROGRAM } from './options.ts';
import type { Told } from './settings.ts';

/** What the server said about itself, for the header. */
export interface ServerIdentity {
  name: string;
  version: string;
  vendor: string;
  versions: string;
}

/** A run, as the report tells it. */
export interface Run {
  records: Record[];
  /** the configurations the checks ran in */
  configs: Config[];
  server: ServerIdentity;
  /** objects the suite could not destroy */
  leftBehind: string[];
  /** what was found of the constraints and the defaults of the server */
  settings: Told;
  /** whether a failure may be of them */
  doubt: boolean;
  /** null without --claims */
  claims: Claims | null;
  /** the product --vendor named */
  vendor: string | null;
  /** the profile --profile gave: what the flexible way was */
  profile: Profile | null;
  /** the options that say what was verified */
  command: string;
}

/** The versions of the configurations, in their order, each once. */
function versionsOf(configs: Config[]): number[] {
  return [...new Set(configs.map(({ version }) => version))];
}

/** The mark of a table cell. */
const Mark = {
  YES: '✅',
  // every check passed, some of them only the flexible way
  FLEXIBLE: '🔧',
  NO: '❌',
  PARTIAL: '⚠️',
  NOT_APPLICABLE: 'N/A',
  // no check ran, or none could: the report says why
  NOTHING: '·',
} as const;
type Mark = (typeof Mark)[keyof typeof Mark];

const CLAIM_SYMBOL = new Map([
  [Claim.YES, '✅'],
  [Claim.NO, '❌'],
  [Claim.NOT_APPLICABLE, 'N/A'],
  [Claim.UNLISTED, '—'],
  [Claim.NOT_COVERED, ''],
]);

/**
 * Whether what was measured is not what the documentation says.
 * Something that works and is not documented counts: it is worth a marker.
 */
function disagrees(claim: Claim, mark: Mark): boolean {
  if (mark === Mark.NOTHING || claim === Claim.NOT_COVERED) {
    return false;
  }
  if (claim === Claim.YES) {
    return mark !== Mark.YES;
  }
  if (claim === Claim.NO) {
    return mark !== Mark.NO;
  }
  if (claim === Claim.NOT_APPLICABLE) {
    return mark !== Mark.NOT_APPLICABLE;
  }
  return mark !== Mark.NO && mark !== Mark.NOT_APPLICABLE;
}

/** Replaces what changes from run to run (identifiers, the names of this run's objects) so that equal
 * outcomes compare equal and the file is stable. */
function stable(source: string): string {
  // Cosmian KMS names the public key of a pair after the private one: `_pk`.
  return source
    .replaceAll(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(_pk)?/gi, '<id>')
    .replaceAll(/kmipkit-interop-[0-9][a-z0-9-]*/gi, '<name>');
}

/** A text the server or the library wrote, as a table cell or a list line.
 *
 * On one line, and shown as written: Markdown would take `<id>` for an HTML tag and hide it, `*` for
 * emphasis, `&lt;` for a character, so each such character is escaped with a backslash. */
function cell(source: string): string {
  return stable(source)
    .replaceAll(/[\r\n]/g, ' ')
    .replaceAll(/[|\\`*<>&]/g, '\\$&');
}

/**
 * Markdown the claims file wrote (its source has links): on one line, and
 * only `|` escaped.
 */
function markdownCell(source: string): string {
  return source.replaceAll('|', '\\|').replaceAll('\r', ' ').replaceAll('\n', ' ');
}

/**
 * A text the server wrote, as a code span in a table cell.
 *
 * On one line, `|` escaped, and between fences of one backtick more than the
 * longest run of backticks in it, with a space inside each when it starts or
 * ends with a backtick or a space (CommonMark 6.1): no text ends the span
 * early.
 */
function codeSpan(source: string): string {
  const text = markdownCell(source);
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longest + 1);
  const pad = /^[` ]|[` ]$/.test(text) ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
}

// ---- The records of one row ------------------------------------------------
/** The records of one row, by variant in the order they ran. */
function collect(records: Record[], area: Area, row: string): Map<string, Record[]> {
  const found: Map<string, Record[]> = new Map([]);
  for (const record of records) {
    if (record.area === area && record.row === row) {
      const same = found.get(record.variant);
      if (same === undefined) found.set(record.variant, [record]);
      else same.push(record);
    }
  }
  return found;
}

interface Marks {
  /** checks there were */
  run: number;
  /** of them, those that were not run */
  notRun: number;
  /** of them, those the version has */
  applicable: number;
  passed: number;
  /** passed the standard way */
  standard: number;
}

/**
 * What the checks of a row say for a version, over one transport or
 * (null) over all.
 */
function count(
  found: Map<string, Record[]>,
  version: number,
  transport: Transport | null = null,
): Marks {
  const tally: Marks = { run: 0, notRun: 0, applicable: 0, passed: 0, standard: 0 };
  for (const records of found.values()) {
    for (const record of records) {
      if (
        record.config.version !== version ||
        (transport !== null && record.config.transport !== transport)
      ) {
        continue;
      }
      tally.run += 1;
      tally.notRun += Number(record.outcome.kind === Kind.NOT_RUN);
      if (!counts(record.outcome)) {
        continue;
      }
      tally.applicable += 1;
      tally.passed += Number(isPass(record.outcome));
      tally.standard += Number(record.outcome.kind === Kind.PASS);
    }
  }
  return tally;
}

function markOf(tally: Marks): Mark {
  if (tally.run === 0) {
    return Mark.NOTHING;
  }
  if (tally.applicable === 0) {
    return tally.notRun > 0 ? Mark.NOTHING : Mark.NOT_APPLICABLE;
  }
  if (tally.standard === tally.applicable) {
    return Mark.YES;
  }
  if (tally.passed === tally.applicable) {
    return Mark.FLEXIBLE;
  }
  return tally.passed === 0 ? Mark.NO : Mark.PARTIAL;
}

/** The mark for a version, and the marks by transport when they differ. */
function measured(
  found: Map<string, Record[]>,
  version: number,
  transports: Transport[],
): [Mark, string | null] {
  const overall = markOf(count(found, version));
  const marks = transports.map((t) => markOf(count(found, version, t)));
  if (marks.every((m) => m === marks[0]!)) {
    return [overall, null];
  }
  return [overall, transports.map((t, i) => `${t.label} ${marks[i]!}`).join(', ')];
}

/** "3/3", or "3/3 (1 🔧)". */
function passedOf(found: Map<string, Record[]>, version: number): string {
  const tally = count(found, version);
  if (tally.applicable === 0) {
    return '–';
  }
  const flexible = tally.passed - tally.standard;
  if (flexible === 0) {
    return `${tally.passed}/${tally.applicable}`;
  }
  return `${tally.passed}/${tally.applicable} (${flexible} 🔧)`;
}

/**
 * Groups the configurations that had the same outcome: "KMIP 2.0, every
 * transport; KMIP 2.1 over TTLV/TLS".
 */
function configurations(some: Config[], every: Config[]): string {
  if (some.length === every.length) {
    return 'every configuration';
  }
  const parts = [];
  for (const version of versionsOf(every)) {
    const total = every.filter((c) => c.version === version).length;
    const have = some.filter((c) => c.version === version).map((c) => c.transport.label);
    if (have.length === 0) {
      continue;
    }
    if (have.length === total) {
      parts.push(`KMIP ${versionLabel(version)}, every transport`);
    } else {
      parts.push(`KMIP ${versionLabel(version)} over ${have.join(' and ')}`);
    }
  }
  return parts.join('; ');
}

/** The variants of one row. With `everything`, the ones that passed too. */
function detail(out: string[], run: Run, area: Area, row: string, everything: boolean): void {
  const found = collect(run.records, area, row);
  if (found.size === 0) {
    if (everything) {
      out.push(`- **${row}**: nothing tried.\n`);
    }
    return;
  }
  out.push(`- **${row}**\n`);
  for (const [variant, records] of found) {
    const allPass = records.every((r) => r.outcome.kind === Kind.PASS);
    if (allPass && !everything) {
      continue;
    }
    const sent = cell(records[0]!.sent);
    if (allPass) {
      out.push(`    - *${variant}*: pass. Sent: ${sent}.\n`);
    } else {
      out.push(`    - *${variant}*. Sent: ${sent}.\n`);
      // The outcomes, grouped by equal outcome.
      const done = new Set<Record>();
      for (const record of records) {
        if (done.has(record)) {
          continue;
        }
        const text = stable(record.outcome.text);
        const same: Config[] = [];
        for (const other of records) {
          if (!done.has(other) && stable(other.outcome.text) === text) {
            done.add(other);
            // Two checks of a row may have the same variant.
            if (!same.includes(other.config)) {
              same.push(other.config);
            }
          }
        }
        const where = configurations(same, run.configs);
        out.push(`        - ${where}: ${cell(text)}\n`);
      }
    }
    if (everything) {
      const notes: string[] = [];
      for (const record of records) {
        for (const note of record.notes) {
          const steady = stable(note);
          if (!notes.includes(steady)) {
            notes.push(steady);
          }
        }
      }
      for (const note of notes) {
        out.push(`        - noted: ${cell(note)}\n`);
      }
    }
  }
}

/** Whether some check of the row did not pass the standard way. */
function rowFails(records: Record[], area: Area, row: string): boolean {
  return records.some(
    ({ outcome, ...r }) =>
      r.area === area &&
      r.row === row &&
      outcome.kind !== Kind.NOT_RUN &&
      outcome.kind !== Kind.PASS,
  );
}

// What goes next to the result of a suite with failures, if the server has
// constraints or defaults of its own, or nobody knows.
export const MAY_BE_THEIRS = " (see the WARNING: a failure may be of the server's settings)";

/** What a suite came to: never added to that of another. */
export interface Tally {
  /** of those that pass or fail */
  tried: number;
  /** with those that pass only the flexible way */
  passed: number;
  flexible: number;
  failed: number;
  notRun: number;
}

/** The records of a suite, in one configuration or in all. */
export function tallyOf(records: Record[], suite: Suite, config: Config | null = null): Tally {
  const outcomes = ofSuite(records, suite, config).map(({ outcome }) => outcome);
  const tried = outcomes.filter(counts);
  const passed = tried.filter(isPass).length;
  return {
    tried: tried.length,
    passed,
    flexible: tried.filter(({ kind }) => kind === Kind.FLEXIBLE).length,
    failed: tried.length - passed,
    notRun: outcomes.length - tried.length,
  };
}

/** The records that count in a suite: `post-quantum` has those of others. */
function ofSuite(records: Record[], suite: Suite, config: Config | null): Record[] {
  return records.filter(
    (r) => (config === null || r.config === config) && asksIn(suite.key, tableOf(r.area), r.row),
  );
}

/** The suites the run was asked for, in their order. */
export function askedSuites(): Suite[] {
  return SUITES.filter((suite) => asksSuite(suite.key));
}

/** The rows of a table that count in a suite the run was asked for. */
function askedRows(table: Table): string[] {
  return table.rows.filter((row) => asksRow(table.area, row));
}

const SUMMARY_KINDS = [
  Kind.PASS,
  Kind.FLEXIBLE,
  Kind.REFUSED,
  Kind.LIBRARY,
  Kind.WRONG,
  Kind.TRANSPORT,
  Kind.NOT_IN_VERSION,
  Kind.NOT_RUN,
];

/** " Claimed 2.0 | Claimed 2.1 |"  */
function columns(name: string, versions: number[]): string {
  return versions.map((v) => ` ${name} ${versionLabel(v)} |`).join('');
}

/** The value of a setting of a profile as the profile files write it ("number" for MaskNames.NUMBER): the
 * constants of the setting have its name, with a capital. */
function settingText(setting: string, value: number): string {
  const constants = (
    kmipkit as unknown as { [name: string]: { [name: string]: number } | undefined }
  )[setting[0]!.toUpperCase() + setting.slice(1)];
  const [name] = Object.entries(constants ?? {}).find(([, number]) => number === value) ?? [];
  return name?.toLowerCase() ?? String(value);
}

/** What the flexible way was in this run. */
function flexibleWay(run: Run): string {
  if (run.profile !== null) {
    const settings = run.profile
      .entries()
      .map(({ setting, value }) => `\`${setting}: ${settingText(setting, value)}\``)
      .join(', ');
    // A value is written in a profile as its constant, in lower case.
    return `the settings of the profile of ${run.profile.product} ${run.profile.version} (${settings || 'none'})`;
  }
  let vendor = '';
  if (run.vendor !== null) {
    vendor =
      `, and the tags and values ${run.vendor} adds to KMIP declared and written by ` + 'name';
  }
  return (
    '`EnumerationNames::Hexadecimal` (enumeration values written as numbers in ' +
    'JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` ' +
    '(masks written as their numbers instead of the names of their bits, the other ' +
    'form the Profiles define), `UnreadableAttributes::Keep` (a response is read ' +
    'without the attributes that are not as KMIP defines them, which are kept ' +
    `apart)${vendor}`
  );
}

/** Builds the whole results document. */
export function render(run: Run): string {
  const out: string[] = [];
  const w = (text: string) => {
    out.push(text);
  };
  const records = run.records;
  const server = run.server;
  const claims = run.claims;
  const versions = versionsOf(run.configs);
  const transports = TRANSPORTS.filter((t) => run.configs.some((c) => c.transport === t));

  const title = server.name === '' ? 'KMIP server' : `${server.name} ${server.version}`.trim();
  w(`# ${cell(title)}: KMIP interoperability results\n\n`);

  const now = `${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  w(
    `> **Generated file.** Written by \`${PROGRAM}\` (\`verifications/runners/node\`), ` +
      `with KMIPKit ${kmipkit.libraryVersion()}, on ${now}. Do not edit it: run the ` +
      'verification again.\n\n',
  );
  if (run.settings.warnings.length > 0) {
    w(`> [!WARNING]\n> ${run.settings.warnings.map(cell).join('\n>\n> ')}\n\n`);
  }
  for (const note of run.settings.notes) {
    w(`${cell(note)}\n\n`);
  }
  w('| | |\n|---|---|\n');
  w(
    `| Server (from *Query*) | ${cell(server.name)} ${cell(server.version)}, ` +
      `vendor identification ${codeSpan(server.vendor)} |\n`,
  );
  w('| KMIP versions the server offers (*Discover Versions*) | ' + `${cell(server.versions)} |\n`);
  w(`| Configurations run | ${run.configs.map(configLabel).join('; ')} |\n`);
  w('| Transports | ' + `${transports.map((t) => `${t.label} (${addressOf(t)})`).join('; ')} |\n`);
  if (claims !== null) {
    w(
      `| Claims compared against | ${markdownCell(claims.product)}: ` +
        `${markdownCell(claims.source)} |\n`,
    );
  } else {
    w('| Claims compared against | None: the tables show only what was measured |\n');
  }
  w(
    '\nTo run it again (plus the options that say how to authenticate: `--ca`, ' +
      `\`--cert\`, \`--key\`...):\n\n\`\`\`bash\n${PROGRAM} ${run.command}\n\`\`\`\n\n`,
  );

  // --- Summary ----------------------------------------------------------------
  w('## Summary\n\n');
  w(
    'A *check* is one thing tried in one configuration (KMIP version, transport ' +
      'and encoding). Its outcome is one of: **pass** (the server did it and the ' +
      'result was verified, with KMIPKit as it is by default: strictly what KMIP ' +
      'says); **pass, flexible only** (it did not pass that way, and passed with ' +
      "KMIPKit's options to adapt to a server turned on); **server refuses** (a " +
      '*Result Status* other than *Success*); **library error** (KMIPKit could not ' +
      'write the request or read the response); **wrong result** (everything was ' +
      'exchanged, and the result is not what it must be); **not in this version** ' +
      '(KMIPKit says the request does not exist in that KMIP version, so nothing was ' +
      'sent); **transport error**; **not run** (it needs an option of the run or an ' +
      'operation of the server that is not there, and the report says which).\n\n' +
      'Each suite has its own result, of the checks that were tried: what was not run, ' +
      'or is not in a version of KMIP, is no failure and is in no total. The results of ' +
      'the suites are not added: each says something else.\n\n',
  );
  w(
    'Every check is tried **the standard way** first. If it does not pass, it is ' +
      `tried again, from the start, **the flexible way**: ${flexibleWay(run)}. ` +
      'Passing either way counts as compatible, and the outcome says which; a check ' +
      'fails only if both ways fail, and then the outcome shown is that of the ' +
      "flexible way, the furthest the check got, with the standard way's failure as " +
      'a note ("the standard way: ...") when it was another.\n\n',
  );
  w(
    '| Suite | Result | Pass | Flexible only | Fail | Not run |\n' +
      '|---|---:|---:|---:|---:|---:|\n',
  );
  for (const suite of askedSuites()) {
    const tally = tallyOf(records, suite);
    const theirs = run.doubt && tally.failed > 0 ? MAY_BE_THEIRS : '';
    w(
      `| \`${suite.key}\` | ${tally.passed} of ${tally.tried}${theirs} ` +
        `| ${tally.passed - tally.flexible} | ${tally.flexible} | ${tally.failed} ` +
        `| ${tally.notRun} |\n`,
    );
  }
  for (const suite of askedSuites()) {
    w(
      `\n### \`${suite.key}\` in each configuration\n\n${suite.tries}\n\n` +
        '| Configuration | Pass | Pass, flexible only | Server refuses | Library error ' +
        '| Wrong result | Transport error | Not in this version | Not run |\n' +
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|\n',
    );
    for (const config of run.configs) {
      const kinds = ofSuite(records, suite, config).map(({ outcome }) => outcome.kind);
      const numbers = SUMMARY_KINDS.map((kind) => kinds.filter((one) => one === kind).length);
      w(`| ${configLabel(config)} | ${numbers.join(' | ')} |\n`);
    }
  }
  w(
    '\nA check that is the evidence for two tables (for example, *Query Server ' +
      'Information* for the operation *Query* and for the base object *Server ' +
      'Information*) is counted in both, and one of `post-quantum` also in the suite it ' +
      'is of.\n\n',
  );
  if (run.leftBehind.length > 0) {
    w(`**Objects the verification could not destroy:** ${run.leftBehind.join(', ')}\n\n`);
  }

  w('### How to read the tables\n\n');
  if (claims !== null) {
    w(
      "- **Claimed**: what the server's documentation says. ✅ supported, ❌ not " +
        'implemented, N/A not defined in that KMIP version, — not mentioned. An empty ' +
        'cell: the documentation that was transcribed does not cover that KMIP version ' +
        'or that table, and nothing is compared.\n',
    );
  }
  w(
    '- **Measured**: ✅ every check of the row passed the standard way; 🔧 every ' +
      'check passed, some of them only the flexible way; ❌ none passed either way; ' +
      '⚠️ some passed and some did not; N/A KMIPKit does not send it in that version ' +
      'because the standard does not define it there; · nothing was tried, or it was not ' +
      'run and the list at the end says why. When the ' +
      'transports disagree the cell lists them.\n- **Passed**: checks passed / checks ' +
      'run for that version, over every transport; in brackets, how many of them ' +
      'only the flexible way.\n',
  );
  if (claims !== null) {
    w(
      '- **≠**: what was measured is not what is claimed (or works without being ' +
        'documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n',
    );
  } else {
    w(
      '- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the ' +
        'detail list at the end.\n',
    );
  }
  w('\n');

  // --- Tables -----------------------------------------------------------------
  let number = 0;
  // The rows that get a ≠, and their tables.
  const mismatches: [Table, string][] = [];
  for (const table of TABLES) {
    const rows = askedRows(table);
    if (rows.length === 0) continue;
    number += 1;
    w(`## ${number}. ${table.title}\n\n`);
    const source = claims !== null ? claims.sourceOf(table.area) : null;
    if (source !== null) {
      w(`Claims from: ${source}.\n\n`);
    }
    w(`| ${table.heading} |`);
    if (claims !== null) {
      w(columns('Claimed', versions));
    }
    w(columns('Measured', versions));
    w(columns('Passed', versions));
    w(' |\n|---|');
    const count = versions.length * (claims !== null ? 3 : 2) + 1;
    w(':---:|'.repeat(count));
    w('\n');
    let anyRemark = false;
    for (const row of rows) {
      const found = collect(records, table.area, row);
      let differs = false;
      w(`| ${row} |`);
      if (claims !== null) {
        for (const version of versions) {
          w(` ${CLAIM_SYMBOL.get(claims.claim(table.area, row, version))!} |`);
        }
      }
      for (const version of versions) {
        const [mark, breakdown] = measured(found, version, transports);
        if (claims !== null && disagrees(claims.claim(table.area, row, version), mark)) {
          differs = true;
        }
        if (breakdown !== null) {
          differs = differs || claims === null;
          w(` ${mark} (${breakdown}) |`);
        } else {
          w(` ${mark} |`);
        }
      }
      for (const version of versions) {
        w(` ${passedOf(found, version)} |`);
      }
      w(` ${differs ? '≠' : ''} |\n`);
      if (differs) {
        mismatches.push([table, row]);
      }
      if (claims !== null && claims.remark(table.area, row)) {
        anyRemark = true;
      }
    }
    if (anyRemark && claims !== null) {
      w('\n');
      for (const row of table.rows) {
        const remark = claims.remark(table.area, row);
        if (remark) {
          w(`- **${row}**: ${remark}\n`);
        }
      }
    }
    w('\n');
  }

  // --- Detail -----------------------------------------------------------------
  number += 1;
  if (claims !== null) {
    w(`## ${number}. Rows where measured and claimed differ\n\n`);
  } else {
    w(`## ${number}. Rows where the transports disagree\n\n`);
  }
  if (mismatches.length === 0) {
    w('None.\n\n');
  }
  for (const table of TABLES) {
    let titled = false;
    for (const [of, row] of mismatches) {
      if (of !== table) {
        continue;
      }
      if (!titled) {
        w(`### ${table.title}\n\n`);
        titled = true;
      }
      // A row that works against the documentation has no failure to
      // show: its passing checks are the evidence.
      detail(out, run, table.area, row, !rowFails(records, table.area, row));
    }
  }

  number += 1;
  w(`## ${number}. Other checks that did not pass the standard way\n\n`);
  if (claims !== null) {
    w(
      'Rows where the outcome is what the documentation says (not implemented, or ' +
        'not mentioned and refused) or the documentation does not cover, for the ' +
        'record of what was sent and what came back.\n\n',
    );
  } else {
    w('What was sent and what came back.\n\n');
  }
  for (const table of TABLES) {
    let titled = false;
    for (const row of table.rows) {
      if (
        mismatches.some(([of, other]) => of === table && other === row) ||
        !rowFails(records, table.area, row)
      ) {
        continue;
      }
      if (!titled) {
        w(`### ${table.title}\n\n`);
        titled = true;
      }
      detail(out, run, table.area, row, false);
    }
  }

  number += 1;
  w(`## ${number}. Other checks: those not run, and why\n\n`);
  const reasons = new Map<string, Set<string>>();
  for (const { outcome, row } of records) {
    if (outcome.kind !== Kind.NOT_RUN) continue;
    const why = outcome.text.slice('not run: '.length);
    reasons.set(why, (reasons.get(why) ?? new Set()).add(row));
  }
  for (const [reason, of] of reasons) {
    w(`- ${cell(reason)}: ${[...of].join('; ')}.\n`);
  }
  w(reasons.size > 0 ? '\n' : 'None.\n\n');

  number += 1;
  w(
    `## ${number}. Every check\n\nOne line per check: what was sent and, when the ` +
      'check noted something, what the server answered. "pass" without more means ' +
      'every configuration passed the standard way.\n\n',
  );
  for (const table of TABLES) {
    const rows = askedRows(table);
    if (rows.length === 0) continue;
    w(`### ${table.title}\n\n`);
    for (const row of rows) {
      detail(out, run, table.area, row, true);
    }
  }

  // Rows the checks name that no table has are a mistake in the suite.
  const orphans = records.filter(
    ({ area, row }) => !TABLES.some((table) => table.area === area && table.rows.includes(row)),
  );
  if (orphans.length > 0) {
    fatal(`checks for rows no table has: ${orphans.map(({ row }) => row).join(', ')}`);
  }
  return out.join('');
}
