// What keeps the TypeScript of the documentation true, for the tests of this package and of
// kmipkit-agility. A block of a page is one of four things:
//
// - A fragment: ```ts with no marker. It must compile, as a module of its own. The names it uses
//   without making them (`client`, `key`...) are those of the table the test gives.
// - A program or a part of one: after `<!-- node-example: path/from/the/root.ts -->` the block is
//   that file; with `#name`, its lines between `// [name]` and `// [/name]`.
// - What a program printed: a ```text block after `<!-- node-output: name -->`.
// - A command: in ```bash, every path of the repository it names exists.
//
// KMIPKIT_WRITE_DOCS=1 writes the programs and what they print into the pages instead of failing.

import { existsSync, globSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

import ts from 'typescript';

const ROOT = resolve(import.meta.dirname, '../../..');

export interface Block {
  page: string;
  /** The line of the opening fence, from 1. */
  line: number;
  language: string;
  body: string;
  marker: [kind: string, name: string] | undefined;
  /** The index of the first line of the body, and that of the closing fence. */
  start: number;
  end: number;
}

/** A file's text, whatever its line endings. */
export const read = (path: string): string => readFileSync(path, 'utf8').replaceAll('\r\n', '\n');

export function pages(...patterns: string[]): string[] {
  return patterns
    .flatMap((pattern) => globSync(pattern, { cwd: ROOT }).sort())
    .map((page) => join(ROOT, page));
}

export function blocksOf(text: string, page = ''): Block[] {
  const lines = text.split('\n');
  const found: Block[] = [];
  let next = 0; // The first line after the last block found.
  for (const [index, line] of lines.entries()) {
    if (index < next) continue;
    const [, indent, fence, language] = /^(\s*)(```+) *([\w-]*)$/.exec(line.trimEnd()) ?? [];
    if (indent === undefined) continue;
    let end = index + 1;
    while (end < lines.length && lines[end]!.trim() !== fence) end += 1;
    const body = lines.slice(index + 1, end).map((line) => `${line.slice(indent.length)}\n`);
    const marker = /^\s*<!--\s*(node-example|node-output):\s*(\S+)\s*-->\s*$/.exec(
      lines[index - 1] ?? '',
    );
    found.push({
      page,
      line: index + 1,
      language: language!,
      body: body.join(''),
      marker: marker === null ? undefined : [marker[1]!, marker[2]!],
      start: index + 1,
      end,
    });
    next = end + 1;
  }
  return found;
}

const all = (from: string[]) => from.flatMap((page) => blocksOf(read(page), page));
const place = ({ page, line }: Block) => `${relative(ROOT, page)}:${String(line)}`;

/** The lines of `text` between the markers of the part `name`, without their common indentation. */
export function partOf(text: string, name: string): string | undefined {
  const lines = text.split('\n');
  const start = lines.findIndex((line) => line.trim() === `// [${name}]`);
  const end = lines.findIndex((line) => line.trim() === `// [/${name}]`);
  if (start < 0 || end < start) return undefined;
  const body = lines.slice(start + 1, end);
  const indents = body.filter((line) => line.trim() !== '').map((line) => line.search(/\S/));
  return body.map((line) => `${line.slice(Math.min(...indents))}\n`).join('');
}

/** What the compiler says of the fragments of `from`, compiled in `folder` (whose packages they
 * import), with the names of `given` and their types. */
export function compileFragments(
  from: string[],
  folder: string,
  given: Record<string, string>,
): { count: number; problems: string[] } {
  const fragments = all(from).filter((b) => b.language === 'ts' && b.marker === undefined);
  const sources = new Map<string, string>();
  const names = new Map<string, Block>();
  const path = (name: string) => join(folder, name).replaceAll('\\', '/');
  const declared = Object.entries(given).map(([name, type]) => `const ${name}: ${type};`);
  sources.set(path('given.d.ts'), `export {};\ndeclare global {\n${declared.join('\n')}\n}\n`);
  for (const [index, block] of fragments.entries()) {
    const file = path(`fragment-${String(index)}.ts`);
    // Its lines are those of the page, so that the compiler's numbers are too.
    sources.set(file, `${block.body}export {};\n`);
    names.set(file, block);
  }
  const { config } = ts.readConfigFile(join(folder, '../tsconfig.json'), ts.sys.readFile) as {
    config: { compilerOptions: object };
  };
  const { options } = ts.convertCompilerOptionsFromJson(
    // What a fragment declares may be there to be seen, and a program may be less strict than this one.
    {
      ...config.compilerOptions,
      noUnusedLocals: false,
      noUnusedParameters: false,
      noUncheckedIndexedAccess: false,
      noPropertyAccessFromIndexSignature: false,
    },
    join(folder, '..'),
  );
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (file) => sources.has(file) || fileExists(file);
  host.readFile = (file) => sources.get(file) ?? readFile(file);
  host.getSourceFile = (file, version, ...rest) => {
    const source = sources.get(file);
    return source === undefined
      ? getSourceFile(file, version, ...rest)
      : ts.createSourceFile(file, source, version);
  };
  const program = ts.createProgram([...sources.keys()], options, host);
  const problems = ts.getPreEmitDiagnostics(program).map((said) => {
    const text = ts.flattenDiagnosticMessageText(said.messageText, '\n');
    const block = names.get(said.file?.fileName ?? '');
    if (block === undefined) return `${said.file?.fileName ?? ''}: ${text}`;
    const { line } = said.file!.getLineAndCharacterOfPosition(said.start ?? 0);
    return `${place({ ...block, line: block.line + line + 1 })}: ${text}`;
  });
  return { count: fragments.length, problems };
}

/** What is wrong with each block marked `kind`, against what `real` gives for its marker; with
 * KMIPKIT_WRITE_DOCS, it is written instead. */
export function keep(
  from: string[],
  kind: 'node-example' | 'node-output',
  real: (name: string) => string | undefined,
  same: (said: string, now: string) => boolean = (said, now) => said === now,
): { count: number; problems: string[] } {
  const problems: string[] = [];
  let count = 0;
  for (const page of from) {
    const text = read(page);
    const lines = text.split('\n');
    for (const block of blocksOf(text, page).reverse()) {
      if (block.marker?.[0] !== kind) continue;
      count += 1;
      const wanted = real(block.marker[1]);
      if (wanted === undefined) problems.push(`${place(block)}: nothing is ${block.marker[1]}`);
      else if (same(block.body, wanted)) continue;
      else if (process.env['KMIPKIT_WRITE_DOCS']) {
        lines.splice(block.start, block.end - block.start, ...wanted.trimEnd().split('\n'));
      } else {
        problems.push(
          `${place(block)}: not what ${block.marker[1]} is (KMIPKIT_WRITE_DOCS=1 writes it):\n${wanted}`,
        );
      }
    }
    if (lines.join('\n') !== text) writeFileSync(page, lines.join('\n'));
  }
  return { count, problems };
}

/** The file of a `node-example` marker, or its part. */
export function shown(marker: string): string | undefined {
  const [path, part] = marker.split('#') as [string, string?];
  if (!existsSync(join(ROOT, path))) return undefined;
  const text = read(join(ROOT, path));
  return part === undefined ? text : partOf(text, part);
}

/** What a program printed, without what changes from one run to the next. */
export function alike(printed: string): string {
  return printed
    .trimEnd()
    .replaceAll(/fake-\d+/g, 'fake-N')
    .replaceAll(/\b\d{1,12}(\.\d{1,12})?(ms|us|µs)/g, 'TIME')
    .replaceAll(/(kmipkit-example-[a-z]+)-\d+/g, '$1-N');
}

/** The commands that name a file that is nowhere, from the root, `folders` or the page. */
export function lostCommands(from: string[], folders: string[]): string[] {
  const path =
    /(?<![\w$/.@-])((?:\.\.\/)*[\w.-]+(?:\/[\w.-]+)+\.(?:ts|mjs|js|md|toml|rs|json|pem))\b/g;
  return all(from)
    .filter((block) => ['bash', 'sh', 'console'].includes(block.language))
    .flatMap((block) =>
      [...block.body.matchAll(path)]
        .filter(([, file]) =>
          ['', ...folders, relative(ROOT, dirname(block.page))].every(
            (folder) => !existsSync(join(ROOT, folder, file!)),
          ),
        )
        .map(([, file]) => `${place(block)}: ${file!}`),
    );
}
