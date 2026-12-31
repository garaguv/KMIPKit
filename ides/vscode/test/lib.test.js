'use strict';
const test = require('node:test');
const assert = require('node:assert');
const lib = require('../lib.js');

test('policies are told by their name or by the schema comment', () => {
  assert.ok(lib.isPolicyFile('/a/payments.kmip-policy.yaml', ''));
  assert.ok(lib.isPolicyFile('/a/p.yaml', '# x\n# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json\n'));
  assert.ok(!lib.isPolicyFile('/a/clients.yaml', 'format: 1\n'));
});

test('arguments are a list, file names as they are', () => {
  const file = '/tmp/a b;rm -rf $HOME`x`.kmip-policy.yaml';
  assert.deepStrictEqual(lib.commandArgs('validate', { file }, {}), ['policy', 'validate', file, '--json']);
  assert.deepStrictEqual(
    lib.commandArgs('check', { file }, { server: 'lab', config: '/c/config.yaml' }),
    ['--config', '/c/config.yaml', '--server', 'lab', 'policy', 'check', file]);
  assert.deepStrictEqual(
    lib.commandArgs('seal', { file: 'q4.pdf', keyId: 'k-1', out: 'q4.pdf.sealed' }, {}),
    ['encrypt', 'q4.pdf', '--key-id', 'k-1', '--out', 'q4.pdf.sealed']);
  assert.deepStrictEqual(lib.commandArgs('open', { file: 'q4.pdf.sealed', keyId: 'k-1', out: 'q4.pdf' }, { server: 's' }),
    ['--server', 's', 'decrypt', 'q4.pdf.sealed', '--key-id', 'k-1', '--out', 'q4.pdf']);
  assert.deepStrictEqual(lib.commandArgs('connection', {}, {}), ['config', 'check']);
  assert.deepStrictEqual(lib.commandArgs('inventory', { file }, {}), ['policy', 'inventory', file]);
  assert.throws(() => lib.commandArgs('rm', {}, {}));
});

test('an opened file loses .sealed', () => {
  assert.strictEqual(lib.openedName('/d/q4.pdf.sealed'), '/d/q4.pdf');
  assert.strictEqual(lib.openedName('/d/q4.bin'), '/d/q4.bin.opened');
});

test('the problems of policy validate become places in the file', () => {
  const out = JSON.stringify({
    path: 'p/', valid: false, problems: [
      { file: 'p/a.yaml', line: 6, column: 17, message: 'p/a.yaml:6:17: line 6, column 17: rules[0].deny: "ECD" is not a value' },
      { file: 'p/b.yaml', line: 1, column: 1, message: 'other file' },
      { file: null, line: null, column: null, message: 'clients.yaml names no policy q' },
    ],
  });
  assert.deepStrictEqual(lib.problems(out, 'p/a.yaml'), [
    { line: 5, column: 16, message: 'p/a.yaml:6:17: line 6, column 17: rules[0].deny: "ECD" is not a value' },
    { line: 0, column: 0, message: 'clients.yaml names no policy q' },
  ]);
  assert.deepStrictEqual(lib.problems('{"path":"a","valid":true,"problems":[]}', 'a'), []);
  assert.throws(() => lib.problems('{"error":{}}', 'a'));
  assert.throws(() => lib.problems('not json', 'a'));
});

test('an error of the tool says its message and hint', () => {
  assert.strictEqual(lib.errorMessage('{"error":{"kind":"usage","message":"no host","hint":"--host"}}'), 'no host (--host)');
  assert.strictEqual(lib.errorMessage('plain\n'), 'plain');
});

test('a workspace cannot choose the tool or its configuration file', () => {
  const manifest = require('../package.json');
  const properties = manifest.contributes.configuration.properties;
  assert.strictEqual(properties['kmipkit.path'].scope, 'machine');
  assert.strictEqual(properties['kmipkit.config'].scope, 'machine');
});
