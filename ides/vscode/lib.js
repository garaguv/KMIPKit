'use strict';
// The parts of the extension that do not need VS Code: the arguments of
// the tool and the reading of what it prints. Arguments are always a list,
// given to the program as they are: never a line of a shell.

/** The files the extension treats as policies. */
function isPolicyFile(fileName, text) {
  return /\.kmip-policy\.ya?ml$/.test(fileName) ||
    /^# yaml-language-server: \$schema=\S*kmip-policy\.schema\.json/m.test(text || '');
}

/** The flags every command takes, from the settings. */
function globalArgs(settings) {
  const args = [];
  if (settings.config) args.push('--config', settings.config);
  if (settings.server) args.push('--server', settings.server);
  return args;
}

/**
 * The arguments of each command of the extension.
 * what: validate | check | inventory | seal | open | connection.
 */
function commandArgs(what, options, settings) {
  const { file, keyId, out } = options || {};
  switch (what) {
    case 'validate': return ['policy', 'validate', file, '--json'];
    case 'check': return [...globalArgs(settings), 'policy', 'check', file];
    case 'inventory': return [...globalArgs(settings), 'policy', 'inventory', file];
    case 'seal': return [...globalArgs(settings), 'encrypt', file, '--key-id', keyId, '--out', out];
    case 'open': return [...globalArgs(settings), 'decrypt', file, '--key-id', keyId, '--out', out];
    case 'connection': return [...globalArgs(settings), 'config', 'check'];
    default: throw new Error(`unknown command ${what}`);
  }
}

/** Where an opened file goes: the name without `.sealed`, or with `.opened`. */
function openedName(file) {
  return file.endsWith('.sealed') ? file.slice(0, -'.sealed'.length) : `${file}.opened`;
}

/**
 * The problems of `kmipkit policy validate --json`, for `file`: each with a
 * line and a column counted from 0 (the tool counts from 1; a problem
 * without a place is put at the start). A problem of another file of the
 * folder is left out. Throws when the output is not that document.
 */
function problems(stdout, file) {
  const document = JSON.parse(stdout);
  if (!document || !Array.isArray(document.problems)) {
    throw new Error('kmipkit policy validate --json did not print its document');
  }
  return document.problems
    .filter((problem) => problem.file == null || problem.file === file)
    .map((problem) => ({
      line: Math.max((problem.line || 1) - 1, 0),
      column: Math.max((problem.column || 1) - 1, 0),
      message: String(problem.message),
    }));
}

/** The message of an error document of the tool (`{"error": {...}}`), or the text. */
function errorMessage(stderr) {
  try {
    const { error } = JSON.parse(stderr);
    return error.hint ? `${error.message} (${error.hint})` : error.message;
  } catch {
    return String(stderr).trim();
  }
}

module.exports = { isPolicyFile, globalArgs, commandArgs, openedName, problems, errorMessage };
