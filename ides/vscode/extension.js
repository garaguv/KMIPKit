'use strict';
// KMIPKit for VS Code: schemas (contributed in package.json, applied by the
// YAML extension of Red Hat), snippets, and commands that run the tool
// `kmipkit`. The tool is run as a program with a list of arguments, never
// through a shell, and never in a workspace that is not trusted.
const vscode = require('vscode');
const { execFile } = require('node:child_process');
const os = require('node:os');
const lib = require('./lib.js');

let diagnostics;
let warnedMissing = false;

// Where the tool runs: never the folder of the file, because Windows looks for a
// program there before the PATH, and a repository could carry its own kmipkit.exe.
const cwd = os.homedir();

function settings() {
  const c = vscode.workspace.getConfiguration('kmipkit');
  return { path: c.get('path') || 'kmipkit', server: c.get('server') || '', config: c.get('config') || '' };
}

function trusted() {
  if (vscode.workspace.isTrusted) return true;
  vscode.window.showWarningMessage('KMIPKit runs nothing in a workspace that is not trusted.');
  return false;
}

function activeFile() {
  const editor = vscode.window.activeTextEditor;
  return editor && editor.document.uri.scheme === 'file' ? editor.document : undefined;
}

/** `kmipkit policy validate FILE --json`, its problems shown in the editor. */
function validate(document, asked) {
  if (!vscode.workspace.isTrusted) {
    if (asked) trusted();
    return;
  }
  const file = document.uri.fsPath;
  const args = lib.commandArgs('validate', { file }, settings());
  execFile(settings().path, args, { cwd, timeout: 30000 }, (error, stdout, stderr) => {
    if (error && error.code === 'ENOENT') {
      if (asked || !warnedMissing) {
        warnedMissing = true;
        vscode.window.showErrorMessage(`KMIPKit: the tool ${settings().path} was not found; set kmipkit.path (docs/cli.md#install).`);
      }
      return;
    }
    // 0: valid, 3: problems found; anything else is the tool's error.
    if (error && error.code !== 3) {
      vscode.window.showErrorMessage(`KMIPKit: ${lib.errorMessage(stderr || error.message)}`);
      return;
    }
    let found;
    try {
      found = lib.problems(stdout, file);
    } catch (problem) {
      vscode.window.showErrorMessage(`KMIPKit: ${problem.message}`);
      return;
    }
    diagnostics.set(document.uri, found.map((p) => {
      const at = new vscode.Position(p.line, p.column);
      const d = new vscode.Diagnostic(new vscode.Range(at, at.translate(0, 1)), p.message, vscode.DiagnosticSeverity.Error);
      d.source = 'kmipkit';
      return d;
    }));
    if (asked && found.length === 0) vscode.window.showInformationMessage('KMIPKit: the policy is valid.');
  });
}

/** Runs the tool in a terminal of its own: it may ask for a password or a confirmation. */
function inTerminal(title, args) {
  const terminal = vscode.window.createTerminal({ name: `KMIPKit: ${title}`, shellPath: settings().path, shellArgs: args, cwd });
  terminal.show();
}

function policyCommand(what, title) {
  return () => {
    const document = activeFile();
    if (!trusted()) return;
    if (!document) {
      vscode.window.showWarningMessage('KMIPKit: open a policy file first.');
      return;
    }
    const file = document.uri.fsPath;
    inTerminal(title, lib.commandArgs(what, { file }, settings()));
  };
}

async function pickFile(title) {
  const document = activeFile();
  if (document) return document.uri.fsPath;
  const picked = await vscode.window.showOpenDialog({ title, canSelectMany: false });
  return picked && picked[0].fsPath;
}

async function seal() {
  if (!trusted()) return;
  const file = await pickFile('The file to seal');
  if (!file) return;
  const keyId = await vscode.window.showInputBox({ prompt: 'The identifier of the KMS key that encrypts the data key' });
  if (!keyId) return;
  const out = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(`${file}.sealed`), title: 'The sealed file' });
  if (!out) return;
  inTerminal('seal', lib.commandArgs('seal', { file, keyId, out: out.fsPath }, settings()));
}

async function open() {
  if (!trusted()) return;
  const file = await pickFile('The sealed file to open');
  if (!file) return;
  const keyId = await vscode.window.showInputBox({ prompt: 'The identifier of the KMS key that sealed the file' });
  if (!keyId) return;
  const out = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(lib.openedName(file)), title: 'The opened file' });
  if (!out) return;
  inTerminal('open', lib.commandArgs('open', { file, keyId, out: out.fsPath }, settings()));
}

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection('kmipkit');
  const isPolicy = (d) => d.uri.scheme === 'file' && lib.isPolicyFile(d.fileName, d.getText());
  context.subscriptions.push(
    diagnostics,
    vscode.workspace.onDidSaveTextDocument((d) => {
      if (vscode.workspace.getConfiguration('kmipkit').get('validateOnSave') && isPolicy(d)) validate(d, false);
    }),
    vscode.workspace.onDidCloseTextDocument((d) => diagnostics.delete(d.uri)),
    vscode.commands.registerCommand('kmipkit.validatePolicy', () => {
      const d = activeFile();
      if (d) validate(d, true);
      else vscode.window.showWarningMessage('KMIPKit: open a policy file first.');
    }),
    vscode.commands.registerCommand('kmipkit.checkPolicy', policyCommand('check', 'check')),
    vscode.commands.registerCommand('kmipkit.inventory', policyCommand('inventory', 'inventory')),
    vscode.commands.registerCommand('kmipkit.seal', seal),
    vscode.commands.registerCommand('kmipkit.open', open),
    vscode.commands.registerCommand('kmipkit.testConnection', () => {
      if (trusted()) inTerminal('connection', lib.commandArgs('connection', {}, settings()));
    }),
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
