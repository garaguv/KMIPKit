// Builds the addon (native/addon.c) for this platform, with its C compiler,
// in prebuilt/<platform>-<arch>/kmipkit.node. What is published has it built:
// this is for a checkout and for the release (docs/node/internals.md).
//
//   node scripts/build-addon.mjs [x64|arm64]
//
// Only the headers of the project and those of Node-API are used, so there is
// no node-gyp, nor a download.

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { include_dir as nodeApi } from 'node-api-headers';

const arch = process.argv[2] ?? process.arch;
if (!['x64', 'arm64'].includes(arch)) throw new Error(`no addon is built for ${arch}`);
if (arch !== process.arch && process.platform !== 'darwin') {
  throw new Error(`the addon for ${arch} is built on ${arch}`);
}

const root = resolve(import.meta.dirname, '..');
const source = join(root, 'native', 'addon.c');
const folder = join(root, 'prebuilt', `${process.platform}-${arch}`);
const output = join(folder, 'kmipkit.node');
const includes = [
  nodeApi,
  resolve(root, '../../crates/kmipkit-ffi/include'),
  resolve(root, '../../crates/kmipkit-agility-ffi/include'),
];
mkdirSync(folder, { recursive: true });

if (process.platform === 'win32') {
  // The compiler is found as Microsoft says to, and needs the environment
  // its own script prepares.
  const vswhere = join(
    process.env['ProgramFiles(x86)'],
    'Microsoft Visual Studio/Installer/vswhere.exe',
  );
  const studio = execFileSync(vswhere, [
    '-latest',
    '-products',
    '*',
    '-property',
    'installationPath',
  ])
    .toString()
    .trim();
  const work = mkdtempSync(join(tmpdir(), 'kmipkit-addon-'));
  try {
    const flags = '/nologo /std:c11 /O2 /MT /W3 /LD /guard:cf';
    const given = includes.map((each) => `/I"${each}"`).join(' ');
    writeFileSync(
      join(work, 'build.cmd'),
      `@call "${studio}\\VC\\Auxiliary\\Build\\vcvars64.bat" >nul || exit /b 1\r\n` +
        `@cl ${flags} ${given} /Fo"${join(work, 'addon.obj')}" "${source}" ` +
        `/link /out:"${join(work, 'kmipkit.node')}" || exit /b 1\r\n`,
    );
    // Not in `work`: a process that the compiler leaves behind keeps its
    // folder, which then cannot be removed.
    execFileSync(
      join(process.env.SystemRoot, 'System32', 'cmd.exe'),
      ['/d', '/c', join(work, 'build.cmd')],
      {
        cwd: tmpdir(),
        stdio: 'inherit',
      },
    );
    copyFileSync(join(work, 'kmipkit.node'), output);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
} else {
  const mac = ['-arch', arch === 'x64' ? 'x86_64' : 'arm64', '-undefined', 'dynamic_lookup'];
  execFileSync(
    process.env.CC || 'cc',
    [
      ...['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-fPIC', '-fvisibility=hidden'],
      ...['-fstack-protector-strong', '-shared', '-s'].slice(
        0,
        process.platform === 'linux' ? 3 : 2,
      ),
      ...(process.platform === 'darwin' ? mac : ['-pthread', '-Wl,-z,relro,-z,now']),
      ...includes.map((each) => `-I${each}`),
      source,
      ...['-o', output],
      ...(process.platform === 'linux' ? ['-ldl'] : []),
    ],
    { stdio: 'inherit' },
  );
}
console.log(output);
