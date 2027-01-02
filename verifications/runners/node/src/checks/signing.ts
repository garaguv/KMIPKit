// A key of the KMS that signs and decrypts as `KmipKey` does
// (docs/platform-keys.md), and the keys of tokens over a change (docs/jwt.md).
// The library verifies each signature with the public key before it gives it,
// so one that arrives is right.
//
// The counterpart of verifications/runners/rust/src/checks/signing.rs: the same checks,
// in the same order, with the same rows and texts. `node:tls` takes no such key:
// the TLS server has it through the PKCS#11 module, in another process.

import { spawn } from 'node:child_process';
import { verify } from 'node:crypto';
import { once } from 'node:events';
import { writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { text } from 'node:stream/consumers';
import { connect } from 'node:tls';

import type { SignOptions } from 'kmipkit';
import {
  CryptographicAlgorithm,
  CryptographicUsageMask,
  HashingAlgorithm,
  jwkSet,
  JwsKey,
  KmipKey,
  PaddingMethod,
  Pool,
  RecommendedCurve,
} from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { versionLabel, Way } from '../harness.ts';
import * as kit from '../kit.ts';
import * as local from '../local.ts';
import { option, profile } from '../options.ts';
import { checked, ensure, inFolder, need, step, stepFailed, Stop } from './envelope.ts';

const MESSAGE = Buffer.from('signed by a key that never leaves the KMS');
const NEEDS = ['Create Key Pair', 'Get', 'Sign'] as const;
const SHA_256 = { hashingAlgorithm: HashingAlgorithm.SHA_256 };
const { SIGN, VERIFY, DECRYPT, ENCRYPT } = CryptographicUsageMask;
const SIGNS = [SIGN, VERIFY] as const;

/** A step that goes through the pool of the key, called so if it fails. */
export async function named<T>(s: Session, name: string, call: Promise<T>): Promise<T> {
  try {
    return await call;
  } catch (error) {
    return stepFailed(s, name, error);
  }
}

/** A pair of the server: the private key and the public one. */
export async function pair(
  s: Session,
  algorithm: CryptographicAlgorithm,
  bits: number,
  usage: readonly [number, number] = SIGNS,
): Promise<[string, string]> {
  const curve = algorithm === CryptographicAlgorithm.EC ? RecommendedCurve.P_256 : 0;
  return need(await kit.keyPair(s, algorithm, bits, curve, ...usage));
}

/** Runs `body` with a pair of the server, as the library gives it. */
export async function withAKey(
  s: Session,
  algorithm: CryptographicAlgorithm,
  bits: number,
  body: (key: KmipKey) => Promise<void>,
  usage: readonly [number, number] = SIGNS,
): Promise<void> {
  const [privateKey, publicKey] = await pair(s, algorithm, bits, usage);
  const pool = await named(s, 'connect', Pool.connect(s.options(), 1));
  try {
    const read = KmipKey.read(pool, privateKey, publicKey);
    await body(await named(s, 'Read the public key', read));
  } finally {
    await pool.close();
  }
}

// ---- Tokens ------------------------------------------------------------------------

const changedKeys = checked(async (s) => {
  const keys: JwsKey[] = [];
  for (let i = 0; i < 2; i += 1) {
    const [privateKey, publicKey] = await pair(s, CryptographicAlgorithm.EC, 256);
    const key = await step(s, 'Read the public key', (c) => JwsKey.read(c, publicKey, 'ES256'));
    await step(s, 'Sign', (c) => key.sign(c, privateKey, MESSAGE));
    keys.push(key);
  }
  const [old, fresh] = keys as [JwsKey, JwsKey];
  ensure(s, old.kid !== fresh.kid, 'the two keys have the same kid');
  // Who verifies finds each by its kid, and the same one twice is there once.
  ensure(
    s,
    jwkSet([old, fresh, old]) === `{"keys":[${old.jwk},${fresh.jwk}]}`,
    'the set has not the two keys, once each',
  );
});

// ---- Signatures and what they sign --------------------------------------------------

function signature(
  algorithm: CryptographicAlgorithm,
  bits: number,
  ways: readonly SignOptions[],
  digested: boolean,
) {
  return checked(async (s) => {
    const given = digested ? need(local.hashed(HashingAlgorithm.SHA_256, MESSAGE)) : MESSAGE;
    await withAKey(s, algorithm, bits, async (key) => {
      for (const way of ways) {
        await named(s, digested ? 'Sign a digest' : 'Sign', key.sign(given, { ...way, digested }));
      }
    });
  });
}

const decrypts = checked((s) =>
  withAKey(
    s,
    CryptographicAlgorithm.RSA,
    2048,
    async (key) => {
      const { publicKey } = key;
      const sealed = local.rsaEncrypt(publicKey, HashingAlgorithm.SHA_256, MESSAGE);
      const opened = await named(s, 'Decrypt', key.decrypt(need(local.ok(s, sealed)), SHA_256));
      ensure(s, opened.equals(MESSAGE), 'Decrypt gave something else than what was encrypted');
    },
    [DECRYPT, ENCRYPT],
  ),
);

const certificateRequest = checked(async (s) => {
  const name = s.newName();
  await withAKey(s, CryptographicAlgorithm.EC, 256, async (key) => {
    const request = local.requestToSign(key.publicKey, name);
    const signed = await named(s, 'Sign', key.sign(request, SHA_256));
    // Node.js reads no request: what OpenSSL looks at is its signature.
    ensure(
      s,
      verify('sha256', request, key.publicKey, signed),
      'OpenSSL does not accept the request',
    );
  });
});

// ---- TLS ---------------------------------------------------------------------------

// What the server of the check says to who connects.
const HELLO = 'hello, signed by the KMS';

// The server: a process of its own, since OpenSSL reads its configuration once. It
// serves one connection, and says its port.
const SERVER = `
const { readFileSync } = require('node:fs');
const [certificate, key, hello] = process.argv.slice(1);
const failed = (error) => { console.error(String(error)); process.exit(1); };
setTimeout(failed, 60000, 'nobody connected in 60 seconds').unref();
const options = { cert: readFileSync(certificate), key: readFileSync(key), minVersion: 'TLSv1.3' };
const server = require('node:tls').createServer(options, (socket) => {
  // Who connects may close at once.
  socket.on('error', () => undefined).end(hello);
  server.close();
});
server.on('tlsClientError', failed).on('error', failed);
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
`;

const openssl = (module: string) => `nodejs_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
kmipkit = kmipkit_sect
[default_sect]
activate = 1
[kmipkit_sect]
module = ${module}
activate = 1
keys = *
`;

// The flexible way of `transportOptions`, as the profile file that the module takes.
const FLEXIBLE = [
  'format: 1\nproduct: flexible\nversions: [1.0.0]\nsource: harness.ts\nsettings:\n',
  ...[
    ['enumeration_names', 'hexadecimal'],
    ['mask_names', 'number'],
    ['unreadable_attributes', 'keep'],
  ].map(
    ([setting, value]) =>
      `  - setting: ${setting}\n    value: ${value}\n    since: 1.0.0\n    note:\n` +
      '      date: 2026-12-27\n      change: the flexible way\n' +
      '      reason: the standard way failed\n      standard: both are valid\n' +
      '      evidence: none\n',
  ),
].join('');

type Write = (name: string, content: string) => Promise<string>;

/** How the module connects: as this check does. */
async function configuration(s: Session, write: Write): Promise<string> {
  const options = s.options();
  const settings: Record<string, unknown> = {
    host: options.host,
    port: options.port,
    ca: options.caFile,
    cert: options.certificateFile,
    key: options.keyFile,
    'server-name': options.serverName,
    transport: s.config.transport.key,
    'kmip-version': versionLabel(s.version),
  };
  if (typeof options.username === 'string') {
    settings['username'] = options.username;
    settings['password-file'] = await write('password', options.password ?? '');
  }
  if (s.way === Way.FLEXIBLE) {
    const chosen = profile();
    settings['profile-file'] =
      chosen === null ? await write('profile.yaml', FLEXIBLE) : option('profile');
    settings['profile'] =
      chosen === null ? 'flexible 1.0.0' : `${chosen.product} ${chosen.version}`;
  }
  const lines = Object.entries(settings)
    .filter(([, value]) => value !== null && value !== undefined)
    .map(([name, value]) => `    ${name}: "${String(value)}"`);
  if (options.insecureSkipVerification === true) lines.push('    insecure: true');
  if (options.allowCommonName === true) lines.push('    allow-common-name: true');
  return ['servers:', '  default:', ...lines, ''].join('\n');
}

/** What the server of `port` says to who connects, or why it could not be asked. */
async function ask(port: number, certificate: string): Promise<string> {
  const socket = connect({
    host: '127.0.0.1',
    port,
    servername: 'localhost',
    ca: certificate,
    // This certificate is enough, without that of its authority.
    allowPartialTrustChain: true,
  });
  socket.setTimeout(60_000, () => socket.destroy(new Error('nothing in 60 seconds')));
  try {
    return await text(socket);
  } catch (error) {
    return `nothing: ${String(error)}`;
  }
}

const tls = checked(async (s) => {
  if (option('pkcs12') !== null) {
    s.failNotRun('the PKCS#11 module takes --cert and --key, and not --pkcs12');
    throw new Stop();
  }
  s.note(`the TLS of node:tls (OpenSSL ${process.versions.openssl}), with the PKCS#11 module`);
  await withAKey(s, CryptographicAlgorithm.EC, 256, (key) =>
    inFolder(async (folder) => {
      const write: Write = async (name, content) => {
        const path = join(folder, name);
        await writeFile(path, content, { mode: 0o600 });
        return path;
      };
      const certificate = local.certificateFor(key.publicKey, 'localhost');
      const module = resolve(need(option('pkcs11-module'))).replaceAll('\\', '/');
      const env = {
        ...process.env,
        KMIP_CONFIG: await write('config.yaml', await configuration(s, write)),
        OPENSSL_CONF: await write('openssl.cnf', openssl(module)),
      };
      const web = [
        await write('web.pem', certificate),
        await write('web.key', local.addressOf(String(key.privateKeyId))),
      ];
      const server = spawn(process.execPath, ['-e', SERVER, ...web, HELLO], {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      try {
        const [why, ended] = [text(server.stderr), once(server, 'close')];
        // Its port, or nothing if it ended.
        const said = await Promise.race([once(server.stdout, 'data'), ended.then(() => null)]);
        const answer = said === null ? null : await ask(Number(String(said[0])), certificate);
        // Why the KMS did not sign is in the error of the server.
        const [code] = (await ended) as [number | null];
        if (code !== 0) {
          const line = (await why).split('\n').find((one) => one.includes('rror'));
          s.failWrong(`the TLS server: ${line?.trim() ?? 'it does not say why'}`);
          throw new Stop();
        }
        ensure(s, answer === HELLO, `the TLS server says ${JSON.stringify(answer)}`);
      } finally {
        server.kill();
      }
    }),
  );
});

export async function run(s: Session): Promise<void> {
  // [signing-tokens/the-old-key-and-the-new-one-after]
  // Of two pairs, before and after a change, both public keys are in one JWK Set, each with its own
  // `kid`, and verify the tokens of theirs.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(41 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.TOKENS,
    'JWK Set: the old key and the new one after a change',
    'two pairs of P-256, ES256',
    'Create Key Pair; Activate; Get the public key; Sign (for each pair)',
    changedKeys,
    undefined,
    NEEDS,
  );
  const { PKCS1_V1_5, PSS } = PaddingMethod;
  for (const [row, algorithm, bits, ways] of [
    [
      'Platform key: RSA, PKCS#1 v1.5 and PSS',
      CryptographicAlgorithm.RSA,
      2048,
      [
        { ...SHA_256, paddingMethod: PKCS1_V1_5 },
        { ...SHA_256, paddingMethod: PSS },
      ],
    ],
    ['Platform key: EC P-256', CryptographicAlgorithm.EC, 256, [SHA_256]],
  ] as const) {
    // [signing-platform-keys/a-message]
    // A key of the KMS signs as a private key of the platform does: OpenSSL verifies the signature
    // with the public key.
    // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
    // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
    // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(41 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.PLATFORM_KEYS,
      row,
      'a message, with SHA-256',
      'Create Key Pair; Activate; Get the public key; Sign (Data)',
      signature(algorithm, bits, ways, false),
      undefined,
      NEEDS,
    );
    // [signing-platform-keys/a-digest]
    // The same with a digest that the program computed: the server does not hash it again.
    // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
    // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
    // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.PLATFORM_KEYS,
      row,
      'a digest made here, of SHA-256',
      'Create Key Pair; Activate; Get the public key; Sign (Digested Data)',
      signature(algorithm, bits, ways, true),
      undefined,
      NEEDS,
    );
  }
  // [signing-platform-keys/ed25519]
  // An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies the
  // signature with the public key.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Data type="ByteString" value="(41 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.PLATFORM_KEYS,
    'Platform key: Ed25519',
    'a message',
    'Create Key Pair; Activate; Get the public key; Sign (Data)',
    signature(CryptographicAlgorithm.ED25519, 256, [{}], false),
    undefined,
    NEEDS,
  );
  // [signing-platform-keys/decrypts-rsa-oaep]
  // A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted with
  // the public one.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="OAEP"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <MaskGenerator type="Enumeration" value="MGF1"/>
  //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.PLATFORM_KEYS,
    'Platform key: decrypts RSA-OAEP',
    'SHA-256, of what OpenSSL encrypted here with the public key',
    'Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt',
    decrypts,
    undefined,
    ['Create Key Pair', 'Get', 'Decrypt'],
  );
  // [signing-platform-keys/a-certificate-request]
  // A key of the KMS signs a certificate request, and OpenSSL verifies it.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.PLATFORM_KEYS,
    'Platform key: a certificate request',
    'PKCS#10 of a P-256 key, with SHA-256',
    'Create Key Pair; Activate; Get the public key; Sign (what the request signs)',
    certificateRequest,
    undefined,
    NEEDS,
  );
  // [signing-platform-keys/a-tls-server]
  // A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
  // client.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.PLATFORM_KEYS,
    'Platform key: a TLS server',
    'TLS 1.3 on this machine, with a P-256 key',
    'Create Key Pair; Activate; Get the public key; Sign (in the handshake)',
    tls,
    undefined,
    ['--pkcs11-module', ...NEEDS],
  );
}
