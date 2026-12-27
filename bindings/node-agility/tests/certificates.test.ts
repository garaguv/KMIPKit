// The certificates of a server and their renewal, with a client and no guard, against a server that is
// an authority.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';

import {
  Client,
  CryptographicAlgorithm,
  GetAttributesRequest,
  Item,
  KmipError,
  Operation,
  revocationReason,
  RevocationReasonCode,
  State,
  Tag,
} from 'kmipkit';

import type { InventoryCertificate } from '../src/index.ts';
import {
  AgilityStatus,
  certificates,
  inventory,
  RENEWING_SUFFIX,
  renewCertificate,
} from '../src/index.ts';
import { without } from '../../node/tests/server.ts';
import { Between, closing, failed, options, Server } from './helpers.ts';

const DAY = 86_400_000;
const MONTH = 30 * DAY;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

const connect = async (): Promise<Client> =>
  closing(await Client.connect(options(server, { port: await server.certificates() })));

async function named(client: Client, name: string): Promise<InventoryCertificate> {
  const { certificates: all } = await certificates(client, MONTH);
  const [one, ...others] = all.filter(({ names }) => names.length === 1 && names[0] === name);
  assert.equal(others.length, 0);
  return one!;
}

test('the list says which expire', async () => {
  const client = await connect();
  const found = await certificates(client, MONTH, { pageSize: 1 });
  assert.ok(found.complete);
  assert.equal(found.certificates.length, 3);
  const web = await named(client, 'web');
  assert.equal(web.expiring, true);
  assert.equal(web.subject, 'CN=web.example.com, O=Example');
  assert.deepEqual([web.issuer, web.serialNumber], ['CN=Fake authority', '1234']);
  assert.equal(web.state, State.ACTIVE);
  assert.ok(web.notBefore! < new Date());
  const left = web.notAfter!.getTime() - Date.now();
  assert.ok(left > 9 * DAY && left < 11 * DAY);
  assert.notEqual(web.publicKey, null);
  assert.deepEqual([web.replacedBy, web.error], [null, null]);
  const shop = await named(client, 'shop');
  assert.equal(shop.expiring, false);
  assert.deepEqual(shop.alternativeNames, ['DNS:shop.example.com', 'DNS:www.shop.example.com']);
  const broken = await named(client, 'broken');
  assert.deepEqual([broken.expiring, broken.notAfter], [null, null]);
  assert.ok(broken.error);
  await assert.rejects(certificates(client, -MONTH), RangeError);
});

test('the CBOM has them and needs no policy', async () => {
  const client = await connect();
  const web = await named(client, 'web');
  assert.deepEqual(
    [web.signatureAlgorithm, web.keyAlgorithm, web.keyLength],
    ['ecdsa-with-SHA256', 'EC', 256],
  );
  const keys = await inventory(client, 1);
  assert.ok(keys.complete);
  assert.equal(keys.keys.length, 2);
  for (const key of keys.keys) {
    assert.deepEqual([key.state, key.quantumSafe, key.error], [State.ACTIVE, null, null]);
    assert.equal(key.madeUnder, 'not asked');
    assert.deepEqual(key.today, { rules: 'not asked', policy: null, rule: null, why: null });
    assert.deepEqual([key.policies, key.recipe, key.due], [[], null, null]);
  }
  assert.match(keys.csv(), /,web-key,Active,,256,unknown,,,,,,/);
  const alone = keys.cbom();
  assert.doesNotMatch(alone, /kmipkit:rules-today|"certificate"/);

  const found = await certificates(client, 0);
  const cbom = JSON.parse(keys.cbom(found)) as {
    components: { name: string; cryptoProperties: { certificateProperties?: object } }[];
  };
  const its = cbom.components.find(({ name }) => name === 'web')!.cryptoProperties;
  const { subjectName, subjectPublicKeyRef } = its.certificateProperties as Record<string, string>;
  assert.equal(subjectName, 'CN=web.example.com, O=Example');
  assert.equal(subjectPublicKeyRef, `key:${String(web.publicKey)}`);
  // Those there are now, and not those that were read.
  assert.equal(keys.cbom({ ...found }), keys.cbom(found));
  assert.equal(keys.cbom({ ...found, certificates: [] }), alone);
  await assert.rejects(inventory(client, -1), RangeError);
});

test('it is renewed for the same key and for a new one', async () => {
  const client = await connect();
  const { uniqueIdentifier: old } = await named(client, 'web');
  const renewed = await renewCertificate(client, old);
  assert.deepEqual([renewed.problems, renewed.created.names], [[], ['web']]);
  assert.deepEqual(
    [renewed.replaced.uniqueIdentifier, renewed.replaced.state],
    [old, State.ACTIVE],
  );
  const fresh = renewed.created.uniqueIdentifier;
  assert.equal(renewed.replaced.replacedBy, fresh);
  assert.equal((await renewCertificate(client, old)).created.uniqueIdentifier, fresh);

  const pair = await client.createKeyPair(CryptographicAlgorithm.EC, 256);
  const publicKey = String(pair.publicKeyUniqueIdentifier);
  // Without the O of the old one: it does not take the name.
  const wrong = await renewCertificate(client, fresh, {
    publicKey,
    offset: 3600,
    attributes: [Item.text(Tag.CERTIFICATE_SUBJECT_CN, 'web.example.com')],
  });
  assert.equal(wrong.problems[0]?.kind, 'not as replaced');
  assert.equal(wrong.created.publicKey, publicKey);
  assert.deepEqual(wrong.created.names, [`web${RENEWING_SUFFIX}`]);
  assert.deepEqual(wrong.replaced.names, ['web']);

  // Out of use, it replaces nothing: the old one warns again.
  await client.revoke(fresh, revocationReason(RevocationReasonCode.SUPERSEDED));
  const listed = (await certificates(client, MONTH)).certificates;
  assert.equal(listed.find((one) => one.uniqueIdentifier === old)?.expiring, true);
  const refused = await failed(() => renewCertificate(client, old), AgilityStatus.REFUSED);
  assert.match(refused.message, /Replacement Object Link/);
});

test('what cannot be renewed is said', async () => {
  const client = await connect();
  const { uniqueIdentifier: broken } = await named(client, 'broken');
  await failed(() => renewCertificate(client, broken), AgilityStatus.NOT_KNOWN);
  const { uniqueIdentifier: web } = await named(client, 'web');
  const certificateRequest = Buffer.from('not a request');
  await failed(() => renewCertificate(client, web, { certificateRequest }), AgilityStatus.REFUSED);
  await assert.rejects(renewCertificate(client, 'no such one'), KmipError);
  await assert.rejects(renewCertificate(client, web, { offset: -1 }), RangeError);
  await assert.rejects(renewCertificate(client, web, { public_key: 'x' } as never), TypeError);
});

test('a renewal that is stopped has one problem, and not one for each thing not read', async () => {
  const client = await connect();
  const { uniqueIdentifier: old } = await named(client, 'web');
  const stop = new AbortController();
  const through = new Between(client, (request) => {
    if (through.sent.includes(Operation.RE_CERTIFY) && request instanceof GetAttributesRequest) {
      stop.abort();
    }
  });
  const { problems } = await renewCertificate(through.client, old, { signal: stop.signal });
  assert.equal(problems.length, 1, JSON.stringify(problems));
});

test('what fails after the Re-certify loses nothing', async () => {
  const client = await connect();
  const { uniqueIdentifier: old } = await named(client, 'web');
  let certified = false;
  const through = new Between(client, () => {
    if (certified) throw new Error('the connection was lost');
    certified = through.sent.at(-1) === Operation.RE_CERTIFY;
    if (certified) throw new Error('the connection was lost');
  });
  const renewed = await renewCertificate(through.client, old);
  assert.ok(renewed.problems.some(({ kind }) => kind === 'unread'));
  // Called again, it goes on with the same one.
  const again = await renewCertificate(client, old);
  assert.equal(again.created.uniqueIdentifier, renewed.created.uniqueIdentifier);
  assert.deepEqual(again.problems, []);
});

test(
  'a library older than the certificates says which is needed',
  { skip: process.platform !== 'linux' },
  () => {
    const index = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
    for (const [name, call, needs] of [
      ['kmip_agility_certificates_start', 'certificates({}, 1)', '1.2.0'],
      ['kmip_agility_renewal_start', "renewCertificate({}, 'certificate')", '1.2.0'],
      ['kmip_agility_inventory_start', 'inventory({})', '1.3.0'],
      [
        'kmip_agility_policy_recipe',
        "Policy.fromYaml('format: 1\\nname: a\\nserial: 1').recipe('b')",
        '1.3.0',
      ],
      ['kmip_agility_central_clients', 'CentralServer.start({ caPem: Buffer.of(1) })', '1.3.0'],
    ] as const) {
      without(process.env['KMIPKIT_AGILITY_LIBRARY']!, name, (file) => {
        // In a process of its own, where no library is loaded.
        const code = `const agility = await import('${index}');
          try { await agility.${call}; } catch (error) { console.log(error.code, error.message); }`;
        const said = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
          env: { ...process.env, KMIPKIT_AGILITY_LIBRARY: file },
          encoding: 'utf8',
        });
        assert.match(said, /^ERR_KMIP_LIBRARY_TOO_OLD the library kmipkit_agility_c is older /);
        assert.ok(said.includes(` ${needs} or later`), said);
      });
    }
  },
);
