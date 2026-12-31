// Every setting of the connection of a store, by what the server sees of it: a common test
// (docs/testing.md#the-common-tests). The library of crypto-agility reads the options of a
// connection with code of its own.

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import type { HeaderFields, Options, Retry } from 'kmipkit';
import {
  Client,
  Connection,
  CredentialType,
  CryptographicAlgorithm,
  Encoding,
  EnumerationNames,
  Id,
  IdentifierCheck,
  Item,
  JsonDateTimes,
  JsonNumbers,
  KeyPurpose,
  KmipError,
  Negotiation,
  Profile,
  StructureTypes,
  Tag,
  TagNames,
  TextReading,
  TimeStamp,
  TlsVersion,
  UnreadableAttributes,
  Version,
  XmlNamespace,
} from 'kmipkit';

import { rows } from '../../node/tests/cases.ts';
import {
  AgilityStatus,
  CentralServer,
  certificates,
  Mode,
  renewCertificate,
  Source,
  Store,
  Unavailable,
} from '../src/index.ts';
import { closing, failed, folder, Server } from './helpers.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The options of the tests of the core, whose types are those of its sources. */
const to = (more: Partial<Options>) => ({ ...(server.options() as unknown as Options), ...more });

const camel = (name: string) =>
  name.replace(/_(.)/g, (_, letter: string) => letter.toUpperCase()) as keyof Options;

function retry(value: string): Retry {
  const [attempts, delay, backoff, most] = value.split(':').map(Number);
  if (!attempts) return {};
  return {
    attempts,
    delayMs: delay!,
    backoff: backoff || undefined,
    maxDelayMs: most || undefined,
  };
}

const device = (serial: string) =>
  Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
    Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, serial)),
  );

/** What each setting is, given its value in the line. */
function setting(name: string, value: string): Partial<Options> {
  const path = value === '-' ? null : server.file(value);
  const [own, header] = [camel(name), (fields: HeaderFields) => ({ headerFields: fields })];
  switch (name) {
    case 'ca_file':
    case 'certificate_file':
    case 'key_file':
    case 'crl_file':
      return { [own]: path };
    case 'ca_files':
    case 'crl_files':
      return { [own]: [path!] };
    case 'ca_pem':
    case 'certificate_pem':
    case 'key_pem':
    case 'pkcs12':
    case 'crl_pem':
      return { [own]: readFileSync(path!) };
    case 'pkcs12_password':
    case 'key_passphrase':
      return { [own]: 'kmipkit test passphrase' };
    case 'host':
    case 'server_name':
    case 'cipher_list':
    case 'cipher_suites':
    case 'groups':
    case 'signature_algorithms':
    case 'https_path':
    case 'username':
    case 'password':
      return { [own]: value };
    case 'insecure_skip_verification':
    case 'allow_common_name':
    case 'disable_tls_session_reuse':
    case 'https':
      return { [own]: true };
    case 'timeout_ms':
    case 'connect_timeout_ms':
    case 'exchange_timeout_ms':
    case 'max_message_size':
    case 'max_depth':
    case 'max_message_items':
      return { [own]: Number(value) };
    case 'retry':
    case 'connect_retry':
      return { [own]: retry(value) };
    case 'minimum_tls_version':
      return { minimumTlsVersion: TlsVersion.TLS_1_3 };
    case 'maximum_tls_version':
      return { maximumTlsVersion: TlsVersion.TLS_1_2 };
    case 'connection':
      return { connection: Connection.PER_REQUEST };
    case 'encoding':
      return { encoding: value === 'json' ? Encoding.JSON : Encoding.XML };
    case 'version':
      return { version: Version.V2_0 };
    case 'versions':
      return { versions: [Version.V2_0] };
    case 'credentials':
      return { credentials: [device(value)] };
    case 'vendors':
      return { vendors: ['Cosmian KMS'] };
    case 'profile':
      return { profile: new Profile('Cosmian KMS', value) };
    case 'negotiation':
      return { negotiation: Negotiation.ONLY_REFUSALS };
    case 'text_reading':
      return { textReading: TextReading.STRICT };
    case 'unreadable_attributes':
      return { unreadableAttributes: UnreadableAttributes.KEEP };
    case 'identifier_check':
      return { identifierCheck: IdentifierCheck.OFF };
    case 'tag_names':
      return { tagNames: TagNames.HEXADECIMAL };
    case 'enumeration_names':
      return { enumerationNames: EnumerationNames.HEXADECIMAL };
    case 'json_numbers':
      return { jsonNumbers: JsonNumbers.HEXADECIMAL };
    case 'json_date_times':
      return { jsonDateTimes: JsonDateTimes.HEXADECIMAL };
    case 'structure_types':
      return { structureTypes: StructureTypes.WRITTEN };
    case 'xml_namespace':
      return { xmlNamespace: XmlNamespace.WRITTEN };
    case 'maximum_response_size':
      return header({ maximumResponseSize: Number(value) });
    case 'attestation_capable':
      return header({ attestationCapable: true });
    case 'attestation_type':
      return header({ attestationTypes: [Number(value)] });
    case 'server_correlation_value':
      return header({ serverCorrelationValue: value });
    case 'time_stamp':
      return header(
        value === 'now'
          ? { timeStamp: TimeStamp.NOW }
          : { timeStamp: TimeStamp.AT, timeStampAt: Number(value) },
      );
    default:
      throw new Error(name);
  }
}

test('common_agility_settings_of_a_connection', async () => {
  for (const [settings, how, result, what, wanted] of rows('agility_settings_of_a_connection')) {
    const port = (await server.tell(`watch ${how!}`, 'watch'))[0]!;
    let options = to({ port });
    for (const each of settings!.split(','))
      options = { ...options, ...setting(...(each.split('=') as [string, string])) };
    const source =
      how === 'given' ? Source.central({ options }) : Source.kmip({ options }, ['orders']);
    const store = closing(new Store(source, { whenUnavailable: Unavailable.REFUSE }));
    const started = Date.now();
    if (result === 'taken') assert.equal((await store.guard(Mode.ENFORCE)).policies().length, 1);
    else await failed(() => store.guard(Mode.ENFORCE), AgilityStatus.UNAVAILABLE);
    assert.ok(Date.now() - started < 20_000, settings);
    await store.close();
    if (what !== '-') {
      const seen = await server.say(`seen ${String(port)} ${what!.replace(':', ' ')}`, 'seen');
      assert.equal(seen, wanted, settings);
    }
  }
});

test('common_agility_central_server_with_a_depth', async () => {
  const where = folder();
  writeFileSync(join(where, 'orders.yaml'), 'format: 1\nname: orders\n');
  const clients = 'format: 1\nclients:\n  - cn: client\n    policies: [orders]\n';
  writeFileSync(join(where, 'clients.yaml'), clients);
  for (const maxDepth of [1, undefined]) {
    const central = closing(
      await CentralServer.start({
        folder: where,
        certificateFile: server.file('server.pem'),
        keyFile: server.file('server.key'),
        caFile: server.file('ca.pem'),
        address: '127.0.0.1:0',
        maxDepth,
      }),
    );
    const connect = async () => closing(await Client.connect(to({ port: central.port })));
    if (maxDepth === undefined) await connect();
    else await assert.rejects(connect, KmipError);
  }
});

test('common_agility_renewal_of_a_reference', async () => {
  const port = await server.another('links-by-name');
  const client = closing(await Client.connect(to({ port, version: Version.V3_0 })));
  const { certificates: found } = await certificates(client, 0);
  const web = found.find(({ names }) => names[0] === 'web')!;
  const pair = await client.createKeyPair(CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN);
  const publicKey = pair.publicKeyUniqueIdentifier;
  await client.activate(publicKey);
  assert.deepEqual(publicKey, Id.reference(String(publicKey)));
  const asText = renewCertificate(client, web.uniqueIdentifier, { publicKey: String(publicKey) });
  await assert.rejects(asText, /reference/);
  const renewed = await renewCertificate(client, web.uniqueIdentifier, { publicKey });
  assert.deepEqual(renewed.problems, []);
  assert.deepEqual(renewed.created.publicKey, publicKey);
});
