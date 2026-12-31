// The programs of the guide (docs/node.md and docs/node/) that print something. Each part between
// `// [name]` and `// [/name]` is a block of a page, and what it prints another:
// `docs.test.ts` runs all of it against a test server, and compares both.

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Handler, Options, RequestHook, Transport } from 'kmipkit';
import {
  Attributes,
  BlockCipherMode,
  Client,
  Cosmian,
  createAesKeyRequest,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  Encoding,
  encryptRequest,
  HashingAlgorithm,
  InvalidResponse,
  Item,
  KeyFormatType,
  KeyPurpose,
  KmipLibraryError,
  KmipServerError,
  libraryVersion,
  loadLibrary,
  MaskGenerator,
  PaddingMethod,
  Pool,
  Profile,
  PutFunction,
  Refusal,
  Refused,
  respond,
  ResultReason,
  revocationReason,
  RevocationReasonCode,
  ServerError,
  symmetricKey,
  Tag,
  valueName,
  vendorValue,
  Version,
  versionName,
} from 'kmipkit';

const file = (name: string) => join(process.env['GUIDE_FOLDER']!, name);
const ports = JSON.parse(process.env['GUIDE_PORTS']!) as Record<'https' | 'unreadable', number>;
const port = ports.https;
const options: Options = {
  host: 'localhost',
  port: Number(process.env['KMIP_PORT']),
  caFile: file('ca.pem'),
  certificateFile: file('client.pem'),
  keyFile: file('client.key'),
};

/** Prints the error of `body`, which must fail. */
async function failing(body: () => unknown): Promise<void> {
  let failed: unknown;
  try {
    await body();
  } catch (error) {
    failed = error;
  }
  if (!(failed instanceof Error)) throw new Error('it did not fail');
  console.log(String(failed));
}

const connecting = (more: Partial<Options>) =>
  failing(() => Client.connect({ ...options, ...more }));

/** A client over a transport that has no other end. */
const offline: Transport = {
  exchange() {
    throw new Error('nothing is sent');
  },
};

async function withClient(body: (client: Client) => Promise<void>, more: Partial<Options> = {}) {
  const client = await Client.connect({ ...options, ...more });
  try {
    await body(client);
  } finally {
    await client.close();
  }
}

const PARTS: Record<string, () => Promise<void> | void> = {
  'not-found': () => {
    if (process.argv[2] === undefined) return;
    loadLibrary();
  },

  'library-version': () => {
    // [library-version]
    loadLibrary(); // finds and loads the native library now, or throws
    console.log('the library', libraryVersion());
    // [/library-version]
  },

  attributes: () => {
    // [attributes]
    const attributes = new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
      .addUsage(CryptographicUsageMask.ENCRYPT)
      .addName('backups')
      .addText(Tag.OBJECT_GROUP, 'finance');
    console.log(attributes);
    console.log(attributes.length, attributes.has(Tag.OBJECT_GROUP), attributes.name);
    console.log(attributes.get(Tag.OBJECT_GROUP)?.getText());
    // [/attributes]
  },

  items: () => {
    // [items]
    const parameters = Item.structure(
      Tag.CRYPTOGRAPHIC_PARAMETERS,
      Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
      Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
      Item.integer(Tag.SALT_LENGTH, 32),
      Item.enumeration(Tag.MASK_GENERATOR, MaskGenerator.MGF1),
      Item.enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    );
    console.log(parameters.child(Tag.SALT_LENGTH)?.getInteger());
    for (const child of parameters) console.log(child.tag === Tag.PADDING_METHOD, child.value);
    console.log(parameters);
    const json = parameters.encode(Encoding.JSON); // in any of the three encodings
    console.log(json.toString());
    console.log(Item.decode(json, Encoding.JSON).equals(parameters));
    // [/items]
  },

  structures: () => {
    // [structures]
    const parameters = cryptographicParameters({
      paddingMethod: PaddingMethod.PSS,
      hashingAlgorithm: HashingAlgorithm.SHA_256,
      saltLength: 32,
      maskGenerator: MaskGenerator.MGF1,
      maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
    });
    console.log(parameters.describe());
    console.log(revocationReason(RevocationReasonCode.KEY_COMPROMISE, 'laptop lost'));
    const key = symmetricKey({
      keyFormatType: KeyFormatType.RAW,
      keyMaterial: randomBytes(32),
      cryptographicAlgorithm: CryptographicAlgorithm.AES,
      cryptographicLength: 256,
    });
    console.log(key.describe()); // the key shows its size
    // [/structures]
  },

  offline: async () => {
    // [offline]
    const nowhere: Transport = {
      exchange: () => {
        throw new Error('nothing is sent');
      },
    };
    const client = await Client.over(nowhere, Version.V2_1);
    const request = encryptRequest('key-1', Buffer.from('the data'), {
      cryptographicParameters: cryptographicParameters({
        blockCipherMode: BlockCipherMode.GCM,
        ivLength: 96, // in bits
        tagLength: 16, // in bytes: GCM needs both
        randomIv: true, // the server makes the IV
      }),
    });
    await client.validateRequest(request);
    console.log(await client.previewRequest(request));
    await client.close();
    // [/offline]
  },

  shortcuts: () =>
    withClient(async (client) => {
      // [shortcuts]
      // Rust: client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()
      const { uniqueIdentifier: key } = await client.createAesKey(256, KeyPurpose.ENCRYPT, {
        name: 'backups',
      });
      // Rust: client.get(&key).key_format(KeyFormatType::Raw).send()
      const got = await client.get(key, { keyFormatType: KeyFormatType.RAW });
      console.log(got.object.keyBytes(client.version).length, 'bytes');

      // Rust: client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").into_request()
      const request = createAesKeyRequest(256, KeyPurpose.ENCRYPT, { name: 'backups' });
      await client.validateRequest(request);
      console.log(await client.previewRequest(request));
      // [/shortcuts]
      await client.destroy(key);
    }),

  'two-servers': async () => {
    // [two-servers]
    // Two servers, each with what it needs; the code that uses them is the same.
    const servers: Record<string, Options> = {
      'a server that follows KMIP': options,
      'Cosmian KMS 5.30.0': {
        ...options,
        port, // the one where it speaks HTTPS
        https: true,
        encoding: Encoding.JSON,
        profile: Profile.find('Cosmian KMS', '5.30.0'),
      },
    };
    for (const [name, settings] of Object.entries(servers)) {
      const client = await Client.connect(settings);
      try {
        const created = await client.createAesKey(256, KeyPurpose.ENCRYPT);
        await client.destroy(created.uniqueIdentifier);
        console.log(`${name}: a key made and destroyed, in KMIP ${versionName(client.version)}`);
      } finally {
        await client.close();
      }
    }
    // [/two-servers]
  },

  origin: () =>
    withClient(async (client) => {
      // [origin]
      try {
        const found = await client.get('no-such-key');
        console.log('found', found.uniqueIdentifier); // the server said yes
      } catch (error) {
        if (error instanceof KmipServerError) {
          console.log('refused:', error.message); // the server answered, and says why
        } else if (error instanceof KmipLibraryError) {
          console.log('failed:', error.code, error.message); // there is no answer to act on
        } else {
          throw error;
        }
      }
      // [/origin]
    }),

  'server-error': () =>
    withClient(async (client) => {
      // [server-error]
      try {
        await client.get('no-such-key');
      } catch (error) {
        if (!(error instanceof ServerError)) throw error;
        console.log(String(error)); // the message, and the hint on a line of its own
        console.log(error.code, error.resultReason === ResultReason.ITEM_NOT_FOUND);
        console.log(error.resultMessage); // the server's own words
        console.log('nothing was sent:', error.nothingWasSent);
      }
      // [/server-error]
    }),

  preview: () =>
    withClient(async (client) => {
      // [preview]
      const request = createAesKeyRequest(256, KeyPurpose.ENCRYPT, { name: 'backups' });
      await client.validateRequest(request); // fails as send would, and sends nothing
      console.log(await client.previewRequest(request));
      // [/preview]
    }),

  'unread-answer': () =>
    withClient(
      async (client) => {
        // [unread-answer]
        // While diagnosing: keep up to 64 bytes of an answer that cannot be read.
        try {
          await client.discoverVersions({ call: { keepUnreadAnswer: 64 } });
        } catch (error) {
          if (!(error instanceof InvalidResponse)) throw error;
          console.log(error.message);
          console.log(error.unreadAnswer); // only the encoding and the sizes
          console.log(error.unreadAnswer?.text);
        }
        // [/unread-answer]
      },
      {
        port: ports.unreadable,
        encoding: Encoding.JSON,
        version: Version.V2_1,
      },
    ),

  hook: () =>
    withClient(async (client) => {
      const { uniqueIdentifier: key } = await client.createAesKey(256, KeyPurpose.ENCRYPT);
      // [hook]
      const noDestroy: RequestHook = (message) => {
        for (const item of message.children(Tag.BATCH_ITEM)) {
          const operation = item.child(Tag.OPERATION)?.getEnumeration() ?? 0;
          if (valueName(Tag.OPERATION, operation) === 'Destroy') {
            return { refuse: 'this program never destroys keys' };
          }
        }
        return 'send'; // as it is
      };
      await client.setRequestHook(noDestroy);
      try {
        await client.destroy(key);
      } catch (error) {
        if (!(error instanceof Refused)) throw error;
        console.log(error.message, error.nothingWasSent);
      }
      // [/hook]
      await client.setRequestHook(null);
      await client.destroy(key);
    }),

  handler: async () => {
    // [handler]
    const received = new Map<string, Item | null>();
    const handler: Handler = {
      onPut(request) {
        if (request.putFunction === PutFunction.REPLACE) {
          throw new Refusal(ResultReason.PERMISSION_DENIED, 'keys are not replaced here');
        }
        received.set(String(request.uniqueIdentifier), request.object ?? null); // a copy, to keep
      },
    };
    // The server's side of it, in this process: a client whose messages the handler answers.
    const server = await Client.over(
      { exchange: async (request) => (await respond(handler, request)).response },
      Version.V2_1,
    );
    const object = symmetricKey({
      keyFormatType: KeyFormatType.RAW,
      keyMaterial: randomBytes(32),
    });
    await server.put({ uniqueIdentifier: 'key-1', putFunction: PutFunction.NEW, object });
    try {
      await server.put({
        uniqueIdentifier: 'key-2',
        putFunction: PutFunction.REPLACE,
        replacedUniqueIdentifier: 'key-1',
        object,
      });
    } catch (error) {
      if (!(error instanceof ServerError)) throw error;
      console.log(valueName(Tag.RESULT_REASON, error.resultReason), error.resultMessage);
    }
    await server.close();
    console.log([...received.keys()]);
    // [/handler]
  },

  vendors: async () => {
    const client = await Client.over(offline, Version.V2_1);
    // [vendors]
    const algorithm = Cosmian.CryptographicAlgorithm.COVERCRYPT;
    const show = () => new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
    console.log(show()); // a number: whose is it?

    const subject = Item.structure(
      Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
      Item.text(Tag.CERTIFICATE_SUBJECT_CN, 'payments'),
    );
    console.log(subject.encode(Encoding.JSON).toString());
    const naming = { vendors: [Cosmian.PRODUCT], vendorNames: true };
    console.log(subject.encode(Encoding.JSON, naming).toString());

    // The number of a name the vendor writes, for a name read at run time.
    console.log(vendorValue('Cosmian KMS', Tag.BLOCK_CIPHER_MODE, 'GCMSIV').toString(16));
    // [/vendors]
    await client.close();
  },

  untrusted: () => connecting({ caFile: null }),
  'name-mismatch': () => connecting({ serverName: 'kms.example.com' }),
  'no-client-certificate': () => connecting({ certificateFile: null, keyFile: null }),
  'key-mismatch': () => connecting({ keyFile: file('server.key') }),
  der: () => {
    const [, base64] = /-----BEGIN CERTIFICATE-----([^-]+)-/.exec(
      readFileSync(file('ca.pem'), 'utf8'),
    )!;
    writeFileSync(file('ca.der'), Buffer.from(base64!, 'base64'));
    return connecting({ caFile: file('ca.der') });
  },
  'missing-file': () => connecting({ caFile: '/etc/kms/ca.pem' }),
  host: () => connecting({ host: 'kms.example.com:5696' }),
  refused: () => connecting({ port: 1 }),
  'tls-to-https': () => connecting({ port, timeoutMs: 500 }),
  'https-to-tls': () => connecting({ https: true }),
  'not-in-version': () =>
    withClient((client) => failing(() => client.deactivate({ uniqueIdentifier: 'key-1' }))),
  'not-supported': () =>
    withClient((client) => failing(() => client.sign('key-1', Buffer.from('data')))),
  'unknown-profile': () => failing(() => Profile.find('Cosmian KMS', '5.31.0')),
  'pool-timeout': async () => {
    const pool = await Pool.connect({ ...options, poolWaitMs: 100 }, 1);
    await pool.use(() => failing(() => pool.acquire()));
    await pool.close();
  },
};

const only = process.argv[2];
if (only !== undefined) await PARTS[only]!();
else {
  for (const [name, part] of Object.entries(PARTS)) {
    console.log(`== ${name}`);
    if (name === 'not-found') {
      // In a process of its own: this one has loaded it.
      const env = { ...process.env, KMIPKIT_LIBRARY: 'lib/libkmipkit_c.so' };
      const run = [process.execPath, [import.meta.filename, name]] as const;
      await failing(() => {
        try {
          execFileSync(...run, { env, cwd: tmpdir(), stdio: 'pipe' });
        } catch (error) {
          const said = (error as { stderr: Buffer }).stderr.toString();
          throw Object.assign(new Error(/LibraryError: (.*)/.exec(said)?.[1] ?? said), {
            name: 'LibraryError',
          });
        }
      });
    } else await part();
  }
}
