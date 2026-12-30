# Node.js Quickstart

The `kmipkit` npm package calls `kmipkit_c` via a prebuilt Node-API C addon with **zero runtime dependencies**, full TypeScript definitions, and ES modules + CommonJS support. Every network call returns a `Promise` and runs off the event loop.

## Install

Requires **Node.js 22.13+** (64-bit). Prebuilt binaries are included for Linux (`x64`, `arm64`), macOS (`arm64`, `x64`), and Windows (`x64`) — nothing compiles during `npm install`:

```bash
npm install kmipkit
# Optional crypto-agility policies:
npm install kmipkit-agility
```

## First request

```ts
import {
  BlockCipherMode,
  Client,
  cryptographicParameters,
  CryptographicUsageMask,
} from 'kmipkit';

const client = await Client.connect({
  host: 'kms.example.com',
  caFile: 'ca.pem',
  certificateFile: 'client.pem',
  keyFile: 'client.key',
});

try {
  const { uniqueIdentifier: key } = await client.createAesKey(256, {
    name: 'payments',
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });

  await client.activate(key); // newly created keys start Pre-Active

  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96,
    tagLength: 16,
    randomIv: true,
  });

  const encrypted = await client.encrypt(key, Buffer.from('sensitive payload'), {
    cryptographicParameters: gcm,
  });
  console.log('encrypted bytes:', encrypted.data?.length);
} finally {
  await client.close();
}
```

## Try it locally without a KMIP server

From a clone of the repository:

```bash
# Terminal 1
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs

# Terminal 2
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
node bindings/node/examples/quickstart.ts
```

**Next:** [Node.js Usage Guide](guide.md) · [Runnable examples](../../../bindings/node/examples/README.md)
