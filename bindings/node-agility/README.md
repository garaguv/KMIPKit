# kmipkit-agility for Node.js

[Crypto-agility](https://github.com/garaguv/KMIPKit/blob/main/docs/agility.md)
in Node.js and TypeScript: policies kept outside the program, applied to every
request a client sends, keys made as their recipes say, rotated, migrated and
listed, and policies kept up to date from a folder, a KMS or a
[central server](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/central-server.md).

```ts
import { Client } from 'kmipkit';
import { Guard, Mode, Policy } from 'kmipkit-agility';

const guard = new Guard(Policy.fromFile('payments.yaml'), Mode.ENFORCE);
const client = await Client.connect({ host: 'kms.example.com', requestHook: guard.hook });
const key = await guard.createKey(client, 'payments-dek', 'orders-2026');
```

It is a package of its own, next to the core's
([`kmipkit`](https://github.com/garaguv/KMIPKit/blob/main/bindings/node/README.md)),
which a program that does not use crypto-agility does not need:

```bash
npm install kmipkit kmipkit-agility
```

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([`crates/kmipkit-agility-ffi`](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility-ffi/README.md)),
which the package carries for the same systems as `kmipkit`. The addon that
reaches it is that of `kmipkit`, so both packages must be of the same minor
version: npm says so if they are not.

The guide:
[Crypto-agility in Node.js](https://github.com/garaguv/KMIPKit/blob/main/docs/node/agility.md).

## Examples

In [`examples/`](https://github.com/garaguv/KMIPKit/tree/main/bindings/node-agility/examples),
which Node.js runs as they are:

| Example | What it shows |
|---|---|
| `policy.ts` | A policy, and keys by recipe. |
| `policy-rollout.ts` | A stricter policy tried in warn mode, then enforced. |
| `policy-signed.ts` | Only signed policies, and no older version. |
| `policy-tag.ts` | Which policies a key was made under. |
| `policy-async.ts` | One guard for an asynchronous pool. |
| `store.ts` | A store of a folder, changed while the program runs. |
| `policy-from-kmip.ts` | A policy kept on the KMS, and replaced. |
| `central.ts` | A central server, and a program that listens to it. |
| `policy-targeting.ts` | Which policies each program is given. |
| `policy-deprecate.ts` | A policy deprecated, and restored. |
| `policy-check.ts` | Whether the KMSs can make the keys of a policy. |
| `policy-rotate.ts` | A key by its name, its rotation and the inventory. |
| `policy-migrate.ts` | A key of another length, its data encrypted again, and two signatures. |
| `certificate-expiry.ts` | The certificates that expire soon, and their renewal. |
| `kms-cbom.ts` | The keys and the certificates of the KMS in a CBOM, without policies. |

## Developing

In a clone of the repository, with `kmipkit` built first:

```bash
cd bindings/node && npm ci --ignore-scripts && npm run build:addon && npm run build
cd ../node-agility && npm ci --ignore-scripts
npm test                               # builds the libraries and the test server with cargo if needed
npm run check && npm run lint
```

The environment variables `KMIPKIT_LIBRARY` and `KMIPKIT_AGILITY_LIBRARY` name
the files of the two C libraries, to use some of your own. The tests run the
package and the examples against the test server of the repository. Changes:
[CHANGELOG.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/node-agility/CHANGELOG.md).

## License

Apache-2.0, as the rest of KMIPKit.
