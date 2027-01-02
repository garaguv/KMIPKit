# Connecting

Part of the [Node.js guide](../node.md).

Everything about a connection is said once, in an object of the type
`Options`. `Client.connect(options)` opens the connection, does the TLS
handshake and agrees on a KMIP version with the server, or rejects.
[`examples/connect.ts`](../../bindings/node/examples/connect.ts) does each
step and asks the server what it offers: it is the first thing to run
against a new server.

```ts
import { Client, type Options, Profile } from 'kmipkit';

const settings: Options = {
  host: 'kms.example.com', // the only setting required
  caFile: 'ca.pem', // whom to trust: the authority that signed the server's certificate
  certificateFile: 'client.pem', // who this client is
  keyFile: 'client.key',
  // Only for a product the library has a profile for: what that server needs
  // where it reads only some of the forms KMIP allows.
  profile: Profile.find('Cosmian KMS', '5.30.0'),
};
const client = await Client.connect(settings);
try {
  console.log(client.version); // the KMIP version agreed, a number: 0x0201 is 2.1
} finally {
  await client.close();
}
```

Every setting, with its default, is in [settings.md](settings.md). An option
that does not exist is a `TypeError`, not ignored. The TLS is OpenSSL's,
inside the native library: `node:tls`, `NODE_EXTRA_CA_CERTS`,
`NODE_TLS_REJECT_UNAUTHORIZED` and the certificates that Node.js carries
play no part.

| To | Read |
|---|---|
| Trust the server's certificate | [The server's certificate](#the-servers-certificate) |
| Present a client certificate | [Client certificates: mutual TLS](#client-certificates-mutual-tls) |
| Restrict TLS versions and suites | [TLS versions and cipher suites](#tls-versions-and-cipher-suites) |
| Use HTTPS, JSON or XML | [HTTPS, JSON and XML](#https-json-and-xml) |
| Talk to a server that reads only some forms | [A server that is not strict: its profile](#a-server-that-is-not-strict-its-profile) |
| Send a user name and password | [Credentials](#user-names-passwords-and-other-credentials) |
| Choose the KMIP version | [The KMIP version](#the-kmip-version) |
| Know what the server supports | [What the server supports](#what-the-server-supports) |
| Bound the waits; survive a lost connection | [Timeouts, retries and reconnection](#timeouts-retries-and-reconnection) |
| Carry KMIP over something else | [Custom transports](#custom-transports) |

## The server's certificate

The client verifies the server's certificate against the authorities it is
given, and that the certificate is for the host:

| Option | Meaning |
|---|---|
| `caFile` | A PEM file with the certificates of the authorities to trust |
| `caPem` | The same, in memory (a `Buffer` of PEM) |
| neither | The authorities of the system, as OpenSSL finds them (`SSL_CERT_FILE`, `SSL_CERT_DIR`, its default directory) |
| `serverName` | The name the certificate must have, when it is not `host`: connecting by IP address, or through a tunnel |
| `insecureSkipVerification: true` | No verification at all. Only for a test with throwaway certificates. |

With a server whose certificate is of a private authority, the handshake
fails with a `TlsError` without `caFile`
([what that looks like](troubleshooting.md#the-servers-certificate-is-not-trusted)).

```ts
import { Client } from 'kmipkit';

// Connected by address, the certificate is checked against the name.
const byAddress = await Client.connect({
  ...options,
  host: '192.0.2.10',
  serverName: 'kms.example.com',
});
await byAddress.close();
```

## Client certificates: mutual TLS

A KMIP server knows the user by the certificate the client presents: the
profiles of KMIP 2.0 and 2.1 require it, and those of 3.0 recommend it. Give
it in one of three ways:

| Options | Format |
|---|---|
| `certificateFile` and `keyFile` | PEM files: the certificate (followed by its chain, if the server needs it) and its private key |
| `certificatePem` and `keyPem` | The same, in memory |
| `pkcs12` and `pkcs12Password` | The bytes of a PKCS #12 archive (`.p12`, `.pfx`) with both, and its password |

```ts
import { readFile } from 'node:fs/promises';

import { Client, type Options } from 'kmipkit';

const archive = await readFile('client.p12'); // or from a secret store
const settings: Options = {
  host: 'kms.example.com',
  caFile: 'ca.pem',
  pkcs12: archive,
  pkcs12Password: process.env['KMIP_P12_PASSWORD'],
};
const client = await Client.connect(settings);
archive.fill(0); // the library keeps none of it
await client.close();
```

A private key in PEM encrypted with a passphrase (`BEGIN ENCRYPTED PRIVATE
KEY`) needs it in `keyPassphrase`. Without it the connection fails with a
`ConfigurationError` whose hint names the option: nothing asks for a
passphrase on the terminal. The formats that work are in
[troubleshooting](troubleshooting.md#the-certificate-or-key-cannot-be-read).

The copies of `keyPem` and `pkcs12` that cross to the library are erased. A
password is a string, which JavaScript cannot erase
([secrets](safety.md#secrets)).

### When the files are read

Once, when the client opens its first connection. The connections it opens
later, and the others of a pool, use what was read. A certificate renewed on
disk is used by the clients and pools connected after
([performance](../performance.md#connections)).
With [`crlFile`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

| Option | Default | Meaning |
|---|---|---|
| `minimumTlsVersion` | TLS 1.2 | `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3`. KMIP allows nothing older than 1.2. |
| `maximumTlsVersion` | the newest OpenSSL has | The newest offered, to see whether a server accepts TLS 1.2. Older than the minimum is a `ConfigurationError`. |
| `cipherList` | OpenSSL's | The TLS 1.2 suites, in OpenSSL's syntax (`'ECDHE-ECDSA-AES256-GCM-SHA384'`) |
| `cipherSuites` | OpenSSL's | The TLS 1.3 suites (`'TLS_AES_256_GCM_SHA384'`) |
| `groups` | OpenSSL's | The key exchange groups to offer, the first preferred, separated by colons |

A list OpenSSL does not accept is a `ConfigurationError` when connecting.

### Key exchange groups and post-quantum TLS

A hybrid group such as `X25519MLKEM768` mixes a classical curve with ML-KEM:
a connection recorded today stays safe even if a quantum computer can later
break the curve. OpenSSL 3.5 and later offer it by default. To require it,
and to see what was agreed:

```ts
import { Client, TlsVersion } from 'kmipkit';

const hybrid = await Client.connect({
  ...options,
  groups: 'X25519MLKEM768:SecP256r1MLKEM768',
  minimumTlsVersion: TlsVersion.TLS_1_3, // TLS 1.2 can agree without any group
});
console.log((await hybrid.tlsDetails())?.group); // 'X25519MLKEM768'
await hybrid.close();
```

`client.tlsDetails()` gives a `TlsDetails` with `version`, `cipherSuite` and
`group`, or `null` when no connection is open. The names of the groups are those of the IANA
registry of TLS Supported Groups; a group without a name is its number
(`'0x11ee'`), and `group` is `null` when TLS 1.2 used none. A name this
OpenSSL does not have is a `ConfigurationError`: a hybrid group needs OpenSSL
3.5 or later, on both sides. Over HTTPS, the details are those of the last
connection opened.
With a connection for each request, they are those of the last one
closed after its request.

An `AsyncPool` has it too (`pool.tlsDetails()`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made.

### Signature algorithms

`signatureAlgorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```ts
options.signatureAlgorithms = 'ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256';
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `ConfigurationError` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crlFile` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```ts
options.crlFile = 'ca.crl';
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`TlsError`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `insecureSkipVerification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`crlPem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `crlFile`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `disableTlsSessionReuse` makes a whole handshake for every connection:

```ts
options.disableTlsSessionReuse = true;
```

From 1.6.0 on.

### Check the settings before connecting

`checkTls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration. The host may be left out, from 1.6.0 on:

```ts
import { checkTls, ConfigurationError } from 'kmipkit';

try {
  await checkTls(options);
} catch (error) {
  // key_file: KMIPKit: a setting cannot be used: cannot read the file ...
  if (error instanceof ConfigurationError) console.error(error.values?.setting, error.message);
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

By default the messages are TTLV, straight over TLS. A server may take KMIP
in HTTPS requests too, perhaps on another port, and in JSON or XML:

| Option | Default | Meaning |
|---|---|---|
| `https` | `false` | Send each message in an HTTPS POST request |
| `httpsPath` | `/kmip` | The path of those requests. It turns `https` on by itself |
| `encoding` | `Encoding.TTLV` | `Encoding.JSON` or `Encoding.XML` |

The port is 5696 if it is not said, as over TLS; Eviden KMS (formerly Cosmian KMS) has HTTPS on
9998, as here:

```ts
import { Client, Encoding } from 'kmipkit';

const client = await Client.connect({
  ...options,
  port: 9998,
  https: true,
  encoding: Encoding.JSON,
});
await client.close();
```

TTLV is the encoding every KMIP server must have; the others are optional,
and a server may take them only over HTTPS. TTLV sent to an HTTPS port, or
the reverse, fails in ways that do not say so at once
([troubleshooting](troubleshooting.md#nothing-answers-or-the-connection-is-closed)).

## A server that is not strict: its profile

By default the client writes and reads what KMIP says. Where KMIP allows two
forms, or a server does not follow it, a setting chooses
([settings](settings.md#server-compatibility)). What a server the library
knows needs is its **profile**: a product at a version, given as
`options.profile`.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

A program that talks to several servers gives each client its own options,
and the code that uses them is the same:

<!-- node-example: bindings/node/tests/guide.ts#two-servers -->
```ts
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
```

<!-- node-output: guide#two-servers -->
```text
a server that follows KMIP: a key made and destroyed, in KMIP 2.1
Cosmian KMS 5.30.0: a key made and destroyed, in KMIP 3.0
```

Four levels decide what a message uses, the most specific first: the
[`call`](settings.md#call) (or the [`Batch`](batches.md)), the options, the
profile, the standard.
[`examples/profiles.ts`](../../bindings/node/examples/profiles.ts) is a whole
program with two servers, a profile, and one request with a setting of its
own.

`Profile.find` knows only the versions a profile was prepared for: another is
an `InvalidArgument`, whose message names the ones it knows. A version that
is not there may need nothing, or something else: do not take the nearest
without trying it. Which profiles exist, what each sets and why:
[profiles.md](../profiles.md). `profile.entries()` gives the same in the
program, with the reason of each setting.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

### Detecting a server's profile

`client.detectProfile()` sends one *Query* and gives a `DetectedProfile`:
what the server says it is, and the profile there is for it. **It only
suggests**: no setting changes, and no connection asks this by itself.

```ts
import { Client, type Options } from 'kmipkit';

async function withItsProfile(settings: Options): Promise<Client> {
  const client = await Client.connect(settings);
  const detected = await client.detectProfile();
  console.log(String(detected)); // the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
  if (detected.profile === null) return client; // as KMIP says
  await client.close();
  return await Client.connect({ ...settings, profile: detected.profile });
}
```

| `DetectedProfile` | |
|---|---|
| `vendorIdentification`, `serverName`, `productName`, `serverVersion` | What the server wrote; `null` for what it did not say |
| `version` | The *Server Version*, when it is `major.minor.patch`; `null` otherwise |
| `product` | The product a profile recognises in the answer, or `null` |
| `profiles`, `profile` | The profiles for that product at that version, loaded ones first; `profile` is the first, or `null` |
| `nearest` | When there is none for that version, the profile of the nearest **older** one, or `null`. Not a profile for this server: only the program can decide to try it. |
| `toString()` | All of it in one sentence |

`asyncPool.detectProfile()` does the same. With an answer to *Query* that the
program already has, `Profile.identify(answer)` gives it without asking.
How a profile recognises its product is `profile.identifies`, a
`ProfileIdentity`, whose `versionFrom` is a member of `VersionFrom`.

### Loading a profile from a file

A server the library has no profile for gets one as a file, in the format of
the built-in ones ([format](../profiles/format.md)):

```ts
import { Client, Profile } from 'kmipkit';

const profile = Profile.fromFile('acme-kms.yaml', '2.4.1');
const acme = await Client.connect({ ...options, profile });
await acme.close();
```

| `Profile` | |
|---|---|
| `fromFile(path, version)`, `fromText(text, version)` | Load a profile, and give it at that version |
| `load(path)`, `loadText(text)` | Load it, every version: `Profile.find` names it after |
| `validate(text)` | Check the text as loading would, without loading it |
| `all()` | Every profile, the built-in ones first |
| `builtIn`, `source` | Whether it is built into the library, and where what it sets was measured |

- **The file is checked strictly**: it may come from anyone. A refusal is an
  `InvalidArgument` that names the file, the line, the column and the key.
- **A loaded profile stays** for as long as the program runs, and never
  replaces one the library has: the same product and version is refused
  unless it says exactly the same, or the one there is built in and sets
  nothing (from 1.6.1 on). At most 256 files are loaded.
- **It sets only [server compatibility](settings.md#server-compatibility)**:
  never TLS, credentials, the host or the port.
- These functions read the file on the thread of JavaScript, like
  `readFileSync`: call them when the program starts.

## User names, passwords and other credentials

`username` and `password` make a *Username and Password* credential, sent in
the header of every request, besides the client certificate. A trace or a
preview shows `(hidden)` in the place of the password. Any other credential
is a *Credential* structure, given in `credentials` (from 1.4.0 on):

```ts
import { AsyncPool, CredentialType, Item, Tag } from 'kmipkit';

const device = Item.structure(
  Tag.CREDENTIAL,
  Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
  Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, 'SN-0042')),
);
const pool = await AsyncPool.connect({ host: 'kms.example.com', credentials: [device] }, 4);
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure. A credential the program
gets later, such as the ticket of a *Login*, is added to a client:

```ts
import { CredentialType, Item, Tag } from 'kmipkit';

const { ticket } = await client.login();
const session = Item.structure(
  Tag.CREDENTIAL,
  Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
  Item.structure(Tag.CREDENTIAL_VALUE, ticket!),
);
await client.addCredential(session); // sent with every request from now on
const wasThere = await client.removeCredential(session);
```

`removeCredential` removes every credential equal to the one given. A
program does this with the ticket of a *[Login](operations/login.md)*. An
`AsyncPool` has both methods too, for all its requests. With a
`Pool`, a credential is added to each client it lends, where it lasts until the
client is given back.

## The KMIP version

| `versions` | The client |
|---|---|
| not given | Asks the server (*Discover Versions*) and speaks the first of its list that the client has too |
| several (`[Version.V2_1, Version.V2_0]`) | Agrees on the first of the server's list that is one of those |
| one (`[Version.V2_1]`) | Speaks that one without asking: for a server that does not answer *Discover Versions* |

`client.version` is the version agreed, a number (`Version.V2_1` is `0x0201`);
`versionName(client.version)` is `'2.1'`. Every request is checked against
that version before it is sent: what it does not have is an `InvalidRequest`
whose `isNotInVersion` is true ([versioning](../versioning.md)). A server
that speaks none of them rejects with `NoCommonVersion`.

## What the server supports

```ts
import { QueryFunction, Tag, valueName } from 'kmipkit';

const answer = await client.query({
  queryFunctions: [QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS],
});
for (const operation of answer.operations ?? []) {
  console.log(valueName(Tag.OPERATION, operation));
}
```

What a server says it supports and what it does are not always the same: the
[verification battery](../../verifications/runners/node/README.md) tries everything
and writes what it found.

## Timeouts, retries and reconnection

| Option | Default | Meaning |
|---|---|---|
| `timeoutMs` | 30 000 | How long to wait for each read and write; also for the connection to open when `connectTimeoutMs` is not given. Negative: forever. |
| `connectTimeoutMs` | `timeoutMs` | How long to wait for the connection to open |
| `exchangeTimeoutMs` | 120 000 | The longest a whole exchange may take, against a server that answers a few bytes at a time. Negative: no bound beyond `timeoutMs`. |
| `retry` | one more try of what only reads | When to send a request again after the connection failed |
| `connectRetry` | one attempt | How to try again to open the first connection: for a server that is starting ([more](../connections.md#connecting-to-a-server-that-is-not-ready)) |
| `connection` | `Connection.PERSISTENT` | One connection kept open, or one for each request (`Connection.PER_REQUEST`) |

A connection that the server closed, or that failed, is opened again by the
next request, speaking the version agreed the first time. A request that may
have reached the server is sent again only if it only reads, unless
`retry.also` names its operation:

```ts
import { Client, Operation } from 'kmipkit';

const client = await Client.connect({
  ...options,
  timeoutMs: 10_000,
  connectTimeoutMs: 2_000,
  retry: { attempts: 3, delayMs: 100, also: [Operation.ENCRYPT, Operation.DECRYPT] },
});
await client.close();
```

Do not name in `also` an operation that the program sends in parts: a part sent
twice gives another result.

`retry: { attempts: 0 }` never sends anything twice. How the waits add up is
the same in every language: [connections.md](../connections.md). A call of an
`AsyncPool` takes an `AbortSignal` too
([cancelling a request](concurrency.md#cancelling-a-request)).

## Closing

`await client.close()` waits for the calls in progress and closes the
connection; closing again does nothing, and a later call is a `StateError`.
`Client` has `Symbol.asyncDispose`, so with TypeScript, or with Node.js 24
and later, the block can be shorter:

```ts
import { Client } from 'kmipkit';

{
  await using client = await Client.connect(options);
  await client.query();
} // closed here, whatever happened
```

A client nobody closed is closed when it is collected, which may be never
([safety](safety.md#closing)). An open client does not keep the process
running; a call in progress does.

## Custom transports

`Client.over(transport, version)` gives a client that hands each message to
an object of the program, to carry KMIP over something the library does not
have (a tunnel, a message queue, a test double):

```ts
import { Client, type Transport, Version } from 'kmipkit';

class Tunnel implements Transport {
  readonly #send: (message: Buffer) => Promise<Buffer>;

  constructor(send: (message: Buffer) => Promise<Buffer>) {
    this.#send = send;
  }

  async exchange(request: Buffer): Promise<Buffer> {
    const answer = await this.#send(request); // the whole message, in TTLV
    request.fill(0); // it may carry a key
    return answer;
  }

  close(): void {} // optional: called once
}

const overTunnel = await Client.over(new Tunnel(async (message) => message), Version.V2_1);
await overTunnel.close();
```

- `exchange` gives the response message or a promise of it. What it throws
  fails that request as a `ConnectionFailure` with the text of the error.
- `exchange` also receives an `AbortSignal`, its second argument, of use in an
  `AsyncPool` ([there](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own)):
  a client waits for each exchange until it ends.
- `version` is the KMIP version to speak; without it, the server is asked
  with a first exchange.
- Nothing is sent twice and nothing is opened again. Once an exchange
  fails, the transport is closed and every later call is a
  `ConnectionFailure`: a late answer must not be read as the answer to the
  next request. Make a new client then.
- A transport that finds, before it writes anything, that it cannot send (a
  message too large for the tunnel, a tunnel that is not up yet) says so with
  `throw new ConfigurationError(why)`. The call fails with one too, whose
  `nothingWasSent` is true. The transport is not closed: the next call uses it.
  From 1.5.0 on.
- Whatever else `exchange` throws is a `ConnectionFailure` in the call, and the
  transport is closed. An error of the library of another kind that a connection
  fails with is that of the call too, from 1.6.0 on: `TimeoutFailure`,
  `TlsError` (the handshake failed, so that nothing was sent), `HttpError` and
  `InvalidResponse`. An error with the code `ETIMEDOUT`, and that of
  `AbortSignal.timeout`, is a `TimeoutFailure`.
- `exchange` cannot use the client that called it: a `StateError`.
- `request` is the whole message, key material included: the transport owns
  it, and can erase it.

A transport may have more than `exchange` and `close`. From 1.4.0 on.

| Member | What it says | Without it |
|---|---|---|
| `encoding` | `Encoding.JSON` or `Encoding.XML`: `exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `tlsDetails` | A `TlsDetails`: what TLS agreed on for the connection the transport opened, for `client.tlsDetails()`. Read each time that is. | Null |
| `limitNextExchange(timeoutMs)` | Called before `exchange` for a call of a client with `exchangeTimeoutMs`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `exchange`, and returns true, or a promise of it. A pool keeps the time itself, and only tells it. | Such a call is a `ConfigurationError`, nothing sent |
| `receive()` and `reply(response)` | The next request of the server (null: it closed the connection) and the response to it, or promises of them, for [`client.serve`](server-requests.md). | `serve` is a `ConfigurationError`, nothing sent |
| `maxMessageSize` and `maxDepth` | The largest request `receive` may give, and its deepest nesting. A larger one ends `serve`. Read once, by `over`. From 1.5.0 on. | 16 MiB and 64 levels |
| `maxMessageItems` | The most items of such a request, counting each structure and each field. Read once, by `over`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `messageLength(header)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

`AsyncPool.over(transport, version)` is the same for a pool, whose requests
then go one after the other.
