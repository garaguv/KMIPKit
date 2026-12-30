# Upgrading from 1.4.0 to 1.5.0

What a program written for 1.4.0 has to change. 1.5.0 is the one MINOR version that
goes further than [a MINOR may](releases.md#where-a-minor-may-be-stricter): it makes the eight languages do the same
([why](decisions/0084-one-way-in-the-eight-languages.md)). This page has what most
programs meet. **The whole list is in the changelog of each package**, under *Changed*,
first word *Breaking*, with what to write now; each language below links to its own.

What 1.x stored is still read: envelopes, sealed files and columns, journals of a
transfer, signed policies.

1. Update every package of KMIPKit together, crypto-agility too: the C library has ABI 2,
   and what was made for ABI 1 refuses it.
2. Compile, or run the type checker (`mypy`, `tsc`). It finds most of what is below.
3. Look for what the compiler does not find: the next table.

## What compiles and does another thing

| What | In 1.4.0 | In 1.5.0 | What to do |
|---|---|---|---|
| The port over HTTPS of the command line, the probe, the PKCS#11 module, the Terraform provider, the image for Kubernetes, Spring Boot and ASP.NET Core, if it is not said | 9998 | 5696, as KMIP's *Profiles* say | For Eviden KMS (formerly Cosmian KMS), write 9998. |
| An HTTPS path, with nothing that asks for HTTPS (not Rust) | Ignored: TTLV over TLS | HTTPS | Take the path out if you want TLS. |
| A list of one version (not Rust) | Spoken without asking | The server is asked | Set `version`, and not `versions`. |
| A port of 0 in Java, C#, C++, Python and Node.js; a time limit of 0 in Python and Node.js | Not given: the default | Refused; a wait for a pool of 0 is no wait | Leave it out, also in the connection given to the probe. |
| A TLS 1.3 suite that this OpenSSL does not have, misspelt or not in its FIPS provider, beside one that it has | Passed over without a word | Refused by its name, before connecting | Correct it, or take it out of the list. |
| A batch, after it was sent | Python, Go and Node.js sent it again; C, Java and C# left it empty, to be filled again | An error | Make another. |
| A batch of an asynchronous pool, sent through another pool of the same version of KMIP | Sent | An error, and nothing is sent | Make it with the pool that sends it, or with a client taken from it. |
| A request that the version of KMIP does not have, in a batch (not Rust) | An error when the batch is sent | An error when it is added | Look at the error of adding it. In Go a `batch.Add(...)` alone still compiles, and loses it. |
| The number of a request in a batch, in place of its receipt, in C and Go: `results.Err(0)` | The result in that place | An error | Keep what adding the request gave. |
| `Transfer` with no list in `Only`, in Go | Moved every object | Moves nothing | Set `Everything: true` to move all. |
| Closing a pool in C and Go | The clients it lent could go on | They are closed too | Close it when their work is done. |
| A call that is stopped, in Go | `err == context.Canceled` | An `*Error` of kind `StatusCancelled` | `errors.Is(err, context.Canceled)`, which was right before too. |
| A call that is stopped, in C++ | A `TimeoutError` | A `CancelledError`, which is not one | Catch `CancelledError`. |
| `Client::over(transport)` and `AsyncPool::over(transport)` in C++, with no version | Spoke 2.1 | The other end is asked, by a *Discover Versions* | `over(transport, Version::V2_1)`. |
| The handler of *Message Extensions* with its old name, in Python and in Node.js with JavaScript | Called | Never called, with no error | Rename it: `on_message_extensions`, `onMessageExtensions`. It takes and gives a list. |
| `id.equals("...")`, and `contains` in a collection of texts, with an identifier of crypto-agility, `envelope.key()` or `privateKeyId()`, in Java | Compared the texts | Always false | Use `id.text()`. |
| `printf("%s", ...)` of an identifier in C: `kmip_envelope_key`, `kmip_signing_key_private_key`, the results of crypto-agility | The text | Undefined: only a warning | Write `->text`, or `key.unique_identifier.text`. |
| `kmip_envelope_new("key", ...)`, `kmip_retire` and others that took a text, in C before GCC 14 | The text | Undefined: only a warning | Build once with `-Werror=incompatible-pointer-types`. |

## Rust

| In 1.4.0 | In 1.5.0 |
|---|---|
| `builder.pool(8)` | `builder.pool(8)?` |
| `builder.pool_async(8)` | `builder.pool_async(8).await?`, which opens the first connection |
| `let batch = client.batch()` | `let mut batch = client.batch()`, to send it |
| `create_key_pair(..).name("signing")` | `create_key_pair(..).name("signing", "verifying")` |
| `envelope.key()`, a `&str` | `envelope.key().to_string()` |
| `match` on `transport::Error::Configuration` | `transport::Error::Setting` too, for the settings of TLS |
| `Event::Cancelled { operation, duration }` | `Event::Cancelled { operation, duration, sent }`, or `..` |

Changelogs: [`kmipkit`](../crates/kmipkit/CHANGELOG.md),
[crypto-agility](../crates/kmipkit-agility/CHANGELOG.md).

## C

| In 1.4.0 | In 1.5.0 |
|---|---|
| `libkmipkit_c.so.1` | `libkmipkit_c.so.2`: compile again |
| `kmip_retire(client, id, ...)`, and the envelope, JWS, signing and BYOK functions | `kmip_retire(client, &(kmip_id){.text = id}, ...)`, or `&created.unique_identifier` |
| `kmip_create_from_poll(&polled, &created, &error)` | `kmip_create_from_poll(&polled, kmip_client_version(client), &created, &error)` |
| `on_message_extension` of `kmip_handler` | `on_message_extensions` |
| `char *key; kmip_agility_key(client, guard, name, &key, ...)` | `kmip_agility_step key = KMIP_AGILITY_STEP_INIT;` and `&key`; the identifier is `key.unique_identifier` |

Changelogs: [`kmipkit_c`](../crates/kmipkit-ffi/CHANGELOG.md),
[crypto-agility](../crates/kmipkit-agility-ffi/CHANGELOG.md).

## Java

| In 1.4.0 | In 1.5.0 |
|---|---|
| A class compiled with 1.4.0 | Compile it again |
| `createKeyPair(..).name("signing")` | `createKeyPair(..).name("signing", "verifying")` |
| `CreateResponse.fromPoll(polled)` | `CreateResponse.fromPoll(polled, client.version())` |
| `Cosmian.TAG_CERTIFICATE_ATTRIBUTES`, `CosmianCertificateAttributes` | `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`, `Cosmian.CertificateAttributes` |
| `String key = envelope.key()`, `String key = guard.key(client, name)` | `Id key = ...`, and `key.text()` for the text |
| `values.expectedTag() == 0`, and the other tags and types of `ErrorValues` | `values.expectedTag() == null`; `int tag = values.tag()` still compiles, and fails if there is none |

Changelogs: [`kmipkit`](../bindings/java/CHANGELOG.md),
[crypto-agility](../bindings/java-agility/CHANGELOG.md),
[Spring Boot](../bindings/java-spring-boot/CHANGELOG.md).

## C#

| In 1.4.0 | In 1.5.0 |
|---|---|
| An assembly compiled with 1.4.0 | Compile it again |
| `CreateKeyPair(..).WithName("signing")` | `CreateKeyPair(..).WithName("signing", "verifying")` |
| `CreateResponse.FromPoll(polled)` | `CreateResponse.FromPoll(polled, client.Version)` |
| `ushort port = options.Port` | `ushort port = options.Port ?? 5696` |
| `Cosmian.TagCertificateAttributes`, `CosmianCertificateAttributes` | `Cosmian.Tag.CertificateAttributes`, `Cosmian.CertificateAttributes` |
| `string key = envelope.Key`, `string key = guard.Key(client, name)` | `Id key = ...`, and `key.Text` for the text |
| `values.ExpectedTag == 0`, and the other tags and types of `ErrorValues` | `values.ExpectedTag is null` |

Changelogs: [`KmipKit`](../bindings/csharp/CHANGELOG.md),
[crypto-agility](../bindings/csharp-agility/CHANGELOG.md),
[ASP.NET Core](../bindings/csharp-aspnetcore/CHANGELOG.md).

## C++

| In 1.4.0 | In 1.5.0 |
|---|---|
| `client.retire(id)` | `client.retire(id, Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation))` |
| `create_key_pair(..).name("signing")` | `create_key_pair(..).name("signing", "verifying")` |
| `CreateResponse::from_poll(polled)` | `CreateResponse::from_poll(polled, client.version())` |
| `options.port`, `options.ca_pem.empty()` | `options.port.value_or(5696)`, `!options.ca_pem` |
| `options.port = 5696`, with Visual C++ and `/W4` | `options.port = std::uint16_t{5696}`: the port is a `std::optional` now, and the compiler warns of the `int` |
| `catch` of `LibraryError`, or of `ServerError`, before the others | After them: it is the class of all of them, and `ServerError` of `PendingError` |
| `std::string key = guard.key(client, name)` | `Id key = ...`, and `key.text` for the text |

Changelogs: [`kmipkit`](../bindings/cpp/CHANGELOG.md),
[crypto-agility](../bindings/cpp-agility/CHANGELOG.md).

## Python

| In 1.4.0 | In 1.5.0 |
|---|---|
| `Batch()`, `Batch(error_continuation=...)` | `client.batch()`, `Batch(client, error_continuation=...)` |
| `client.destroy(None)`, in a batch | `client.destroy(Id.placeholder())` |
| `create_key_pair(..., name="signing")` | `create_key_pair(..., name=("signing", "verifying"))` |
| `CreateResponse.from_poll(polled)` | `CreateResponse.from_poll(polled, client.version)` |
| `Guard(policy)`, `store.guard()` | `Guard(policy, Mode.ENFORCE)`, `store.guard(Mode.ENFORCE)` |
| `central.status()["policies"]` | `CentralStatus.of(central.status()).policies` |

Changelogs: [`kmipkit`](../bindings/python/CHANGELOG.md),
[crypto-agility](../bindings/python-agility/CHANGELOG.md).

## Go

| In 1.4.0 | In 1.5.0 |
|---|---|
| `batch := kmipkit.NewBatch()` | `batch := client.NewBatch()` |
| `receipt := batch.Add(request, &response)` | `receipt, err := batch.Add(request, &response)` |
| `kmipkit.WithName("signing")` for a pair | `kmipkit.WithKeyPairName("signing", "verifying")` |
| `kmipkit.NewEnvelope("key")`, and those of JWS, signing and BYOK | `kmipkit.NewEnvelope(kmipkit.TextID("key"))` |
| `CryptographicLength: 256` in a `KeyBlock` | `CryptographicLength: &bits`, an `*int32` |
| `polled.Into(&created)` | `polled.Into(&created, client.Version())` |
| `kmipkit.CosmianTagCertificateAttributes` | `cosmian.TagCertificateAttributes`, of the package `kmipkit/cosmian` |
| `TransferOptions{Only: list, OnlyThese: true}` | `TransferOptions{Only: list}`; `Everything: true` moves all |
| `key, err := guard.Key(ctx, client, name)`, a `string` | The same, an `ID`: `key.Text` for the text, `key.IsZero()` for none |

Changelogs: [`kmipkit`](../bindings/go/CHANGELOG.md),
[crypto-agility](../bindings/go-agility/CHANGELOG.md).

## Node.js

| In 1.4.0 | In 1.5.0 |
|---|---|
| `new Batch(options)` | `client.batch(options)`, or `asyncPool.batch(options)` |
| `client.destroy(null)`, in a batch | `client.destroy(Id.placeholder())` |
| `createKeyPair(..., { name: 'signing' })` | `createKeyPair(..., { name: ['signing', 'verifying'] })` |
| `CreateResponse.fromPoll(polled)` | `CreateResponse.fromPoll(polled, client.version)` |
| `new Guard(policy)`, `store.guard()` | `new Guard(policy, Mode.ENFORCE)`, `store.guard(Mode.ENFORCE)` |
| `(await central.status()).policies` | `CentralStatus.of(await central.status()).policies` |

Changelogs: [`kmipkit`](../bindings/node/CHANGELOG.md),
[crypto-agility](../bindings/node-agility/CHANGELOG.md).

## The programs

Only the port over HTTPS, at the top of this page, changes for most of them. The health
checks of Spring Boot and ASP.NET Core, and the *Ready* of Kubernetes, now need a
credential that the KMS takes: one that was up with a wrong password is not any more.

Changelogs: [command line](../crates/kmipkit-cli/CHANGELOG.md),
[probe](../crates/kmipkit-probe/CHANGELOG.md),
[PKCS#11 module](../crates/kmipkit-pkcs11/CHANGELOG.md),
[Kubernetes](../crates/kmipkit-kubernetes/CHANGELOG.md),
[Terraform](../bindings/go-terraform/CHANGELOG.md).
