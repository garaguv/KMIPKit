# Upgrading from 1.6 to 2.0.0

2.0.0 takes away what there was twice, and changes the defaults that somebody careful had to change by hand. **It is not
released yet**: until then this page grows, and the interface of `main` changes with it.

What 1.x stored is still read, for ever: envelopes, sealed files and columns, the sealed keys of blind indexes, signed
policies, and the journals. Update every package of KMIPKit that a program uses together, crypto-agility too: the C library
has another [binary interface](releases.md#the-abi-of-the-c-library), number 3.

## Before anything else: the certificate of the server

The name of the server is looked for only in the *Subject Alternative Name* of its certificate, as RFC 9525 says. A program
whose KMS has an old certificate, with its name only in the *Common Name*, stops connecting when it is updated, with an error
that says so. Look at yours first:

```console
openssl s_client -connect HOST:5696 </dev/null | openssl x509 -noout -ext subjectAltName
```

If there is no name there, ask for another certificate. Until there is one, `allow_common_name` takes it, in every language
and program ([its names](tls-recipes.md#the-name-of-the-server)). `require_subject_alt_name` is gone: it is what is always
done. Take it out: it is an error where a name that is not known is one, and nothing looks at it in Spring Boot, in ASP.NET
Core, in Kubernetes nor in a variable of the command line. A listener that is told the names of its servers follows the same rule, and so does a
central server that is told those of its clients (`server_names`, `--client-name`).

## The version of the language

The oldest are Java 25, .NET 10, Python 3.11 and Go 1.26: those before have no security fixes from who makes them. Node.js, Rust and
C++ are as they were. 1.6 goes on working with the older ones. In .NET, `IsEncryptedWithKmip` needs EF Core 10.

## What no compiler says

The program compiles, and does another thing. Look at these first.

| What | In 2.0.0 | What to do |
|---|---|---|
| `require_subject_alt_name` written by its place, and not by its name, in C or C++: `kmip_options` or `ClientOptions` with a list of values | `allow_common_name` is in that place, and **says the contrary**: a `true` that asked for the strict check compiles, and now takes a certificate by its *Common Name* | Put `false` there, or take it out and write the fields by their names. In every language, do not change only the name: `require_subject_alt_name = true` is nothing now, and `allow_common_name = true` is the contrary |
| C: a program that loads the library by itself (`dlopen`, `LoadLibrary`) | Some functions have the name of before and other parameters, such as `kmip_item_decode`, `kmip_respond`, `kmip_async_pool_new` and `kmip_create_request_set_aes_key`: called as before, they read the wrong ones | Before anything else, look at `kmip_abi_version()`, and stop if it is not 3. For crypto-agility, `kmip_agility_abi_version()`, 3 too |
| A call that waits for a connection of a pool that has them all in use | Fails with `PoolTimeout`, with nothing sent, once 30 seconds pass without any coming back. It waited for ever | Nothing, for most: the calls of a long queue that moves do not fail. If each call may hold a connection for longer, say a longer `pool_wait`, or none (`None` in Rust, a negative time in the others): [configuration](configuration.md#timeouts) |
| The counts of a pool that is closed | `size` is the one it had, and the others are 0. All were 0 in C++ and Go, and an error in Java, C#, Python and Node.js. In Rust and C a client that the program kept was still counted as in use | Ask `is_closed` whether it is closed |
| `create_aes_key`, `create_symmetric_key`, `create_key_pair` | They ask what the key is for, and put its *Cryptographic Usage Mask*: `create_aes_key(length, purpose)`, `create_symmetric_key(algorithm, length, purpose)`, `create_key_pair(algorithm, length, purpose)`. In Rust they give a `Result`, and in Go `NewAESKeyRequest`, `NewSymmetricKeyRequest` and `NewCreateKeyPairRequest` give an error too. In C, `kmip_create_key_pair_request_set_algorithm` takes the lists of the two keys | Write what you do with the key: `KeyPurpose::Wrap` for one that wraps others, and `.usage(mask)` for one that does more than one thing. With a wrong one it compiles, and the server refuses the key when it is used |
| An AES key that wraps others | With `KeyPurpose::Wrap` it also says how, in its *Cryptographic Parameters*: AES Key Wrap with padding (RFC 5649). A *Get* that asks for another way is refused, and one that does not say a way may be wrapped in that one | To wrap in another way too, add its *Cryptographic Parameters* when the key is made. For a key with none, as before: `create_aes_key(256, KeyPurpose::Encrypt)` with `.usage(WRAP_KEY \| UNWRAP_KEY)` |
| `create_symmetric_key` with an algorithm of HMAC | It is refused, before anything is sent | `create_hmac_key(hash, length)` |
| The usage of a pair, in its common attributes | It takes the place of that of the purpose, in both keys | Nothing. `.usage(private, public)` says one for each |
| An attribute that an object has only one of, said twice to the call that makes the object: *Cryptographic Usage Mask*, *Activation Date*, *Protection Period*, *Protection Level*, *Quantum Safe* | One is sent, and it was both: the last one said takes the place of the one before. In C, Python and Node.js it is so with a usage that is added twice to a list of attributes (`add_usage`), and not with the other attributes of a list. In Python and Node.js the usage in `attributes` goes before the `usage` of the call | Say it once. Where both are written, look at which one is the last: `create(..., usage=a, attributes=b)` sends the mask of `b` |
| The times of Python | In seconds, a number or a `timedelta`: `timeout_ms=5000` is `timeout=5`. The old names are not there: to give one is an error | **Divide by 1000**, and not only change the name: `timeout=5000` is 83 minutes. In a transport of the program, `limit_next_exchange(milliseconds)` is `limit_exchange(seconds)`, and `exchange_timeout_ms` is `exchange_timeout`. An attribute that `Options`, `ListenerOptions`, `Retry`, `Call` or a batch do not have cannot be set: keep what is yours in a class made from it. `vars(options)` fails, and `Options.port`, of the class, is not a value any more |
| `nothing_was_sent` of an error of a key, an envelope, a cloud or a transfer | True if the call ended before it sent anything. It was always false | Nothing, unless the program repeats by it: it repeats these too, which is safe |
| Crypto-agility: two keys, or two certificates, of an inventory in Java | They are equal if all they have is; the algorithms and `quantumSafe` did not count | Compare their identifiers, if that is the question |
| Crypto-agility: `store.onChange` of Node.js, in the function that gives the store its connection | Fails with `ERR_KMIP_REENTRANT` | Set the listener before, or after |
| Crypto-agility: `kmip_agility_inventory` of C with a null guard | Compares the keys with no policy; it was an error | Look at the guard before, if there has to be one |
| A stream given to an envelope that fails with an error of the library (not Rust, nor C) | The error is a new one, `Configuration`, and that of the stream is its cause. It was that of the stream | To know which other call failed, look at the cause |
| A transfer that does not say what it moves (not Rust) | Is an error of the kind `InvalidArgument`, and neither server is asked. It moved all, and in Go nothing | Say `everything`, or `only` a list. In the command line, `--everything`: look at what is scheduled |
| C: `kmip_error_unread_encoding` and `kmip_sent.encoding` when there is no encoding to say | `KMIP_ENCODING_UNKNOWN`, `0xFFFFFFFF`; it was 0, which is TTLV | Compare with it before using it as the index of an array, or ask `kmip_error_has_unread_answer` first |
| C++: `Item::decode(encoding, bytes, {})` | The `{}` is a `DecodeLimits` now, and TTLV has its 16 MiB. It was no names, with TTLV of any size. With `nullptr` in that place it does not compile | `Item::decode(encoding, bytes)` |
| C#: Ctrl-C or `SIGTERM` during a probe, if a handler that the program registered before the run cancels it | The probe stops and cleans up, and the program goes on. The probe went on too | Look at `Stopped` of the result |
| C#: a structure (`RevocationReason`, `SymmetricKey`...) given where the program has a method for `object` and another for `Item` | The second is called, as a structure becomes an `Item` by itself. It was the first | Write `(object)structure` to call the first |
| Java, C#: a class of the program that implements `Operations`, `AsyncOperations`, `IOperations` or `IAsyncOperations`, and answers an operation in its own method | Compiles, unless it says `@Override`, and nobody calls that method: every request goes to its `send` | Answer in `send`, by the class of the request |
| Go: a structure of the library printed with `%v` or `%+v` | The text begins with one field more, `{}` or `_:{}` | Do not compare that text |
| Rust: `ResponseMessage::encode` with a result that is *Operation Failed* and has no *Result Reason* | An error, `protocol::Error::Missing`: KMIP says that it SHALL be there. It was written without it. One that arrives so is read as before | Put `result_reason`; if nothing else fits, `ResultReason::GeneralFailure` |
| JavaScript: a structure of `types` without a number or a boolean that it requires, as `criticalityIndicator` | An `InvalidArgument` that names it. It was written with a 0, or false | Give it. TypeScript asked for it already |
| C#: an extension method of the program with the name and the parameters of a shortcut | The shortcut is called, as it is a method now | Call it by its class, or give it another name |
| A *Create Key Pair* with a *Seed* that is not as long as that of its algorithm (ML-DSA, ML-KEM, SLH-DSA) | An error of the kind `InvalidRequest`, and nothing is sent. It was sent | Give the 32 bytes of ML-DSA, the 64 of ML-KEM, or the 48, 72 or 96 of SLH-DSA |
| Python: where the C library is looked for, when no package has it and no name is given; that of crypto-agility too | Only in the directories of the system: on Linux where its loader looks, on macOS in `/usr/local/lib`, on Windows beside `python.exe` and in `System32`. Not in `PATH`, `~/lib` or the directory of Homebrew. On Windows, the directory of the library is out of the search path of DLLs once it is loaded | Name the file: `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY`, or `load_library(path)` in the program. Any other DLL of that directory, by its whole path |
| Java on Windows: the same | Not in the directories that the JVM adds to `java.library.path` from `PATH`. Those that the program is given there are still looked in, on every system | Name the file: `kmipkit.library.path` and `kmipkit.agility.library.path` |
| Python, Java, C# and Node.js on macOS: the same, in a program with more rights than who started it | A directory is looked in only if it is root's and nobody else may write in it, which `/usr/local/lib` is not where Homebrew is installed there | Name the file in the program: `load_library(path)`, the two properties of Java, `Kmip.LoadLibrary(path)`, `loadLibrary(path)`. In C#, `kmipkit_agility_c` goes beside the program |
| Crypto-agility: a migration to Ed25519, Ed448, ML-DSA or SLH-DSA | The new pair signs, and the server verifies it, before it takes the name. If not, the migration stops, and the old key stays in use, with the problem "not tried" (a request failed) or "wrong answer" (the server does not verify it, or takes any signature for good). **Some pairs get the name without a trial**, and the migration goes on: one whose usage is not to sign and to verify, one with *Usage Limits*, and one that an earlier call had begun to give the name to | Let the program *Sign* and *Signature Verify*, or turn the trial off. The `trial` of the plan says whether there will be one ([the trial](agility.md#the-trial-of-a-new-pair)) |
| Wrapping a key for a cloud that stops half way | `is_connection_failure` is false, though the connection failed: to call again could leave two objects in the KMS. Its `step` begins with "while" | Ask `may_repeat`; what failed is in `during`, and what is in the KMS in `left`. Do not compare the text |
| Wrapping a key for a cloud, with a KMS that does not let the program read the *Name*, the *Object Type* and the *State* of what it makes | Fails, and does not give the wrapped key: it destroys only what it has proved to be its own. What was made stays, told in `left` | Have the KMS let this client read the three, and destroy what is left |
| A *Put* that replaces and does not say what; a *Seed Private Key* with neither *Seed* nor *Key* | Refused, written or read: KMIP says that they are there | Give it |
| An *Import* whose *Key Wrap Type* does not go with its object: given with a key that is not wrapped, or not given with one that is | An error of the kind `InvalidRequest`, and nothing is sent. It was sent | Give it if, and only if, the key is wrapped |
| The answer of a handler to the *Query* of a server, with what only a server says (*Application Namespace*, *Defaults Information*, *Protection Storage Masks*, *Credential Information*) or with extensions whose tag is of KMIP | The server is told *General Failure* | Leave them out |
| The command line: `activated` in `--json` | Is what the server says of the state, and null if it does not say it. It was true only if the command had activated the object | In a script, take null as not known, and not as false |
| The command line: `kmipkit key rotate` and `kmipkit policy rotate`, when a key was rotated and something is not as it should be | End with exit status 1, and not 0, if the new key is not *Active* or is not known to be, has not the name, is not as it has to be or has a problem with its dates. `key rotate` also refuses a key that is not *Active* or was replaced already, with nothing changed | In a scheduled task, read the lines `problem:`, or `problems` in `--json`, and do not rotate again: with them there is a new key. Give `key rotate` the identifier of the key in use, which changes each time |
| VS Code: `kmipkit.path` and `kmipkit.config` in a workspace | Are ignored | Put them in the settings of the user, or of the remote machine |

## What has another name

| In 1.6 | In 2.0.0 |
|---|---|
| `BlindIndex::new_key_for(.., context)`, `kmip_blind_index_new_key_for`, `NewBlindIndexKeyFor` | `BlindIndex::new_key(.., context)`, `kmip_blind_index_new_key`, `NewBlindIndexKey` |
| `new_key` of a blind index without a context, in every language | `new_key_for_any_column` (`newKeyForAnyColumn`, `NewKeyForAnyColumn`, `NewBlindIndexKeyForAnyColumn`, `kmip_blind_index_new_key_for_any_column`). A key for one column is made with its name: `new_key` |
| `client.set_unreadable_attributes(what)`, and that of the asynchronous pool, in every language | `client.set_settings(...)` with that setting alone: what it does not say stays as it was |
| Rust: `TransferOptions::new()`, `TransferOptions::default()` and a `Default::default()` of that type; `TransferOptions::new().only(ids)` | `TransferOptions::everything()`, `TransferOptions::only(ids)` |
| `pool.get()`, `pool.try_get()` (`tryGet`, `Get`, `TryGet`, `GetAsync`, `get_then`, `kmip_pool_get`, `kmip_pool_try_get`, `kmip_async_pool_get`), to take a connection; not Go | `pool.acquire()`, `pool.try_acquire()` (`tryAcquire`, `Acquire`, `TryAcquire`, `AcquireAsync`, `acquire_then`, `kmip_pool_acquire`, `kmip_pool_try_acquire`, `kmip_async_pool_acquire`) |
| Rust and C: `pool.close()`, `kmip_pool_close`, `kmip_async_pool_close` | `pool.close_now()`, `kmip_pool_close_now`, `kmip_async_pool_close_now`, which do the same; or `close_and_wait`, which waits for the calls under way, but not in a function that one of them waits for |
| C: `kmip_error_unread_answer_encoding` | `kmip_error_unread_encoding` |
| C: `kmip_item_decode(e, data, len, out, error)`, and its `_naming`, `_with` and `_within` | `kmip_item_decode(e, data, len, how, out, error)`: `how` is null, or a `kmip_reading` with the names and the limits. With one, TTLV has a limit too, 16 MiB if it does not say another: `_naming` had none |
| C: `kmip_item_encode(item, e, out, error)`, `kmip_item_encode_naming`; `kmip_item_describe(item)`, `kmip_item_describe_naming` | `kmip_item_encode(item, e, names, out, error)`; `kmip_item_describe(item, names)`; `names` may be null |
| C: `kmip_respond(handler, request, reply, role, error)`, `kmip_respond_with`, `kmip_respond_within` | `kmip_respond(handler, request, how, reply, role, error)`: `how` is null, or a `kmip_responding` with the time and the limits |
| C: `kmip_async_pool_new(options, size, pool, error)`, `kmip_async_pool_open` | `kmip_async_pool_new(options, size, opening, pool, error)`; `opening` may be null |
| C++: `Item::decode_with`, `Item::decode_within` | `Item::decode(encoding, bytes, DecodeLimits{...})` |
| Python: `client.send_batch(batch)`, `await pool.send_batch(batch)`; `Batch(pool, ...)` | `batch.send()`, `await batch.send()`; `AsyncBatch(pool, ...)` |
| Go: `client.SendBatch(ctx, batch)` | `batch.Send(ctx)` |
| Go: `kmipkit.RevocationReason{...}.Item()`, and that of the other eight structures | The structure as it is, where it is given; `ToItem()` for the item, or the error |
| Node.js: `client.sendBatch(batch)`, `pool.sendBatch(batch, { signal })` | `batch.send()`, `batch.send({ signal })` |
| Rust: `error.kind().nothing_was_sent()` | `error.nothing_was_sent()`, which knows what the call had sent |
| Java, crypto-agility: `new Encrypted("id", ...)`, `new KeySignature("id", ...)` | `new Encrypted(Id.of("id"), ...)`, `new KeySignature(Id.of("id"), ...)` |
| Java, crypto-agility: `new RenewOptions(offset, key, request, attributes)`, `new ReencryptOptions(through, parameters)` | `new RenewOptions().offset(...).publicKey(...)`, `new ReencryptOptions().throughTheClient(...)` |
| C#: `IShortcuts`, `IAsyncShortcuts` | `Client`, `AsyncPool`, or an interface of the program with what it uses |
| C#: `OperationShortcuts.Check(client, id)`, and the others of that class | `client.Check(id)` |
| Java: `Abi`, the whole class; `NativeLibraries`, which was for the jars of KMIPKit | `Kmip.abiVersion()` for `Abi.ABI_VERSION`, and for the other constants the enumeration of each: `Encoding.TTLV.number()` for `Abi.ENCODING_TTLV`, `Origin.LIBRARY.number()` for `Abi.ORIGIN_LIBRARY`; nothing |
| `kmipkit.library.checkAbi` in Java, `load_library(check_abi=)` in Python, `loadLibrary(path, { checkAbi })` in Node.js | Nothing: a library of another binary interface is always refused. Use the one of the same release |
| C, crypto-agility: `kmip_agility_inventory_with`, `kmip_agility_certificates_with`, and those of `_start` | The names without `_with`, which take the options, or null, in place of the size of the pages; `kmip_agility_inventory_start` takes a guard, or null, before them |
| Rust: `Error::Byok { step, hint, error }` | `Error::Interrupted(of)`: `of.message`, `of.error`, `of.left`, and `error.hint()` |
| Java, C#: `client.activate(request)`, `client.Activate(request)`, `pool.ActivateAsync(request)`, and those of every operation | `client.send(request)`, `client.Send(request)`, `pool.SendAsync(request)`; in C#, `client.Send(new ActivateRequest { ... })`, as `new() { ... }` does not say which. `client.activate("id").send()` is as it was |

## What has another type

| What | In 2.0.0 | What to write |
|---|---|---|
| The encoding of a refused request: `Sent.encoding`, and `SentRequest.encoding` in Node.js | May be none, when it is not known: `Option`, `Optional`, `Encoding?`, `std::optional`, `None`, a pointer in Go, `null` | Look at whether there is one |
| Rust: the value in `Error::Key`, `Error::Envelope` and `Error::Transfer` | A `client::Failed`, not a `String` | `why.message`, or `{why}` as before |
| Rust: `AdjustmentValue` | It is not `Copy`, as it can be a Big Integer | `.clone()`, to use it twice |
| Rust: `Version::ALL`, `ErrorKind::ALL`, `profiles::ALL` and the other lists of every value | Slices | `for &version in Version::ALL` |
| TypeScript: a structure in `EncryptFields`, `GetOptions` and the like | An `Item` or its own fields | A function that reads one looks at which it is |
| Java, C#, C++ and Node.js: the options of a transfer | Have to be given | |
| Go: what `NewRegisterRequest`, `NewRevokeRequest`, `WithAttribute`, `AddCredential` and the like take | An `ItemSource`: an `*Item`, or a structure by its fields | Nothing in a call; the type of a variable or of an interface that keeps one of them |
| Rust, crypto-agility: `SendAnswer::Failed`, `KeyError::Several`, `Asked::Migrate` | They have other fields | `SendAnswer::Failed(&SendFailure::from(&error))`; `KeyError::Several { message, .. }`; `options: MigrateOptions::default()` |
| C, crypto-agility: `kmip_agility_steps_answer`; `kmip_agility_step` | Takes a `kmip_agility_failure`, or null, in place of the text and of whether the connection was lost; has `send_once` at its end | `kmip_agility_failure_of(error)` makes it. Give `send_once` to `kmip_call.send_once` |
| Java and C#, crypto-agility: `Step` | A record with `sendOnce` (`SendOnce`) at its end | Write it too, if the program makes one or takes it apart |
| C#, crypto-agility: `guard.Migrate` and `guard.MigrateSteps` kept in a delegate, `Func<Client, string, string, Rotated?> migrate = guard.Migrate` | Does not compile: they have one parameter more, the options, which a call may leave out | `(client, recipe, name) => guard.Migrate(client, recipe, name)`. A program that is not built again with 2.0.0 does not find them |
| C++: `Handler`; `AnyRequest` of crypto-agility | Has two members more; may be a `QueryRequest` | A structured binding has them too; a visitor has a case for it |
| Java: a method reference whose type is taken from the method, `var add = wrap(client::addCredential)` | Does not compile: these methods have two forms now, one for a structure | Its type: `Consumer<Item> add = client::addCredential` |
| C++: a structure given where the program has a function for `const Item&` and another for `const std::any&` | Does not compile: it may be either | `structure.to_item()`, or the type |
| Rust: `Credential::UsernameAndPassword { .. }` and the other kinds of `Credential` and of `KeyMaterial` with fields, as a literal; and a pattern of one without `..` | Does not compile outside the library | The function of its name: `Credential::username_and_password("ana", Some(password))`, `KeyMaterial::transparent_symmetric_key(key)` |
| Rust: `cosmian::CertificateAttributes { .. }` as a literal | Does not compile outside the library | `CertificateAttributes::subject(name)`, or `default()`, and its fields |
| Rust: a request, a response or a structure of KMIP as a literal, `GetRequest { unique_identifier: Some(id), ..Default::default() }`, and a pattern without `..` | Does not compile outside the library | `GetRequest::default().with(\|r\| r.unique_identifier = Some(id))`; `RegisterRequest::new(kind, object)`, where something is always needed; `let GetResponse { object, .. } = answer` |
| Go: a structure written without the names of its fields, `kmipkit.Handler{put, notify, nil, nil, nil}` | Does not compile: each has a field with no name, so that only the names are taken. `Handler` has two functions more besides | `kmipkit.Handler{OnPut: put, OnNotify: notify}`; in C++ too, where it compiles until one is added |
