# Upgrading from 1.5 to 1.6.0

1.6.0 brings [most of what the library does](cli/coverage.md) to the command line `kmipkit`, TLS sessions that are used again,
more control of a listener, the keys of tapes, and one format for the file of a vendor. What only some of the eight languages had
is now in [all of them](languages.md): a shortcut for each operation, the payload of a message as an item, pools that open and
close without waiting, and the tasks of crypto-agility a request at a time. It also puts limits on what a program takes
from a server, a file or the environment, and refuses what it cannot trust or check: **most programs change nothing** for it.

This page has what a program may meet, and what to do then. Each row is in the changelog of its package, under *Changed*, first
word *Breaking*, except where the row says otherwise and in [the last table](#different-and-nothing-to-change).

Only a MAJOR version breaks a program, though [a MINOR may be stricter where that makes a program
safer](releases.md#where-a-minor-may-be-stricter): these changes are that.

What 1.x stored is still read: envelopes, sealed files and columns, the sealed keys of blind indexes, signed policies,
the file of serials of a store of policies, the journal of a central server, and the journals of a transfer that only
their owner can write. The other way round, a program of 1.5 does not open the key of a blind index that 1.6.0 made
[for one column](blind-index.md#of-one-column-or-of-any): update every program that uses the column first.

**Update every package of KMIPKit that a program uses together**, crypto-agility too, and the C library where it is installed
apart: the C++ and the Go of 1.6.0 do not compile with the headers of an earlier one.

## In every language

| What | In 1.6.0 | What to do |
|---|---|---|
| A message of many items | One with more than 262,144 items, counting each structure and each field, is refused. With a larger `max_message_size`, one more for each 64 bytes | Ask in pages (*Maximum Items*), or set `max_message_items` ([what is accepted](configuration.md#what-is-accepted)) |
| XML | An element has four attributes at most, those KMIP writes, and is in 32 declarations of namespaces at most | Nothing, unless a server adds its own: ask for TTLV or JSON |
| An item, a trace or a preview, as text | A text or a number whose meaning KMIP does not define, such as the value of a vendor's attribute, is `(hidden)`; the text is cut at 1 MiB | Read the value from the item, and not from its text ([what a trace never shows](diagnostics.md#what-a-trace-never-shows)) |
| The authorities (`ca_file`, `ca_pem`), of a client and of a listener | A revocation list in them is refused, with the name of the setting | Take it out, and give it in `crl_file` or `crl_pem` ([revoked certificates](tls-recipes.md#revoked-certificates)) |
| `rewrap_file`, with a target that is a link to another file | An error | Give the file that the link leads to ([files](envelope.md#files)) |
| `open_file`, `rewrap_file`, `rewrap_files`, `info_file`, with a pipe or a device | An error, at once | Open what it gives with `open_stream` |
| The journal of a transfer | Not read if it is a link or, on Unix, if it is of another user or others can write it. On a disk without permissions, as `/mnt/c` in WSL, others can always write it | `chmod 600`, or keep it on another disk ([stopping and going on](transfer.md#stopping-and-going-on)) |
| A transfer without its journal | Says that an object `differs` when neither its *Digest* nor its use shows that it is the same key | Keep the journal, or set `check_use` |
| A request that the program's own hook refuses, or the library, when the call had sent others before: `retire`, `rewrap`, `transfer`, wrapping a key for a cloud, and the tasks of crypto-agility | `nothing_was_sent` is false, where it was true, and the text of what the library itself refuses ends in `(the call had sent others before)`. In a task of crypto-agility, the languages other than Rust add those words only to what the task itself refuses, and not to the error of a request that the hook or the client refuses. In Rust the error is an `Error::LaterRequest`, with the other inside. The kind is that of before. It is *Breaking* in the changelogs of Rust; in those of the other languages it is under *Fixed* | Before the call is made again, look at what the first one did. In Rust, a `match` on the variant looks at `error.cause()`, or decides by `error.kind()` |
| A transport of the program that throws an error of the library of the kind `TIMEOUT`, `TLS`, `HTTP` or `INVALID_RESPONSE`, or the time-out of its platform, such as `TimeoutError` or `SocketTimeoutException` (not Rust, nor C) | The call fails with that kind. It was a lost connection, as any other error still is | Where the program looks for a lost connection of that transport, look for that kind too |
| A message that the program encoded itself, sent with an option of the call for an answer that the library reads: `Match`, which compares its identifier, or `Keep`, which keeps the attributes that cannot be read | Is refused, and not sent. The option was ignored | Leave the option out, and look at the answer in the program; or send the request with the library, which does what the option says |
| `header_fields` in the connection of a [probe](probe.md) (not Rust) | Is refused, as every other setting that is not for it. It was ignored | Leave it out: it did nothing |
| A TLS handshake with a listener | Has 30 seconds, whatever its `timeout` is; 64 may be under way at once, and 16 from one address | `handshake_timeout`, `max_handshakes`, `max_handshakes_per_address`. Behind a balancer every server may come from one address ([listeners](configuration.md#listeners)) |

The names are those of Rust, C, C++ and Python; each language has them in its own form.

## Where a language looks for the native library

| What | In 1.6.0 | What to do |
|---|---|---|
| Java and C#, with the library of the package and another installed on the system | The one of the package is used | To use the installed one, name it: `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY`, or in Java the properties `kmipkit.library.path` and `kmipkit.agility.library.path` |
| C# on Windows | `PATH` is not searched | Put the library beside the program, or name it |
| Java on Windows, with a temporary folder on a disk without access lists (FAT) | The library of the jar is not copied there | `-Dkmipkit.library.extractDir` names another folder |
| A program with more rights than who started it (setuid, setgid, or a file with capabilities) | The variables `KMIPKIT_*` are not read, those of the logs included | Say it in the program: the path of the library, and the logs ([configuration](configuration.md#loading-the-library-bindings)) |

## Crypto-agility

| What | In 1.6.0 | What to do |
|---|---|---|
| An empty list of trusted keys, for a store, a central server or `validate` (not Rust, nor C++) | An error | Give none at all to ask for no signature. Where the keys are read from somewhere, check that there is one |
| A key that the server says is not *Sensitive*, or is *Extractable*, against its recipe | Is not what the recipe says: a rotation refuses it, and a migration makes another | Migrate it ([another algorithm](agility.md#another-algorithm-migration)) |
| `reencrypt` with OFB or CFB | Needs the IV in the server's answer | Ask for *Random IV* in the parameters |
| `reencrypt` of data whose key the server does not link to the one in use, or without a tag of 12 bytes at least | Is refused, and the data is not decrypted | Give the old key and the *Cryptographic Parameters* of its data: `old_keys` ([what is refused](agility.md#re-encrypting-what-the-old-key-encrypted)) |
| A rule on a field of bytes or on a Big Integer | Is applied | Look at the rules that name one ([the format](agility/policy-format.md)) |
| A rule on *Attribute Reference* | Is applied also where a request of KMIP 3.0 names the attribute with a text, as in what to wrap with a key | Look at the rules that name it |
| Signing with two keys, and `reencrypt`, with a guard that enforces | Are refused also if a rule requires a field of the *Cryptographic Parameters* that neither the parameters nor the key say, or refuses the algorithm, the length or the curve of the key in use | Say the field in the parameters, or [migrate the key](agility.md#another-algorithm-migration) |
| Verifying two signatures that do not say their *Cryptographic Parameters* | Looks at those of the private key too: those of the public key do not stand for them | Give each signature its parameters ([two signatures](agility.md#two-signatures)) |
| What a program writes where the mark of the policies goes, and is not a mark | Is the program's: the rules see it, and the object is not marked, which the guard reports | Write it in another attribute ([the mark](agility.md#which-policies-each-object-was-made-under)) |
| A recipe with a `rotate_every` of more than 106,751 days, some 292 years | The policy is not valid. It was read, though Go could not give the recipe | Leave `rotate_every` out: the key is never due ([recipes](agility/policy-format.md#recipes)) |
| Very large sources | 1,024 policies and 16 MiB for each source, which a server has ten minutes to give; 65,536 recipes times rules, and a name of 1,024 bytes, for a policy; 256 MiB of text in an inventory; 64 names on a certificate that is renewed | Divide them |

Of a central server, inside a program or `kmipkit-agility-server`:

| What | In 1.6.0 | What to do |
|---|---|---|
| Many copies of a program with one certificate | 256 connections are open at once with one Common Name | With more than some 200 copies, raise `max_connections_per_client` |
| What a client sends | 64 KiB and 16,384 items at most; the answer to a check, 2 MiB, or what `max_message_size` says (in Rust, the `limits` of the `ListenerConfig`, which were 16 MiB if it did not say them) | Nothing: the library sends less |
| `has_trouble`, and the command `status` | True also when the status was written over 60 seconds ago | Check that the server runs, and that it can write its state folder |
| `deprecate` and `restore` | Refuse a file older than the version published last | Start from the version in force |

## The command line, `kmipkit`

| What | In 1.6.0 | What to do |
|---|---|---|
| `kmipkit decrypt` without `--key-id` | Is wrong usage (exit status 2) | Say the KMS key that sealed the file: `--key-id ID`. [`kmipkit inspect`](cli/envelope.md#kmipkit-inspect-file) says which one the file names, and `--any-key` opens it with that one, as 1.5 did |
| `kmipkit rewrap` without `--from` | Is wrong usage. A file that names another key is refused, and left as it was | `--from ID`, the key it is sealed with, as in `rewrap-all` |
| `--host` or `KMIP_HOST`, with a configuration file whose server has another `host` | The server of `default:` is not used at all, nor its password or its certificates. One named with `--server` or `KMIP_SERVER` is wrong usage | Write the other host as another server of the file ([a server is for its host](cli.md#a-server-of-the-file-is-for-its-host)) |
| `KMIP_PASSWORD` or `KMIP_PASSWORD_FILE`, with `--server NAME` and a server that has its own `password-file` | Is wrong usage, and no password is sent. The same for `KMIP_DEVICE_PASSWORD` and `KMIP_DEVICE_PASSWORD_FILE`, and for `KMIP_CREDENTIAL_FILE` and a server that has its own `credential-file` | Unset the variable, or name the server with `KMIP_SERVER`: then the variable wins ([the connection](cli.md#the-connection)) |
| A user name without a password, at a terminal of Windows, or at one that cannot hide what is typed | The password is not asked for, since it would be seen: it is an error | `KMIP_PASSWORD`, or `--password-file` ([the connection](cli.md#the-connection)) |
| `-` as the identifier of `key show`, `activate`, `revoke`, `destroy` and `rotate`, or as the file of `key import` | Is the standard input, as in most programs: the identifiers, one in each line, or the key. What destroys or revokes needs `--yes` with it | A file called `-` is `./-`. An object whose identifier is `-`: `echo - \| kmipkit key show -` ([more](cli.md#identifiers-from-the-standard-input)) |
| `kmipkit policy check`, `inventory` and `rotate` | What they send follows the policies they are given, as with `--policy`: a request that a rule refuses is not sent | Look at the rule that the error names; `--policy-mode warn` sends it and says it |
| `kmipkit policy rotate`, if the server does not give all its keys | The exit status is 1, and it says so. It rotates those it knows | Give the client a server or a user that lists them all, and run it again |
| `kmipkit run` with `kmip@name=NAME`, if the server may have more objects with that name than it gives: it says so, or gives the same ones again when it is asked for the next, and does not say how many there are | Is an error, and the program does not run | Name the object by its identifier: `kmip@ID` |
| `kmipkit key create --recipe` with `--algorithm`, `--length`, `--usage` or `--group` | Is wrong usage: they did nothing, as the recipe says what the key is | Leave them out |
| `kmipkit transfer --table`, with the file of the journal, or with one that has only a part of the first line of a table | Is an error, and the file is left as it was | Give the table another name. Never delete the journal: it is what lets the transfer go on. A table that was left half written may be deleted |

## In one package only

| Package | In 1.6.0 | What to do |
|---|---|---|
| The PKCS#11 module as a provider of OpenSSL | It uses only the keys that `keys` names, in `openssl.cnf`. **Without `keys` it uses none** | Write the list, or `keys = *` for any ([as a provider of OpenSSL](pkcs11.md#as-a-provider-of-openssl)) |
| The PKCS#11 module | A verification asks the KMS for the state of the key: one request each | Nothing, but a verification now needs the KMS to answer |
| Kubernetes | The objects of a volume have 1 MiB, all together | `KMIPKIT_LOOK_BYTES` in the provider ([what one namespace may take](kubernetes.md#what-one-namespace-may-take)) |
| Kubernetes | A `secretData` that was in the KMS already must have the type and the value of its Secret, or the reason is `Mismatch` | Make them the same |
| Kubernetes | A `secretData` whose Secret is there, and has not its key or has it empty, has the reason `InvalidSecret`. It was `SecretNotFound`, which is now only of a Secret that is not there | Look for both reasons, where a script or an alert looks for one |
| Kubernetes | With `deletionPolicy: Destroy`, a resource stays while its object is in the KMS without its name: `Renamed` | Destroy the object, give it its name back, or set `Retain` |
| Crypto-agility in every language, Terraform, Kubernetes, the PKCS#11 module, Spring Boot and ASP.NET Core | An object is not taken by its name (or its label) if the server may have others with it: it says that it has more than it gives, or gives the same ones again when it is asked for the next, and does not say how many there are. In Kubernetes the reason is `Incomplete` | Name the object by its identifier, or use a server that looks at *Offset Items* or gives *Located Items* |
| Spring Boot | A secret with `#{` in it is an error in an `@Value` and in `Environment.getProperty` | Bind it with `@ConfigurationProperties` ([the starter](java/spring-boot.md)) |
| Rust | A text of a request with a zero byte is refused, and nothing is sent, as in the other languages: an identifier, a link, a name, a credential, a correlation value, the vendor of a *Message Extension*. A text of C ends there | Use a text without it. To send one all the same, [make the item](rust/requests.md) |
| C | Bytes with a length and a null pointer are refused, as a list already was, and in crypto-agility a list too: before, what was given so was left out without a word | Give 0 as the length of what is not given |
| Python and Node.js | Two items (`==`, `equals`) are compared by their tags, types and bytes, as in the other languages, and not as TTLV writes them. A *Big Integer* of `01` is no longer equal to one of `00 01`. This is no stricter check but an exception, decided by the owner because nobody uses the library in production yet | To compare as before, compare `encode()`. To compare the numbers in Python, `int.from_bytes(item.get_bytes(), "big", signed=True)` |
| Go | `WithReplacing(nil)` and `WithWrapping(nil)` are refused when the request is sent | Leave the option out |
| Go | An `Item` of type Integer, Enumeration or Interval whose `Number` does not fit in 32 bits is refused when it is sent | Send a number that fits |

## Different, and nothing to change

These are in the changelogs without the word *Breaking*: a limit far above what a program does, or a correction.

| Where | In 1.6.0 | If it matters |
|---|---|---|
| An error of the kind `Configuration` of a signing key, an envelope, a wrapping for a cloud or a transfer: a file that cannot be read, a hash that the key does not take, a name that cannot be used | `nothing_was_sent` is false, also when the call ended before it sent anything, since the error does not say when it came. It was true. The error is the same as before | Nothing, unless the program made the call again for that answer: correct first what the message says |
| Crypto-agility: the file of serials of a store, and the journal of a central server | They have the highest serial of each key that signed, and only those of the keys trusted now count. What 1.5 wrote counts whatever the keys | After a signing key was stolen, delete once the file of serials that 1.5 wrote ([signed policies](agility/policy-format.md#signed-policies)), or move the journal away once ([what the server keeps](agility/central-server.md#what-the-server-keeps)) |
| Crypto-agility and the command line: an inventory, or the list of the certificates | Takes an hour at most | Give it another `time_limit`, or `--time-limit` |
| Spring Boot and ASP.NET Core: a secret looked for by its name | The search takes 120 seconds at most, and then it is as if the KMS did not answer | `kmipkit.exchange-timeout`, or `KmipKit:ExchangeTimeout` |
| Kubernetes: a request that the KMS refused | The message has the operation, its *Result Reason* and what may fix it, and not the words of the KMS | Read those in the log of the KMS |
| `kmipkit`: a text of the server or of a file, in what a command writes for people | Is on one line: a line break is `\n`, and a tab is escaped too | Read `--json` in a script |
| `kmipkit`: an output that cannot be written (a full disk) | The exit status is 1. A reader that went away, as `head`, is still 0 | Nothing |

Changelogs: [Rust](../crates/kmipkit/CHANGELOG.md) and [its crypto-agility](../crates/kmipkit-agility/CHANGELOG.md),
[C](../crates/kmipkit-ffi/CHANGELOG.md) and [its](../crates/kmipkit-agility-ffi/CHANGELOG.md),
[Java](../bindings/java/CHANGELOG.md) and [its](../bindings/java-agility/CHANGELOG.md),
[C#](../bindings/csharp/CHANGELOG.md) and [its](../bindings/csharp-agility/CHANGELOG.md),
[C++](../bindings/cpp/CHANGELOG.md) and [its](../bindings/cpp-agility/CHANGELOG.md),
[Python](../bindings/python/CHANGELOG.md) and [its](../bindings/python-agility/CHANGELOG.md),
[Go](../bindings/go/CHANGELOG.md) and [its](../bindings/go-agility/CHANGELOG.md),
[Node.js](../bindings/node/CHANGELOG.md) and [its](../bindings/node-agility/CHANGELOG.md),
[Spring Boot](../bindings/java-spring-boot/CHANGELOG.md),
[the command line](../crates/kmipkit-cli/CHANGELOG.md),
[ASP.NET Core](../bindings/csharp-aspnetcore/CHANGELOG.md),
[the PKCS#11 module](../crates/kmipkit-pkcs11/CHANGELOG.md),
[Terraform](../bindings/go-terraform/CHANGELOG.md),
[Kubernetes](../crates/kmipkit-kubernetes/CHANGELOG.md).
