# Changelog: the C# binding

All notable changes to the NuGet package `KmipKit` (`bindings/csharp`) are
documented here. The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

The NuGet package has the native library for each platform inside. One built from the
source without it loads the `kmipkit_c` of the system, which has to be of the binary
interface the binding was generated for (`Abi.AbiVersion`).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, for `Profile.Find`.
  They set nothing: those servers were measured and need nothing beyond KMIP, and a connection with one is the same as
  without it.

### Fixed

- A refusal that a server answers in a version of KMIP that this library does not speak (1.x) is an error of the
  server, with its *Result Reason* and its text, and the message says the version: `refused (Invalid
  Message) in KMIP 1.4` ([the kinds of error](../../docs/diagnostics.md#error-kinds)). Before, it was an answer that is
  not valid, and it said neither. An answer in such a version that says that something was done is still not valid.
- Connecting to a server that refuses every version so, with *Invalid Message* or *Unsupported Protocol
  Version*, is the error of no version in common, as [the page](../../docs/versioning.md#which-version-a-connection-speaks) says.
- In JSON and XML, a message writes in hexadecimal a value of an enumeration, or a bit of a mask, that only a later
  version of KMIP defines: ML-KEM-512, of KMIP 3.0, is `0x00000039` in KMIP 2.1, where it has no name
  ([the setting](../../docs/configuration.md#server-compatibility)). Its name is still read. In JSON,
  a mask that has only such bits is still a number by default.

## [1.6.0] - 2026-12-30

### Added

- `Batch.ClearSettings()` takes back how a batch is to be sent, for one that is sent again after an
  attempt that sent nothing. Its requests stay.
- `KmipException.UnreadEncoding`: the encoding that an answer that cannot be read arrived in, kept or
  not.
- `Pkcs11ReturnCode`: the return codes of PKCS#11 (`Pkcs11ReturnCode.Ok` is 0), for the
  return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `Tape` and `TapeFormat`: the attributes of the key of a tape, as the
  *Tape Library Client* profile of KMIP asks. The barcode goes in an *Alternative Name*,
  and the KAD of the tape, as a text, in the *Application Specific Information* by which
  the key is found ([docs/csharp/tape.md](../../docs/csharp/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `Kmip.LoadVendor` and `Kmip.LoadVendorText` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `Kmip.VendorValue` takes the tag of the vendor.
- `ClientOptions.MaxMessageItems`, `ListenerOptions.MaxMessageItems` and `IResponder.MaxMessageItems`: the
  largest number of items a message may have, counting each structure and each field, in TTLV, JSON and XML. 0
  is the default: 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more. `Item.Decode` takes
  it as its last argument. ([docs/csharp/settings.md](../../docs/csharp/settings.md))
- `ListenerOptions.ServerNames`: the names of the servers that a listener accepts, host names or
  IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/csharp/server-requests.md](../../docs/csharp/server-requests.md#what-the-listener-accepts)).
- `ListenerOptions.CrlFile` and `CrlPem`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerOptions.MaxHandshakes` and `MaxHandshakesPerAddress`: how many servers may be between
  connecting to a listener and the end of their TLS handshake at once, 64 in all and 16 from one
  address unless told otherwise. A connection past either limit is closed, and the listener goes
  on.
- The sealed key of a blind index can be of one column: `BlindIndex.NewKey` with a context makes
  it with the name of the column, and it opens for no other. One that opens for any, as every one
  of 1.5, is still read by the constructor, which says so in the logs; `BlindIndex.BindKey` seals
  it again for its column, with the same fingerprints, and `BlindIndex.OpenBound` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `CrlFile` or `CrlPem`. `ClientOptions.DisableTlsSessionReuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `ClientOptions.RequireSubjectAltName`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is an error of kind `Tls` that says so. Without it, as before, the *Common Name* of such a certificate counts
  ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- The logs of crypto-agility go where those of the library go, by the same call of the program, with the
  target `kmipkit::agility`. Only the environment turned them on before
  ([the library's logs](../../docs/diagnostics.md#the-librarys-logs)).
- A value of an enumeration or a bit of a mask from its name, as a program reads it from its configuration
  (`"SHA-256"`, or `"SHA_256"`), and whether a version of KMIP has it; in the languages other than Rust, also
  a tag from its name. In C, `kmip_value_from_name`, `kmip_value_in_version` and `kmip_tag_from_name`.
- The payload of any request or response as an item, and an item as the typed request or response, in the
  version of KMIP of the message: for a message that the program writes itself, what a request hook
  sees, and a transport of the program that answers
  ([Java](../../docs/java/requests.md#the-payload-as-an-item), and the same page of each language). In C,
  `kmip_request_to_item`, `kmip_request_from_item` with `kmip_owner_free`, `kmip_response_to_item` and
  `kmip_response_from_item`.
- An error of the server says how the request it refused was written, as values: the operation, the encoding,
  the settings in use and the profile. In C, `kmip_error_sent`.
- The naming of JSON and XML that a client uses, from its settings, for an item or a listener that should do the
  same. In C, `kmip_settings_naming`.
- All that is wrong in the file of a vendor that is refused, one by one, as values: the line, the column,
  the key and what it is. And checking the text of such a file without loading it, as
  `kmipkit vendor check` does ([your own vendor](../../docs/vendors.md#defining-your-own-vendor)). In C,
  `kmip_error_problem_count`, `kmip_error_problem_at` and `kmip_vendor_validate`.
- The name in JSON and XML of a tag, and of a value of an enumeration or a bit of a mask (`"SymmetricKey"`);
  and all the tags of KMIP, and all the values that a tag may have, as a list
  ([Java](../../docs/java/requests.md), and the same page of each language). In C, `kmip_tag_wire_name`,
  `kmip_value_wire_name`, `kmip_tag_count`, `kmip_tag_at`, `kmip_value_count` and `kmip_value_at`.
- A pool, asynchronous or not, can also be closed without waiting for the calls under
  way: `closeNow`, as each language writes it. They end as they would, and those that
  wait for a connection are not sent ([what each language
  has](../../docs/languages.md#notes)).
- The opening of an asynchronous pool can be ended: with the token of `OpenAsync` in C#,
  by cancelling the task of `AsyncPool.connect` in Python, with the context of
  `NewAsyncPoolContext` in Go and with a `signal` in Node.js.
- The options of the connection of a probe may ask for a connection for each request,
  for a server that closes it after its answer ([probe](../../docs/probe.md)).
- `respond` takes the largest number of items that the request may have, as a
  listener does. In C it is `kmip_respond_within`.
- A shortcut for each operation that had none, with the arguments of the call of the
  Rust client: *Hash*, *Check*, *Encapsulate*, *Re-certify*, *Derive Key* and the
  others ([shortcuts](../../docs/shortcuts.md)).
- The socket of a connection that came in to a listener, before its TLS handshake, for
  an option that the listener has no setting for
  ([what each language has](../../docs/languages.md#notes)).
- The trace says of a cancelled call whether it is certain that nothing of it was sent
  ([diagnostics](../../docs/diagnostics.md)).
- An asynchronous transport of the program can say how long an exchange may take
  when its call does not. It was always 120 seconds, which is still the default
  ([time limits](../../docs/configuration.md#timeouts)).
- Revocation lists from several files, each read again for each connection: `crl_files`, in the form of each
  language, beside `crl_file`, in the options of a client, of a pool and of a listener. Rust had it
  ([revoked certificates](../../docs/tls-recipes.md#revoked-certificates)).
- `HeaderFields.Or`, as each language writes it, puts the fields of a request header over others, field
  by field, as `Settings` does.
- A link of KMIP 3.0 to the *Name* of an object: it is made from an identifier of any kind, and read with
  its kind. Before, one to a name was read as if it were to an identifier
  ([what each language has](../../docs/languages.md)).
- The *Object Type* of an item that is a managed object, read from its tag, as Rust, C and C++
  have it: `objectType`, as each language writes it.
- `Structures.AttributeReference` of a vendor attribute, by its name.

### Changed

- Breaking: the probe refuses fields for the header (`header_fields`, in the form of each language)
  in its connection, as it does every other setting that is not for it. They were ignored.
- Breaking: the library inside the package comes before one installed on the system, which is the
  last looked for. A program that uses the installed one names it, with `KMIPKIT_LIBRARY` or
  `Kmip.LoadLibrary`
  ([docs/csharp/install.md](../../docs/csharp/install.md#finding-the-native-library)).
- Breaking: on Windows `kmipkit_c.dll` is not looked for in `PATH`: next to the program and in
  `System32` only. Name it if it is elsewhere. OpenSSL's DLLs, for a library that needs them, may
  still be there.
- Breaking: in a program with more rights than who started it (setuid, setgid, or a file with
  capabilities) `KMIPKIT_LIBRARY` and `KMIPKIT_OPENSSL` are not read: whoever started it chose
  its environment. It calls `Kmip.LoadLibrary`.
- Breaking: a message with more than 262,144 items is refused, unless `MaxMessageSize`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `TtlvProblem.TooManyItems` reports it for TTLV.
- Breaking: `Item.Describe()`, `Item.ToString()`, a trace and a preview hide a text or a
  number whose meaning KMIP does not define, as `(hidden)`: the value of a vendor's
  attribute, and what is under a tag that is not KMIP's. The message as it arrived has
  them ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `RewrapFile` that is a link to another file than the source is an error:
  give that file. In place, the path is followed once: the file that is read is the one that is
  replaced, whatever the path leads to by then. On Unix, if another file has taken its place when
  it ends, that file is left as it is and the call fails ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope.OpenFile`, `RewrapFile`, `RewrapFiles` and `Envelope.InfoFile` take regular
  files. A pipe or a device is an error (`ErrorKind.Configuration`), and is not waited for:
  `OpenStream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `ErrorKind.Configuration` for a link and, on Unix, for a file of another user or that others can
  write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`CheckUse`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes (`CrlFile`
  or `CrlPem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless `HandshakeTimeout` says
  otherwise. It was the `timeout` of the listener, also when that is longer, or none.
- Breaking: a message that the program encoded itself is refused, and not sent, if the call has an option for an
  answer that the library reads: `Match`, which compares its identifier, or `Keep`, which keeps the attributes that
  cannot be read. They were ignored. `Off` and `Fail` are taken, since that is what happens anyway.
- Breaking: a call over a transport of the program fails with the kind of the library's error
  that the transport throws, if it is one that a connection fails with: a time-out, TLS, HTTP,
  or an answer that is not KMIP. If it throws the time-out of the platform (`TimeoutError`,
  `SocketTimeoutException`...), the kind is a time-out, as in Rust. It was a lost connection
  whatever the transport threw, and any other error still is
  ([upgrading](../../docs/upgrading-to-1.6.0.md#in-every-language)).
- A file of a vendor that is refused says all that is wrong, and not only the first thing, each with its
  line, what it must be and an example.
- The documentation of the tags and values of a vendor says their type, their versions and what they are, as
  that of its attributes did.
- The text of an item or a message for a person is cut at 1 MiB, and its last line says
  how many items are not shown whole.
- `Client.Serve`, `Connection.Serve` and `Kmip.Respond` answer a server with at most the
  bytes its *Maximum Response Size* says, and at most those of a message they would read
  (never fewer than 64 KiB). The first request whose answer does not fit is refused with
  *Response Too Large*, and those after it are neither performed nor answered.
- `Listener.Accept` makes the handshakes of several servers beside each other: one that connects
  and says nothing does not hold up the others. Closing the listener closes the ones under way
  instead of finishing one of them.
- `Telemetry` measures a *Result Reason* that KMIP does not name as `_OTHER`, since the server chooses its
  number: a backend keeps a series for each value. The activity still has the number
  ([docs/telemetry.md](../../docs/telemetry.md#names)).
- `ClientOptions.ToString()` shows `HttpsPath` without its query, which may hold a token.
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- `KmipException.NothingWasSent` is false for a request that is refused before it
  is sent if the call had sent others: `Client.Retire`, `Envelope.Rewrap` or a transfer, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- `Client.TlsDetails()` gives the version, the cipher suite and the group of one connection, also over
  a transport that connects again meanwhile.
- An error of the kind Configuration of a signing key, an envelope, a wrapping for a cloud or a transfer no
  longer says that nothing was sent: it may come after the server was asked, as when a signature cannot be
  checked here. An error that comes before any request does not say it either.
- The text of an answer that cannot be read does not end at a zero byte in it, which is
  written U+FFFD.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `Attributes.VendorAttribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- The working directory is not searched for the library, not even for a name without a directory
  in `KMIPKIT_LIBRARY` or `Kmip.LoadLibrary`: write `./libkmipkit_c.so` for one there.
- `SealedInfo.ToString` is one line: a control character of the key that the data names is escaped.
- `Envelope.ClearDataKeys` does not wait behind a setting that waits for the calls running: a
  stream that stopped does not hold it.
- A transfer does not copy an *Alternative Name* of the source that is the mark of another
  transfer (`kmipkit-transfer:`): it is reported under `lost`.
- A transfer without its journal looks for what is archived or destroyed in the target too, so
  that what somebody destroyed there is not made again. If the target refuses to, has too many
  to read each, or gives a list that may not be whole, a note of the report says so.
- In the table of a transfer, what a spreadsheet would run as a formula has a `'` before it also
  after blanks, a `;`, a tab or the end of a line inside a cell; and an object with a zero
  character in one of its identifiers has no line, since it would be read as another: it is in the
  JSON.
- An object of the report of a transfer with a zero character in one of its identifiers is given
  without that identifier, and the reason says why.
- A transfer of an object with thousands of attributes no longer takes long to compare them,
  and a server that lists more than 64 MiB of identifiers is reported as one whose list does
  not end.
- The error of a request that was sent, and could not be sent again after the connection was lost,
  is that of the attempt that may have reached the server: `KmipException.NothingWasSent` is false
  for it.
- `Listener.Accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- `ListenerOptions` prints the path of HTTPS without its query, which may have a token.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `RequestedIdentifier`
  and `AnsweredIdentifier` of `ErrorValues` are
  whole, as before ([docs/csharp/errors.md](../../docs/csharp/errors.md)).
- A message or a hint of more than 4096 characters, which none of the library's
  own has, stays as it is: the names in it are not rewritten in those of C#.
- An exception of a handler or of a trace is one line of `System.Diagnostics.Trace`, and an identifier
  one line of the `ToString()` of what has it: a line break or another control character is written as
  an escape (`\n`).
- A credential that the options gave can be taken away whatever version of KMIP was agreed on, also a
  *Password* credential with a salted password.
- Reading the items inside a large item one by one takes time in proportion to
  how many there are.
- Each problem in the error of a profile or a vendor table that is refused is on one line, whatever
  the keys of the file have in them.
- `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` are not read in a program with more rights than who started it: one that is
  setuid or setgid, or whose file has capabilities. Such a program turns its logs on by itself
  ([docs/diagnostics.md](../../docs/diagnostics.md#the-librarys-logs)).
- What a run or a cleanup of the probe says of a server (its problems, why an object may be left, what *Destroy*
  answered) is one line, whatever the server put in its *Result Message*: a control character is written as
  an escape (`\u{a}`).
- The command of the probe ends with Ctrl-C while no server has answered its `--cleanup`; and a cleanup, also from
  a program, asks a server that opens connections and answers nothing 13 times at most.
- A line of the log about a failure has 8,192 characters of its message at most, and says how many
  there are: the error has it whole.
- The errors of wrapping a key for a cloud (BYOK) have the first 128 characters of an identifier
  that the KMS says.
- The name of the server is looked for in the same places of its certificate with every version of OpenSSL.
  With OpenSSL 4.1 or later, a certificate that has it only in the *Common Name* was refused, and with an older
  one it was not.
- An answer that says an operation is pending, without the *Asynchronous Correlation Value* that KMIP
  requires, is an invalid response, and not a refusal of the server: the operation may still be done. A
  transfer does not ask for the object again after such an answer.
- With a connection for each request, the connection is also closed after an answer that cannot be read or a
  request that cannot be written. It stayed open for the next request.
- In a batch, the check that an answer is about the object of an earlier request compares the *References* of
  KMIP 3.0 too, as that of a request alone did.
- An error no longer says that nothing was sent when something may have been: of the task that answers the
  requests of a server, once the roles were exchanged; and of connecting, when an attempt that asked for the version
  of KMIP lost its answer and the next could not connect.
- A request of a server that its version of KMIP does not have, such as a *Ping* in KMIP 2.0, is refused by
  itself with *Operation Not Supported*, and the others of its batch are answered as they went. The whole
  message was answered with one *General Failure*, even if some had been performed. The same happened if the
  answer to one could not be written.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the package, which macOS and Windows use, and Linux where the system has none, is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at. The fix is in the native library, which the
  package carries: one of your own has to be `kmipkit_c` 1.5.1.

## [1.5.0] - 2026-12-27

### Added

- *Message Extensions*: `Call.WithMessageExtension`
  send them with a request, `Batch.MessageExtensions` with one request of a batch, and
  `Response.MessageExtensions` has those of the answer that are not critical
  ([docs/csharp/vendors.md](../../docs/csharp/vendors.md#message-extensions)).
- `Kmip.LoadVendor` and `Kmip.LoadVendorText`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/csharp/vendors.md](../../docs/csharp/vendors.md#defining-your-own-vendor)).
- A vendor attribute by its name, the pair of its vendor and its name: `Item.VendorAttribute`,
  `Attributes.AddVendorAttribute` and `WithVendorAttribute` of a call set one,
  `("example", "tier")` in
  `GetAttributes(id).WithAttribute(..)` and `DeleteAttribute` serves to
  ask for it and delete it, and
  `Attributes.VendorAttribute` reads its value. The value is a C#
  value
  ([docs/csharp/vendors.md](../../docs/csharp/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `Cosmian.Attribute.RequestedValidityDays`.
- The example `ConfigSecretExample`: a function to copy that reads a password of the
  program's settings from the KMS when it starts, without the package `KmipKit.AspNetCore`
  ([docs/csharp/keys.md](../../docs/csharp/keys.md#a-secret-for-the-programs-settings)).
- `BatchResults.Error(receipt)`: the error of one request, or null, without
  throwing it.
- `Batch.WithValuesAsGiven()`: that of a `Call`, for the requests added after.
- `ClientOptions.Version` and `WithVersion`: the KMIP version to speak, without asking
  the server.
- `ClientOptions.CaFiles` and `ListenerOptions.CaFiles`: more files of authorities,
  beside `CaFile` ([settings](../../docs/csharp/settings.md)). They need `kmipkit_c`
  1.5.0.
- `ListenerOptions.AcceptTimeout` of `TimeSpan.Zero`: `Accept()` does not wait. It was
  refused.
- `Connection.Receive()` and `Reply(response)`: answering the requests of a server one
  by one. `Kmip.Respond` with a time and limits: the time of the response and the
  limits of the request.
- A function of a handler can close its own `Connection`, and `ClosedHere` of an error
  says that the program closed the connection, and that it was not lost.
- A transport of the program says the limits of what it receives (`MaxMessageSize` and
  `MaxDepth` of `IResponder`), and an asynchronous one is told the limit of a call
  (`LimitNextExchange`).
- The probe takes `MaxMessageSize` and `MaxDepth` of its connection.
- `Connection.Encoding`: the encoding of the last request of a connection, which over
  HTTPS each request chooses. `ListenerOptions.HandOverUnreadable`: the program is told
  of a request over HTTPS whose JSON or XML cannot be read, and answers it with `Reply`.
  Both need `kmipkit_c` 1.5.0.
- `Incoming.ReadExactly(length)`: reads what comes before the TLS handshake of a server that
  connected, the header of a balancer that says who it is, within the time of the handshake
  ([docs/csharp/server-requests.md](../../docs/csharp/server-requests.md#behind-a-balancer)).
- `ClientOptions.CrlPem`: the revocation lists in memory, beside `CrlFile`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `ClientOptions.CheckTls`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `ErrorValues.Setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `AsyncPool.GetAsync` and `AsyncClient`: one connection of an `AsyncPool`, for several
  requests that go over the same one. It is a pool of one connection, with every method of
  one. A wait that is cancelled loses no connection
  ([concurrency](../../docs/csharp/concurrency.md#keeping-one-connection)).
- `Client.Exchange` and `AsyncPool.ExchangeAsync`: send a message that the program encoded
  itself, in TTLV, through the connection of the library, and give the answer as it is.
  The credentials of the client are not added
  ([requests](../../docs/csharp/requests.md#a-message-already-encoded)).
- `SendOperation`, `SendOperationAsync` and `Batch.AddOperation` take the number of an
  operation of KMIP too, for a payload the program writes itself
  ([requests](../../docs/csharp/requests.md#a-payload-you-write-yourself)). It was refused
  before.
- `Batch.WithKeepPayloads(true)`: `BatchResults.Payload` gives the payload of every answer
  of the batch, those that were read too. Off by default
  ([batches](../../docs/csharp/batches.md)).
- `Kmip.FipsState()`: whether OpenSSL's FIPS module is in use by the native library, and which: the
  version of OpenSSL, whether `fips=yes` is asked for by default, and the name and version that the
  provider gives itself. It needs `kmipkit_c` 1.5.0 ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `Envelope.WithSuite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  It needs the C library 1.5.0.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `ClientOptions.SignatureAlgorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)). It needs `kmipkit_c` 1.5.0.
- `ClientOptions.CrlFile`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)). It needs `kmipkit_c` 1.5.0.
- `Pool.Send(request, call)`: one request without taking a client. The pool takes one for
  it and has it back at the end.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: `Tag`, `ParentTag`, `ExpectedTag`, `ExpectedType` and `FoundType` of `ErrorValues` are a
  `uint?`: null is what the failure does not say. It was 0.
- Breaking: the names of a product are inside its class by kind, as in Python and Node.js:
  `Cosmian.Tag.CertificateAttributes` and `Cosmian.CryptographicAlgorithm.Covercrypt`, where they were
  `Cosmian.TagCertificateAttributes` and `Cosmian.CryptographicAlgorithmCovercrypt`. The class
  `CosmianCertificateAttributes` is `Cosmian.CertificateAttributes`
  ([vendors](../../docs/csharp/vendors.md)).
- Breaking: `WithName` of `CreateKeyPairCall` takes a name for each key:
  `.WithName("signing", "verifying")`. `WithName(string)` of the other shortcuts is now in
  `NamedCall`.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `HttpsPort` of `ProbeOptions` is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: a batch is sent once. After it was sent, adding to it, changing it and
  sending it again throw a `KmipException` of the kind of an invalid request: make
  another with `client.Batch()`, and set its options again. It was left empty, to be
  filled again. If the exception says that nothing was sent
  (`KmipException.NothingWasSent`), the batch keeps its requests and can be sent again:
  do not add them again.
- Breaking: a request that the KMIP version of the connection does not have, or that
  cannot be written, is refused by `Batch.Add` and `Batch.AddOperation`, and the batch
  keeps the others. It was refused when the batch was sent, and the others were lost.
  Catch it where the request is added.
- Breaking: `ClientOptions.Port` is a `ushort?`, null by default, which is 5696. A 0 is
  refused, in `WithPort` too. A program that reads it writes `options.Port ?? 5696`,
  and one that gave the probe its connection with `WithPort(0)` writes `WithPort(null)`.
- Breaking: compile again a program made with 1.4.0: `WithPort` takes an `int?` and
  `Kmip.Respond` has more parameters, all optional, which are other methods for one that is
  already compiled. Where `Kmip.Respond` is given as a delegate, write
  `(handler, request) => Kmip.Respond(handler, request)`.
- Breaking: a list of one version in `ClientOptions.Versions` asks the server whether it
  has it, as a longer one does. To speak a version without asking, write
  `WithVersion(KmipVersion.V2_1)`.
- Breaking: `Retry.Backoff` is 2 by default, and `WithBackoff(0)` is refused.
  `Retry.MaxDelayMs` is a `ulong?`, null by default, and `MaxDelay(TimeSpan.Zero)` is no
  wait. A `Retry` without attempts that says anything else is refused when connecting.
- `Client.Version`, `AsyncPool.Version`, `Listener.Port` and `Listener.Address` are
  given after closing too.
- Breaking: `FromPoll` of a response takes the version of the connection too, and reads
  the answer of a *Poll* in that version and in no other: write
  `CreateResponse.FromPoll(client.Poll(request), client.Version)`. It needs `kmipkit_c`
  1.5.0.
- Breaking: it needs `kmipkit_c` 1.5.0 or newer, whose ABI is 2, and refuses an earlier
  one when it loads it. The package brings its own; a library of your own has to be of
  the same release or newer.
- `==` and `!=` of two `Id` compare what they are, as `Equals`: they compared whether they
  were the same object.
- Breaking: `HttpsPath` turns HTTPS on by itself, as in Rust, in a client and in a listener.
  A path without `Https` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- Breaking: `OnMessageExtension` of the handler is `OnMessageExtensions`, called once
  for each request with all its *Message Extensions*, and gives a list of those to
  answer with. Rename it, look at each of what it is given, and refuse with
  `ResultReason.UnknownMessageExtension` only if one it does not understand is critical.
  It needs `kmipkit_c` 1.5.0.
- Breaking: a `KmipException` of the kind `ErrorKind.Configuration` that a transport of
  the program throws says that nothing was sent: the call fails with that kind and
  `NothingWasSent`, and the transport stays open for the next one. For a transport whose
  connection is lost, throw any other exception.
- Breaking: `TlsDetails` of a transport of the program is asked each time the client or
  the pool is asked, and not once. It has to be ready to answer at any time.
- Breaking: `ErrorValues.TtlvProblem` is the number of a problem that only a newer
  library knows, without a name. It was null, which now is only no problem. A `switch`
  over it needs a `default`.
- Breaking: `Envelope.Key` and the `PrivateKeyId` of `KmipRsa`, `KmipECDsa` and `KmipEd25519` are
  an `Id`: write `envelope.Key.Text` where a text is needed.
- Breaking for a program that was compiled with 1.4.0: `Envelope`, `JwsKey`, `KmipRsa`,
  `KmipECDsa`, `KmipEd25519` and `Byok.Wrap` take an `Id`. Compile it again; a `string` is
  still taken. They, and `Retire`, take a *Reference* of KMIP 3.0 too. `Retire` with a place in a
  batch fails when it is sent, with `InvalidRequest`, and no longer with an
  `ArgumentException` before.
- Breaking: the checks for a `kmipkit_c` older than 1.5.0 are gone: the package needs ABI 2, which no earlier
  library has. A `NotSupportedException` for the library is only for one built without the asynchronous pool or
  the probe. A program that caught it to do without a newer function takes that out.

### Fixed

- A `ClientOptions.PoolWait` of `TimeSpan.Zero` does not wait for a connection. It waited one
  millisecond.
- `AsyncPool.Over` closes the transport too when it refuses it, as for an `Encoding` that is not one.
- The probe measures the names of a vendor's extensions also on a server that makes its key
  pairs *Active*, and refuses to activate them again with *Wrong Key Lifecycle State*. It gave
  up there, and left that setting unmeasured.
- A transfer that goes on says that an object it had moved is destroyed in the target, and
  does not make it again, also if the target keeps the record of what is destroyed, as KMIP
  2.1 §6.1.15 says. It read that record as an object that is there.
- Envelope encryption, and with it the blind index and the encrypted fields, tells the server
  the *Tag Length* and the *IV Length* of AES-GCM each time it wraps or unwraps a data key, as
  KMIP 2.1 §4.16 says. A server that held to it refused the request. What was sealed before
  opens as before.
- In JSON and XML, `TextReading.Lenient`, the default, also reads the name of a tag that differs from
  KMIP's only in underscores or in upper and lower case, and the name of a value in any case.
  Cosmian KMS writes `CertificateSubjectCn` for `CertificateSubjectCN`, and the whole answer
  about a certificate was refused. `Strict` still refuses it, and what is written does not
  change ([docs/profiles.md](../../docs/profiles.md#how-a-response-is-read)).
- A transfer of keys to a server that does not find by *Alternative Name* asks each object
  of the target only for that attribute, and asks for all of them only if no object gives one.
  An object whose answer cannot be read no longer stops the transfer of the others: a note of
  the report says how many there are
  ([docs/transfer.md](../../docs/transfer.md#stopping-and-going-on)).
- A listener over HTTPS answers `400 Bad Request` to a head it cannot read, and `413
  Content Too Large` to a body over the limit, before it closes the connection: it was
  closed with no answer.
- If OpenSSL fails to make the SHA-256 of the context of an envelope, or of a key for the `kid` of a
  JWS key, the call fails. The failure was ignored, and the hash was whatever was in memory.
- Streams sealed at the same moment could pass the limit of `WithReuseDataKeyBytes` together.
  Nothing shares the data key of a stream until it ends now: of several at once, each asks the KMS
  for its own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is an error of kind `Configuration`. It was `Integrity`, as if the data had been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `SealFile`, `OpenFile` or `RewrapFile` replaced the target and only writing the rename to the
  disk fails (Unix), the error says that the target was replaced. It said that it cannot be written.
  `RewrapReport.Failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `CreateResponse.FromPoll(polled)`, and of every response: the answer of *Poll*, read as the response
  of the operation polled, in place of a list of items
  ([docs/csharp/operations/poll.md](../../docs/csharp/operations/poll.md#basic-example)).
- `Client.SendOperation`, `AsyncPool.SendOperationAsync` and
  `Batch.AddOperation`: an operation of a vendor (`0x80000000` to `0x8FFFFFFF`)
  by its number and the fields of its payload
  ([vendors](../../docs/csharp/vendors.md#operations-of-a-vendor)).
- `HeaderFields`, in `ClientOptions`, `Call` and `Batch`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/csharp/settings.md#the-fields-of-the-request-header)).
- `Batch.WithAnyOrder`: lets the server perform the requests of a batch in any
  order (KMIP 2.0 and 2.1).
- `Batch.Extensions(receipt, fields)`: fields of a vendor for one request of a
  batch, as `Call.WithExtension` gives them to one sent alone.
- `Attributes` has a method for each of the 122 attributes of KMIP, to add it
  (`AddActivationDate`, `AddUsageLimits`...), and what reads it (`ActivationDate()`, `UsageLimits()`...), with
  no tag
  ([docs/csharp/requests.md](../../docs/csharp/requests.md#every-attribute-by-its-name)).
- The namespace `KmipKit.Types`: a class for each structure of KMIP (`UsageLimits`,
  `KeyWrappingSpecification`, `SplitKey`, `OpaqueObject`, `Digest`, the transparent keys,
  every credential...), with a property for each field. `ToItem()` makes the item a request
  takes and `Of(Item)` reads the one of a response. `CryptographicParameters` is one of them
  now: it is read from an item too, `Equals` and `GetHashCode` compare its fields, where they
  compared the object, and `ToString` says what they are.
- `ProtocolVersion.ToItem()`: the item that *Discover Versions* takes.
- `KmipEd25519`: an Ed25519 private key that stays in the KMS. .NET has no class for one,
  so it is a type of KMIPKit: it signs data and, with its `X509SignatureGenerator`,
  certificates and revocation lists, and from .NET 10 on the requests and certificates
  of its own key
  ([docs/csharp/platform-keys.md](../../docs/csharp/platform-keys.md#ed25519)).
- `ClientOptions.Credentials` and `WithCredential(Item)`: credentials of any type (device,
  attestation, one-time password, ticket...) sent by every connection made with the options,
  those of a `Pool` or an `AsyncPool` included.
- `Item.Decode(encoding, bytes, naming, maxMessageSize, maxDepth)`: an item read within
  limits of the program's own, the most bytes and the deepest nesting;
  `Item.Describe(Naming)`: the text of an item with what is a vendor's by its name; and
  `ListenerOptions.VerifiesClients`, whether the options ask whoever connects for a
  certificate.
- `AsyncPool.TlsDetails()`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `Kmip.VendorTags` and `Kmip.VendorValues`: every tag and enumeration value
  that a vendor's product adds to KMIP, each a `VendorEntry`.
- `KmipException.Values`: what an error knows as values, an
  `ErrorValues`: the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- `Listener.Incoming()`, which gives an `Incoming` before the TLS handshake, and its `Handshake()`: a slow
  server holds no other; and `Listener.Address`, the whole address a listener is at
  ([docs/csharp/server-requests.md](../../docs/csharp/server-requests.md)).
- An `ITransport` may carry JSON or XML (`Encoding`), say its TLS details
  (`TlsDetails`) and limit one exchange (`LimitNextExchange`), and one that is also an `IResponder`
  carries the requests of the server for `Client.Serve`. `IAsyncTransport` has the first two.
  They need kmipkit_c 1.4.0.
- `Kmip.MessageLength`: the size of the TTLV message that starts with a header, for a transport
  that reads from a stream. It needs kmipkit_c 1.4.0.
- `Handler.OnMessageExtension`: reads the *Message Extensions* a server puts in its
  requests, and may answer them. It needs kmipkit_c 1.4.0.
- The trace of an `AsyncPool` runs in the `ExecutionContext` of the code that made the
  request, so the activity of the call is under that of the program, and every `AsyncLocal`
  is there. It had no parent. With `kmipkit_c` 1.4.0
  ([docs/csharp/telemetry.md](../../docs/csharp/telemetry.md)).
- `BatchResults.Payload` gives the payload of an answer of the batch that could not
  be read, as the server sent it, and not only of an operation of a vendor
  ([batches](../../docs/csharp/batches.md#each-request-has-its-own-outcome)).
- `KmipRsa.DecryptOaep(data, hash, maskHash)`: decrypts what was encrypted with OAEP and
  another hash in its mask, which `RSAEncryptionPadding` of .NET cannot say
  ([docs/csharp/platform-keys.md](../../docs/csharp/platform-keys.md)).
- The limits of an envelope as constants (`Envelope.DefaultSegmentSize`,
  `MinSegmentSize`, `MaxSegmentSize`, `DefaultReuseBytes`, `MaxReuseMessages` and
  `MaxReuseBytes`), and `Envelope.Key`, the identifier of the KMS key it seals with.
- `ErrorValues.Missing` and `Unexpected`: whether the item `Tag` is what the structure
  `ParentTag` lacks, or what does not belong in it.
- `Pool.ValidateRequest` and `Pool.PreviewRequest`: a request is checked, and shown, without a
  client of the pool and without a connection, as an `AsyncPool` does
  ([concurrency](../../docs/csharp/concurrency.md)).

### Changed

- A `CancellationToken` cancels a request of an `AsyncPool` that is under way, not only one that
  was not sent: the request is abandoned, and its connection closed. The inner exception of the
  `TaskCanceledException` is a `KmipException` of the kind `Cancelled`, whose `NothingWasSent` says
  whether the request had not left.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- A null inside a list of texts or of bytes is a `KmipException` of kind
  `InvalidArgument`. It was sent as an empty value.
- A null `byte[]` given to `Envelope.Seal`, `Open`, `Rewrap` and `Info`, `JwsKey.Sign`
  or a `BlindIndex` is an `ArgumentNullException`. It was taken for an empty one.
- A `Retry` whose delay is above zero and below a millisecond waits one, not none.
- What a trace throws is written to `System.Diagnostics.Trace` as `a trace failed; the
  call goes on`. It was dropped.
- A function that a call of an `Envelope` calls (a stream it reads or writes, the
  trace of the client) can use that envelope, and changing its settings from there
  fails with `InvalidOperationException`, as the documentation says. Both failed
  with `LockRecursionException`.
- `KmipRsa.TryDecrypt` erases the copy of the plaintext it makes. It was the one of
  `RSA`, which leaves that copy in memory.
- A *Rotate Name* given as an item is sent in the form of the connection's version,
  whichever form it was written in (the text of KMIP 3.0 or the structure of KMIP 2.1),
  as a *Name* is: it was refused when the two differed.
- A request message whose *Credential* is of a type for which KMIP gives no structure
  (any but Username and Password, Device, Attestation, One Time Password, Hashed
  Password and Ticket) is read whatever its *Credential Value* is, and the value is kept
  as it came: one that was not a structure was refused, and the whole message with it.
- A listener on macOS does not fail with an error of the connection when a server is
  gone just after connecting: it is the handshake of that connection that fails, as on
  the other systems.
- `SetTrace(null)` removes the trace in the library as well: an empty one stayed there,
  for which the text of every exchange was still made.
- `client.TlsDetails()`, with a connection for each request, gives what TLS agreed on for
  the last one, closed after its request: it gave `null`, because no connection is open
  between requests.
- `Envelope`, its `Info` and its `InfoFile`, with a `kmipkit_c` 1.0.0 of your own, throw
  `NotSupportedException`, which says the release that has them, as everything else that
  came later: it was `EntryPointNotFoundException`.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- Moving keys between servers refuses a wrapping key whose *State* cannot be read: it was
  taken for an *Active* one.
- The hint of a refused connection says that HTTPS may be on another port, not that it
  usually is: KMIP asks for 5696 for both.
- When OpenSSL cannot check here a signature that the server made, the error says so (its kind
  is that of a configuration), and not that the server's signature is wrong. The signature is
  not given, as before.
- The answer of a transport of the program is refused by its size, over 16 MiB, before the
  library copies it, not after.
- An ECDSA signature is checked by the provider of OpenSSL in use, as the others are: with
  its FIPS provider on, the check went round it. What it answers is the same.
- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md).
- `Envelope.WithReuseDataKey` and `WithCacheDataKeys`: a time above zero and below a
  millisecond is one millisecond. It was zero, which turns the setting off.
- `Envelope.RewrapFiles`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was there with its last error only. With
  `kmipkit_c` 1.4.0.
- A header whose KMS key identifier has a zero byte is not sealed data
  (`ErrorKind.Integrity`), and no envelope seals with such a key: C text cannot hold it,
  so what named the key was another text there. With `kmipkit_c` 1.4.0.
- An item that was read with a zero character in a text can be written again. It was refused,
  as C text cannot hold it. The text fields of a request still refuse one.
- The documentation of `Batch.Send` says that a batch that was sent is empty and keeps its options
  for the next one.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. With `kmipkit_c` 1.4.0.
- The depth and the number of attributes of an XML are looked at before it is parsed. With `kmipkit_c` 1.4.0.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `WithReuseDataKey` and the native library of this release, a data key seals 1 GiB
  of data at most (`Envelope.WithReuseDataKeyBytes` changes it): at most one more
  *Encrypt* for each GiB. And more than 2^32 messages count as 2^32.

### Added

- `Transfer.Run`, with `TransferOptions`, `TransferReport` and `TransferredObject`: moves the
  keys and other objects of a KMIP server to another, wrapped on the way, with a
  rehearsal, a run that can be stopped, a report and the table of old and new
  identifiers ([docs/csharp/transfer.md](../../docs/csharp/transfer.md)). Of the real servers, it has run
  on Cosmian KMS and Utimaco ESKM.
- `Byok.Wrap` and `Cloud`: takes a key of the KMS to AWS KMS, Azure Key Vault or
  Google Cloud KMS, wrapped by the KMS in the file that the cloud imports
  ([docs/csharp/byok.md](../../docs/csharp/byok.md)).
- `KmipRsa` and `KmipECDsa`: a private key that stays in the KMS as an `RSA` or an
  `ECDsa`, for certificates, requests and whatever takes one to sign. `SslStream`
  does not: the page says why, and what to use
  ([docs/csharp/platform-keys.md](../../docs/csharp/platform-keys.md)).
- `JwsKey`: signing JSON Web Tokens with a private key that never leaves
  the KMS, and publishing its public key as a JWK Set. The signature is as JWS
  writes it and checked before it is given; the example has the signer for Microsoft.IdentityModel
  ([docs/csharp/jwt.md](../../docs/csharp/jwt.md)).
- `BlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Its key is made once, kept sealed by the envelope, and used
  in memory: no call to the KMS for each value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- `Envelope.WithReuseDataKeyBytes`: how many bytes of data a data key reused by
  `WithReuseDataKey` seals, 1 GiB unless told otherwise. No setting makes a data key
  seal more than 2^32 messages or be shared for more than 1 TiB.
- `Envelope.ClearDataKeys`: erases the data keys kept by `WithReuseDataKey`
  and `WithCacheDataKeys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/csharp/envelope.md](../../docs/csharp/envelope.md)).
- `Transfer`, `Byok`, `KmipRsa`, `KmipECDsa`, `JwsKey`, `BlindIndex`,
  `Envelope.WithReuseDataKeyBytes` and `Envelope.ClearDataKeys` need a kmipkit_c of 1.3.0 or
  later, which the package has inside: with an older one of yours only they fail.
- `Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, `Mac` and `MacVerify` of a `Client` and an
  `AsyncPool` take an `OperationData` too: the output of an earlier request of a batch
  ([docs/csharp/shortcuts.md](../../docs/csharp/shortcuts.md)).
- `Send(cancellationToken)` of the shortcuts and of `Retire` of an `AsyncPool`, and
  `Batch.SendAsync(cancellationToken)`: a token cancelled already gives a cancelled task,
  and nothing is sent, as the `*Async` methods do
  ([docs/csharp/concurrency.md](../../docs/csharp/concurrency.md)).
- `Envelope.IsClosed`, as the other objects have it.
- `Kmip.LibraryPath`: the file the native library was loaded from.

### Fixed

- `Connection.Peer` and `Connection.PeerCertificate` answer inside a function of the
  handler, where they threw, in another thread while `Serve` runs, where they waited for
  it, and once the connection is disposed.
- `Envelope.Dispose` from inside a callback of a call of that envelope throws
  `InvalidOperationException`, as the other objects do, and not
  `LockRecursionException`.
- `new Envelope(...)` that throws (a key that is null, a native library too old) no longer
  ends the process later, when its finalizer runs.
- The hint of an error of integrity names `Envelope.Accept()` and not the method of Rust
  (with the native library of this release).
- On Windows, sealing, opening or rewrapping a file does not fail at once if
  another program (a reader, a backup, an antivirus) has the file it replaces
  open: the replacing is tried for a second. After that it fails and leaves
  the file as it was. With the native library of this release.

## [1.2.0] - 2026-12-23

### Changed

A program that changes nothing sees this:

- With the native library of this release, a message on a connection of a
  listener that takes longer than 120 s from its first byte to its last ends
  the connection, unless `ListenerOptions.MessageTimeout` says otherwise, or
  its `Timeout` is longer or off.
- `Connection.Dispose` in another thread ends a `Serve` under way at once, with
  an error of kind connection, instead of waiting for it. With a native library
  older than 1.2.0 it waits, as before.
- A trace that prints every event prints one more line per call, the new
  `Call`.

### Added

- Metrics and traces: `EventKind.Call`, once per call when it ends, and
  `EventKind.PoolWaited` (a trace receives them: a `switch` over `Kind` needs a
  `default`); `Event` gets `Operation`, `DurationUs`,
  `ErrorKind` and `ResultReason`; `Pool.InUse` and `AsyncPool.InUse`.
  `Telemetry` makes metrics and activities of them with
  `System.Diagnostics`, named `kmipkit`, which OpenTelemetry for .NET
  exports ([docs/csharp/telemetry.md](../../docs/csharp/telemetry.md)).
- `Envelope.RewrapFiles`: moves sealed files to the envelope's KMS key in
  place; `RewrapReport` says how many were rewrapped or already done, and each
  file that failed with its exception. A stopped run goes on when it is run
  again.
- `ListenerOptions.MinimumTlsVersion`, `CipherList` and `CipherSuites`
  (`WithMinimumTlsVersion`, `WithCipherList`, `WithCipherSuites`): the
  oldest TLS a listener accepts and the cipher suites of TLS 1.2 and of
  TLS 1.3 it accepts, as `ClientOptions` has them. Unset, a listener
  behaves as before. They need the native library of this release: with
  an older one, giving them throws `NotSupportedException`.
- `ListenerOptions.MessageTimeout`: the longest a whole message may take on
  a connection of a listener, from its first byte to its last, received or
  sent; 120 s by default, negative for no limit. With an older native
  library, giving it is refused in the same way.
- `Call.ClientCorrelationValue` and `Batch.WithClientCorrelationValue`: the
  *Client Correlation Value* of a request header, a text a server may write
  in its logs. An older native library ignores it.

### Fixed

- With the native library of this release, `Envelope.RewrapFile` over a file
  that exists keeps its permissions, its owner and its group (on Unix), or
  fails and leaves it as it was if the system does not let the program: the
  file was its owner's alone afterwards, and of whoever ran the program. A
  target that is a link is followed instead of replaced.
- Sealing, opening and rewrapping a file write its directory to the disk after
  the rename (on Unix), so a power cut does not undo it. With the native
  library of this release.

## [1.1.0] - 2026-12-18

### Added

- Envelope encryption: `Envelope` seals bytes, streams and files here
  with a data key of their own that a KMS key protects, opens them,
  rewraps them for another KMS key, and `Envelope.Info` reads what sealed
  data says of itself ([docs/csharp/envelope.md](../../docs/csharp/envelope.md)).
  `ErrorKind.Integrity` (15): sealed data that does not open. Needs a
  library of 1.1.0 or later.
- The package carries the C library for linux-x64, linux-arm64, osx-arm64,
  osx-x64 and win-x64 (`runtimes/<rid>/native/`), with OpenSSL's licence: a
  program runs with the package alone. It is looked for last, after a
  library named, next to the program or installed on the system, and also
  when that one is of another ABI. On Linux the one linked to the system's
  OpenSSL 3 is tried first, and the one with OpenSSL inside when it does
  not load; `KMIPKIT_OPENSSL=system|bundled` forces one.
- `Kmip.OpenSslVersion`: the OpenSSL the library runs with. With a library
  older than 1.1.0 it throws `NotSupportedException`.

### Changed

- A library found next to the program, or by the system's loader, that is of
  another ABI no longer stops the loading: the package's own is used
  instead. One named by `KMIPKIT_LIBRARY` or `Kmip.LoadLibrary` still does.

## [1.0.0] - 2026-12-17

The first release of KMIPKit for C#, with everything the other languages have.
It needs .NET 8 or later and the library `kmipkit_c` 1.0.0 (`c-v1.0.0`, ABI 1)
or a newer one of that ABI, which the package does not carry
([installation](https://github.com/garaguv/KMIPKit/blob/csharp-v1.0.0/docs/csharp/install.md)).

### Added

- `Client`, with a method per operation of KMIP 2.0, 2.1 and 3.0, over TLS or
  HTTPS, in TTLV, JSON or XML, and the shortcuts of the other languages
  (`CreateAesKey`, `Encrypt`, `Retire`...).
- `AsyncPool`, the same operations as `Task`s that take a `CancellationToken`;
  `Pool`, connections shared by threads; and `Batch`, several requests in one
  message, with *Ephemeral* output (`Batch.Ephemeral`).
- `Profile` and `Settings`: what a server needs beyond the standard, per
  connection or per call; and `Probe`, which measures it and writes the
  profile.
- The request hook (`ClientOptions.RequestHook`), which sees each request
  before it leaves and sends, refuses or completes it. The package
  `KmipKit.Agility` applies its policies with it.
- The key exchange groups of TLS (`ClientOptions.Groups`), such as the hybrid
  post-quantum `X25519MLKEM768`, and what TLS agreed on (`Client.TlsDetails`).
- `Handler` and `Listener`, which answer what a server sends (*Put*, *Notify*,
  *Query*).
- `KmipException` and the exceptions under it, by kind and with a hint; the
  library's logs, which never show a key or a password; and traces.
- The constants of the specification (`KmipKit.Spec`) and of the vendors the
  library knows (`KmipKit.Vendors`).
- No dependency on another package, and nothing that keeps a program from
  native AOT.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/csharp-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-v1.0.0
