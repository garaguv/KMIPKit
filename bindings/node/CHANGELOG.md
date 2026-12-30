# Changelog of `kmipkit` (Node.js)

What changed in the npm package `kmipkit`, released as `node-vX.Y.Z`. The
format is that of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the versions follow [Semantic Versioning](https://semver.org/) as
[docs/releases.md](../../docs/releases.md) says.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, for `Profile.find`.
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

- `KmipError.unreadEncoding`: the encoding that an answer that cannot be read arrived in, kept or
  not.
- `Pkcs11ReturnCode`: the return codes of PKCS#11 (`Pkcs11ReturnCode.OK` is 0), for the
  return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `tape` and `TapeFormat`: the attributes of the key of a tape, as the
  *Tape Library Client* profile of KMIP asks. The barcode goes in an *Alternative Name*,
  and the KAD of the tape, as a text, in the *Application Specific Information* by which
  the key is found ([docs/node/tape.md](../../docs/node/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `loadVendor` and `loadVendorText` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `vendorValue` takes the tag of the vendor.
- `maxMessageItems` of `Options`, of `ListenerOptions`, of a `Transport` and of `DecodeLimits`: the largest
  number of items a message may have, counting each structure and each field, in TTLV, JSON and XML. 0 is the
  default: 262,144, or one for each 64 bytes of `maxMessageSize` if that is more.
  ([docs/node/settings.md](../../docs/node/settings.md))
- `ListenerOptions.serverNames`: the names of the servers that a listener accepts, host names or
  IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/node/server-requests.md](../../docs/node/server-requests.md#what-the-listener-accepts)).
- `ListenerOptions.crlFile` and `crlPem`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerOptions.maxHandshakes` and `maxHandshakesPerAddress`: how many servers may be between
  connecting to a listener and the end of their TLS handshake at once, 64 in all and 16 from one
  address unless told otherwise. A connection past either limit is closed, and the listener goes
  on.
- The sealed key of a blind index can be of one column: `BlindIndex.newKey` with a context makes
  it with the name of the column, and it opens for no other. One that opens for any, as every one
  of 1.5, is still read by `BlindIndex.open`, which says so in the logs; `BlindIndex.bindKey`
  seals it again for its column, with the same fingerprints, and `BlindIndex.openBound` takes no
  other ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The addon has what `kmipkit-agility` 1.6.0 calls in `kmipkit_agility_c` 1.6.0 to give an inventory
  a time limit.
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `crlFile` or `crlPem`. `disableTlsSessionReuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `Options.requireSubjectAltName`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is a `TlsError` that says so. Without it, as before, the *Common Name* of such a certificate counts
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
- A link of KMIP 3.0 to the *Name* of an object: it is made from an identifier of any kind, and read with
  its kind. Before, one to a name was read as if it were to an identifier
  ([what each language has](../../docs/languages.md)).
- The *Object Type* of an item that is a managed object, read from its tag, as Rust, C and C++
  have it: `objectType`, as each language writes it.

### Changed

- Breaking: the probe refuses fields for the header (`header_fields`, in the form of each language)
  in its connection, as it does every other setting that is not for it. They were ignored.
- Breaking: `item.equals` compares the tag, the type and the value of each item, as the other languages
  do, and not what TTLV writes. A *Big Integer* is its bytes: one made of `01` is not equal to the one
  read, `00 00 00 00 00 00 00 01`. To compare as before, compare `encode()`.
  Only a MAJOR version changes such an answer; this is an exception, decided by the owner of the project
  because nobody uses the library in production yet.
- Breaking: in a program with more rights than who started it (setuid, setgid, or a file with
  capabilities) `KMIPKIT_LIBRARY` and `KMIPKIT_OPENSSL` are not read: whoever started it chose
  its environment. It calls `loadLibrary(path)`
  ([docs/node/install.md](../../docs/node/install.md#how-the-library-is-found)).
- Breaking: a message with more than 262,144 items is refused, unless `maxMessageSize`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `TtlvProblem.TOO_MANY_ITEMS` reports it for TTLV.
- Breaking: `Item.describe()`, an item in `console.log`, a trace and a preview hide a
  text or a number whose meaning KMIP does not define, as `(hidden)`: the value of a
  vendor's attribute, and what is under a tag that is not KMIP's. The message as it
  arrived has them
  ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `rewrapFile` that is a link to another file than the source is an error:
  give that file. In place, the path is followed once: the file that is read is the one that is
  replaced, whatever the path leads to by then. On Unix, if another file has taken its place when
  it ends, that file is left as it is and the call fails ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope.openFile`, `rewrapFile`, `rewrapFiles` and `Envelope.infoFile` take regular
  files. A pipe or a device is an error (a `ConfigurationError`), and is not waited for:
  `openStream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it: a
  `ConfigurationError` for a link and, on Unix, for a file of another user or that others can
  write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`checkUse`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes (`crlFile`
  or `crlPem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless `handshakeTimeoutMs`
  says otherwise. It was the `timeout` of the listener, also when that is longer, or none.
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
- `Client.serve`, `Connection.serve` and `respond` answer a server with at most the
  bytes its *Maximum Response Size* says, and at most those of a message they would read
  (never fewer than 64 KiB). The first request whose answer does not fit is refused with
  *Response Too Large*, and those after it are neither performed nor answered.
- `Listener.accept` makes the handshakes of several servers beside each other: one that connects
  and says nothing does not hold up the others. Closing the listener closes the ones under way
  instead of finishing one of them.
- The adapter for OpenTelemetry measures a *Result Reason* that KMIP does not name as `_OTHER`, since
  the server chooses its number: a backend keeps a series for each value. The span still has the
  number ([docs/telemetry.md](../../docs/telemetry.md#names)).
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.
- The settings of TLS can be checked without a host, as in the other languages.

### Fixed

- `nothingWasSent` is false for a request that is refused before it
  is sent if the call had sent others: `Client.retire`, `Envelope.rewrap` or a transfer, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- `client.tlsDetails()` gives the version, the cipher suite and the group of one connection, also over
  a transport that connects again meanwhile.
- An error of the kind Configuration of a signing key, an envelope, a wrapping for a cloud or a transfer no
  longer says that nothing was sent: it may come after the server was asked, as when a signature cannot be
  checked here. An error that comes before any request does not say it either.
- The text of an answer that cannot be read does not end at a zero byte in it, which is
  written U+FFFD.
- A setting of a batch that is taken back after an attempt that sent nothing is not sent in the
  next one.
- What goes on by itself in a worker (`node:worker_threads`), as a central server of
  `kmipkit-agility`, ends with it as soon as no call of its own is in progress: any other call of the
  worker kept it.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `Attributes.vendorAttribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- Printing an `Item` or `Attributes` (`String`, `console.log`, `JSON.stringify`) makes no copy of what
  is inside a structure, and `children` and `getAll` copy only the items they give: `dispose()` of
  an item with a key leaves no other copy of it. An empty text is written `Comment=''`.
- Node.js is told how much memory an `Item` keeps in the library, so that it collects in time the
  large ones that nobody disposes of. It needs `kmipkit_c` 1.6.0
  ([docs/node/safety.md](../../docs/node/safety.md#closing)).
- The warning of a trace, or of another function of the program that the library only tells something,
  that throws has the text of what was thrown on one line: a line break or another control
  character is escaped.
- `sealStream` and `openStream` hear the errors of both streams from the start to the end: a source
  that fails before it is first read, and a target that tells its error after the write, fail the
  call.
- `sealStream` and `openStream` fail, and let the client go, when the target is closed while it
  takes the data.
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
  is that of the attempt that may have reached the server: `nothingWasSent` is false for it.
- `Listener.accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- The memory of the *Message Extensions* given to `onMessageExtensions` is freed when it
  returns, and not when the collector gets to it.
- The loop in the documentation of `Listener` goes on after a server that is not accepted, and
  after a connection that fails.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `requestedIdentifier`
  and `answeredIdentifier` of `ErrorValues` are
  whole, as before ([docs/node/errors.md](../../docs/node/errors.md)).
- A message or a hint of more than 4096 characters, which none of the library's
  own has, stays as it is: the names in it are not rewritten in those of Node.js.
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
- The settings of a client that was told to keep nothing of an answer that cannot be read say
  `keepUnreadAnswer: 0`, and can be given back. They said -1, which was refused.
- A `Retry` of no attempts whose other fields are given with their defaults is accepted, as in the other
  languages. It was refused.
- An empty list of extensions given to a request of a batch that was sent already is refused, as one that
  is not empty is.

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

- `Item.attributeReference`: the *Attribute Reference* of an attribute, by its tag or, for a vendor
  attribute, by its name, that *Adjust Attribute* and *Delete Attribute* take
  ([docs/node/requests.md](../../docs/node/requests.md)).
- *Message Extensions*: `messageExtensions` of a `Call`
  send them with a request, `Batch.messageExtensions` with one request of a batch, and
  `messageExtensions` of the response has those of the answer that are not critical
  ([docs/node/vendors.md](../../docs/node/vendors.md#message-extensions)).
- `loadVendor` and `loadVendorText`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/node/vendors.md](../../docs/node/vendors.md#defining-your-own-vendor)).
- A vendor attribute by its name, the pair of its vendor and its name: `Item.vendorAttribute` and
  `Attributes.addVendorAttribute` set one,
  `['example', 'tier']` in the `attributeReferences` of
  `getAttributes` and in `deleteAttribute` serves to
  ask for it and delete it, and
  `Attributes.vendorAttribute` reads its value. The value is a JavaScript
  value
  ([docs/node/vendors.md](../../docs/node/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `Cosmian.Attribute.REQUESTED_VALIDITY_DAYS`.
- `valuesAsGiven` of `BatchOptions`: that of a `Call`, for every request of a
  batch.
- `Options.version`: the KMIP version to speak, without asking the server.
- `Options.caFiles` and `ListenerOptions.caFiles`: more files of authorities, beside
  `caFile` ([settings](../../docs/node/settings.md)). They need `kmipkit_c` 1.5.0.
- `AcceptedConnection.receive()` and `reply(response)`: answering the requests of a
  server one by one. `RespondOptions`, for `respond`: the time of the response and the
  limits of the request.
- A function of a handler can close its own `AcceptedConnection`, and `closedHere` of an
  error says that the program closed the connection, and that it was not lost.
- A transport of the program says the limits of what it receives (`maxMessageSize` and
  `maxDepth`), and an asynchronous one is told the limit of a call
  (`limitNextExchange`).
- The probe takes `maxMessageSize` and `maxDepth` of its connection.
- The meter and the tracer of the adapter for OpenTelemetry have the version of the
  library.
- `AcceptedConnection.encoding`: the encoding of the last request of a connection, which
  over HTTPS each request chooses. `ListenerOptions.handOverUnreadable`: the program is
  told of a request over HTTPS whose JSON or XML cannot be read, and answers it with
  `reply`. Both need `kmipkit_c` 1.5.0.
- `Incoming.readExactly(length)`: reads what comes before the TLS handshake of a server that
  connected, the header of a balancer that says who it is, within the time of the handshake
  ([docs/node/server-requests.md](../../docs/node/server-requests.md#behind-a-balancer)).
- `crlPem`: the revocation lists in memory, beside `crlFile`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `checkTls`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `values.setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `AsyncPool.acquire` and `AsyncClient`: one connection of an `AsyncPool`, for several
  requests that go over the same one. It is a pool of one connection, with every method of
  one. A wait that is cancelled loses no connection
  ([concurrency](../../docs/node/concurrency.md#keeping-one-connection)).
- `Client.exchange` and `AsyncPool.exchange`: send a message that the program encoded
  itself, in TTLV, through the connection of the library, and give the answer as it is.
  The credentials of the client are not added
  ([requests](../../docs/node/requests.md#a-message-already-encoded)).
- `sendOperation` and `Batch.addOperation` take the number of an operation of KMIP too,
  for a payload the program writes itself
  ([requests](../../docs/node/requests.md#a-payload-you-write-yourself)). It was refused
  before.
- `BatchOptions.keepPayloads`: `BatchResults.payload` gives the payload of every answer of
  the batch, those that were read too. Off by default
  ([batches](../../docs/node/batches.md)).
- The addon answers `kmip_agility_connect_function`, with which a store of
  `kmipkit-agility` 1.5.0 asks for each connection.
- `fipsState()`: whether OpenSSL's FIPS module is in use by the native library, and which: the
  version of OpenSSL, whether `fips=yes` is asked for by default, and the name and version that the
  provider gives itself. It needs `kmipkit_c` 1.5.0 ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- The option `suite: 2` of `Envelope`, and its method `suite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  It needs the C library 1.5.0.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `Options.signatureAlgorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)). It needs `kmipkit_c` 1.5.0.
- `Options.crlFile`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)). It needs `kmipkit_c` 1.5.0.
- `Pool.send(request, call)`: one request without taking a client. The pool takes one for
  it and has it back at the end.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: a batch of an `AsyncPool` is sent only through that pool, or a client taken from
  it: through another it is an `InvalidArgument`, and nothing is sent. Another pool of the same
  KMIP version took it, and its server may be another. Make the batch with the pool that
  sends it.
- Breaking: `name` of `createKeyPair` is a name for each key:
  `name: ['signing', 'verifying']`. One text is a `TypeError` that says so.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `httpsPort` of the options of the probe is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: a batch is made by what sends it, `client.batch(options)` or
  `asyncPool.batch(options)`, and sent once. Sending it again, or adding to it then, is
  an `InvalidRequest`; it was sent again, and repeated every request. If nothing was
  sent, it stays as it was. A program writes `client.batch()` where it wrote `new
  Batch()`, which is a `TypeError` now, and makes another for more requests.
- Breaking: `batch.add`, its methods and `batch.addOperation` read the request at once:
  what the version of the connection does not have, or cannot be written, is thrown
  there, and no longer by `sendBatch`. A `Buffer` of the request is read too, and can be
  erased then. `valuesAsGiven` of a batch is for the requests added after it is set.
- Breaking: `port`, `timeoutMs`, `connectTimeoutMs`, `exchangeTimeoutMs` and
  `retry.backoff` of 0 are refused (`RangeError`), in `Options`, `Call`, `BatchOptions`
  and `ListenerOptions`. They were ones not given. Leave the field out for its default.
- Breaking: `keepUnreadAnswer: 0` keeps nothing, and a negative one is refused: write 0
  where a program had -1.
- Breaking: `poolWaitMs: 0` does not wait. It was the default, for ever: leave the field
  out. A wait of more than 24 days is that long.
- Breaking: `Retry.maxDelayMs: 0` is no wait, and a `Retry` without `attempts` that says
  anything else is refused.
- Breaking: a list of one version in `Options.versions` asks the server whether it has
  it, as a longer one does. To speak a version without asking, write `version:
  Version.V2_1`.
- Breaking: `Client.over` and `AsyncPool.over` refuse a version of 0: leave it out to
  ask the server.
- `Listener.address` is given after closing too.
- Breaking: `null` or `undefined` as the identifier of a shortcut
  (`client.destroy(null)`), and as its data unless the call gives a digest or says that
  it is a part, is a `TypeError`: it was sent without it, with a `DeprecationWarning`,
  and in a batch the server took the object of the request before. Write
  `Id.placeholder()`, and an empty `Uint8Array` for no data.
- Breaking: `fromPoll` of a response takes the version of the connection too, and reads
  the answer of a *Poll* in that version and in no other: write
  `CreateResponse.fromPoll(await client.poll(request), client.version)`. It needs
  `kmipkit_c` 1.5.0.
- Breaking: it needs `kmipkit_c` 1.5.0 or newer, whose ABI is 2, and refuses an earlier
  one when it loads it. The package brings its own; a library of your own has to be of
  the same release or newer.
- Breaking: `httpsPath` turns HTTPS on by itself, as in Rust, in a client and in a listener.
  A path without `https` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- A time in milliseconds may have a fraction, which is rounded up, as in Rust, Java, C#, Python
  and Go: 0.9 is 1 ms. It was an error before, and `NaN` and what is not a number still are
  ([settings](../../docs/node/settings.md)).
- Breaking: `onMessageExtension` of the handler is `onMessageExtensions`, called once
  for each request with all its *Message Extensions*, and gives an array of those to
  answer with. Rename it, look at each of what it is given, and refuse with
  `ResultReason.UNKNOWN_MESSAGE_EXTENSION` only if one it does not understand is
  critical. It needs `kmipkit_c` 1.5.0.
- Breaking: a `ConfigurationError` that a transport of the program throws says that
  nothing was sent: the call fails with one whose `nothingWasSent` is true, and the
  transport stays open for the next one. For a transport whose connection is lost, throw
  any other error.
- Breaking: `tlsDetails` of a transport of the program is asked each time the client or
  the pool is asked, and not once. It has to be ready to answer at any time.
- Breaking: `ListenerOptions.acceptTimeoutMs` of 0 does not wait: `accept` takes a
  server that has already connected, or fails with a `TimeoutFailure` at once. It was
  the default. For the default, 5 minutes, leave it out.
- Breaking: a `cryptographicLength` or a `qlength` of 0 is sent as a 0, in `keyBlock`,
  the keys and `cryptographicDomainParameters`. It was one not given: leave it out.
- Breaking for a type checker: `Envelope.key` and `KmipKey.privateKeyId` are a
  `string | Id`, as they were given: an `Id` only if it was given one. Write
  `String(envelope.key)` where a text is needed.
- `retire`, `Envelope`, `JwsKey`, `KmipKey.read` and `byok.wrap` take the `Id` the server
  gave, a *Reference* of KMIP 3.0 too, and not only a text.
- Breaking: the checks for a `kmipkit_c` older than 1.5.0 are gone: the package needs ABI 2, which no earlier
  library has. The code `ERR_KMIP_LIBRARY_TOO_OLD` is now `ERR_KMIP_LIBRARY_FEATURE`, and is only for a
  library built without the asynchronous pool or the probe: write that one where the program
  compares it.

### Fixed

- `Item.decode` reads the `Naming` it is given before it copies the data, so both are of the same
  moment.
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
- In JSON and XML, `TextReading.LENIENT`, the default, also reads the name of a tag that differs from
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
- Streams sealed at the same moment could pass the limit of `reuseDataKeyBytes` together. Nothing
  shares the data key of a stream until it ends now: of several at once, each asks the KMS for its
  own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is a `ConfigurationError`. It was `Integrity`, as if the data had been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `sealFile`, `openFile` or `rewrapFile` replaced the target and only writing the rename to the
  disk fails (Unix), the error says that the target was replaced. It said that it cannot be written.
  `RewrapReport.failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `CreateResponse.fromPoll(polled)`, and of every response: the answer of *Poll*, read as the response
  of the operation polled, in place of a list of items
  ([docs/node/operations/poll.md](../../docs/node/operations/poll.md#basic-example)).
- `Client.sendOperation`, `AsyncPool.sendOperation` and `Batch.addOperation`:
  an operation of a vendor (`0x80000000` to `0x8FFFFFFF`) by its number and the
  fields of its payload
  ([vendors](../../docs/node/vendors.md#operations-of-a-vendor)).
- `headerFields`, in `Options`, `Call` and `BatchOptions`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/node/settings.md#the-fields-of-the-request-header)).
- `BatchOptions.anyOrder`: lets the server perform the requests of a batch in
  any order (KMIP 2.0 and 2.1).
- `Batch.extensions(receipt, fields)`: fields of a vendor for one request of a
  batch, as `Call.extensions` gives them to one sent alone.
- `Attributes` has a method for each of the 122 attributes of KMIP, to add it
  (`addActivationDate`, `addUsageLimits`...), and what reads it (the properties `activationDate`, `usageLimits`...), with
  no tag
  ([docs/node/requests.md](../../docs/node/requests.md#every-attribute-by-its-name)).
- `types` (and `kmipkit/types`): each structure of KMIP by its fields, as a plain object
  (`usageLimits`, `keyWrappingSpecification`, `splitKey`, `opaqueObject`, `digest`, the
  transparent keys, every credential...). `types.usageLimits.toItem({ ... })` makes the item a
  request takes and `types.usageLimits.fromItem(item)` reads the one of a response.
- The addon has what `kmipkit-agility` 1.4.0 calls in `kmipkit_agility_c` 1.3.0.
- `Options.credentials`: credentials of any type (device, attestation, one-time password,
  ticket...) sent by every connection made with the options, those of a `Pool` or an
  `AsyncPool` included.
- `Item.decode(data, encoding, naming, limits)`: an item read within limits of the
  program's own, the most bytes and the deepest nesting; `item.describe(naming)`: the text
  of an item with what is a vendor's by its name; and `verifiesClients(options)`, whether
  the options of a listener ask whoever connects for a certificate.
- `AsyncPool.tlsDetails`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `vendorTags` and `vendorValues`: every tag and enumeration value
  that a vendor's product adds to KMIP, each a `VendorEntry`.
- `KmipError.values`: what an error knows as values, an
  `ErrorValues`: the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- `Listener.incoming()`, which gives an `Incoming` before the TLS handshake, and its `handshake()`: a slow
  server holds no other; and `Listener.address`, the whole address a listener is at
  ([docs/node/server-requests.md](../../docs/node/server-requests.md)).
- `KmipKey.decrypt`: what an RSA key of the KMS decrypts, with OAEP
  ([docs/platform-keys.md](../../docs/platform-keys.md#decrypting)).
- `Call.signal`: an `AbortSignal` that cancels a request of an `AsyncPool`; `retire`, `sendBatch` and
  `detectProfile` take one too. The request fails with a `CancelledError`, a `KmipError` that says
  whether it had been sent (`nothingWasSent`) and has the signal's `reason` as its `cause`.
- A `Transport` may carry JSON or XML (`encoding`), say its TLS details
  (`tlsDetails`), limit one exchange (`limitNextExchange`) and carry the requests of the server for
  `Client.serve` (`receive`, `reply`). They need kmipkit_c 1.4.0.
- `messageLength`: the size of the TTLV message that starts with a header, for a transport
  that reads from a stream. It needs kmipkit_c 1.4.0.
- `Handler.onMessageExtension`: reads the *Message Extensions* a server puts in its
  requests, and may answer them. It needs kmipkit_c 1.4.0.
- The trace of an `AsyncPool` runs in the asynchronous context (`AsyncLocalStorage`) of the
  code that made the request, so the span of the call is under that of the program. It had no
  parent. With `kmipkit_c` 1.4.0 ([docs/node/telemetry.md](../../docs/node/telemetry.md)).
- `BatchResults.payload` gives the payload of an answer of the batch that could not
  be read, as the server sent it, and not only of an operation of a vendor
  ([batches](../../docs/node/batches.md#each-request-has-its-own-outcome)).
- The limits of an envelope as constants (`Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE`,
  `MAX_SEGMENT_SIZE`, `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`), and
  `Envelope.key`, the identifier of the KMS key it seals with.
- The addon has the settings of a listener for a central server of `kmipkit_agility_c` 1.3.0, its
  function that says whether a status needs a person, and the kinds of the identifiers of a key.
- `missing` and `unexpected` in `ErrorValues`: whether the item `tag` is what the structure
  `parentTag` lacks, or what does not belong in it.
- `Pool.validateRequest` and `Pool.previewRequest`: a request is checked, and shown, without a
  client of the pool and without a connection, as an `AsyncPool` does
  ([concurrency](../../docs/node/concurrency.md)).

### Changed

- The warning of a trace that throws says `a trace failed; the call goes on`, as in
  every language.

### Deprecated

- `null` or `undefined` as the identifier of a shortcut, and as its data unless the
  call gives a digest or says that it is a part. It is sent as before, with a
  `DeprecationWarning` (`KMIPKIT_DEP0001`, `KMIPKIT_DEP0002`): in a batch the server
  takes the object of the request before. The next MAJOR refuses it. Write
  `Id.placeholder()`, and an empty `Uint8Array` for no data.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- A mask with its highest bit is written with `|` between its names, as every other mask
  (`<Item CryptographicUsageMask=Sign|0x80000000>`): it had spaces.
- An item nested deeper than 128 levels, the most an item is read with, is refused when it is
  added, with a `RangeError`: enough levels ended the program. A request of more than 64 levels
  fails when it is written, before it is sent, as before.
- The `signal` of a run of the probe stops it although another listener of the signal
  calls `stopImmediatePropagation`.
- A `Worker` that ends while a connection it serves answers a *Query*
  (`Handler.onQuery`) no longer frees the answer the library is reading.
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
- `setTrace(null)` removes the trace in the library as well: an empty one stayed there,
  for which the text of every exchange was still made.
- `client.tlsDetails()`, with a connection for each request, gives what TLS agreed on for
  the last one, closed after its request: it gave `null`, because no connection is open
  between requests.
- The type `CertificateAttributesFields`, of what `Cosmian.certificateAttributes` takes, is
  exported.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- Moving keys between servers refuses a wrapping key whose *State* cannot be read: it was
  taken for an *Active* one.
- The hint of a refused connection says that HTTPS may be on another port, not that it
  usually is: KMIP asks for 5696 for both.
- A worker thread that ends while the transport of an `AsyncPool.over` owes an answer: the
  request fails at once. It waited for its time limit, 120 seconds by default, or for ever
  without one, with its threads and its memory.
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
- `Batch.add` and the methods of the operations take a copy of the request: what the program changes
  in it afterwards is not sent. One object changed and added again was sent as it was last. A
  `Buffer` is not copied, for the program to erase it.
- `Envelope.rewrapFiles`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was there with its last error only. With
  `kmipkit_c` 1.4.0.
- A header whose KMS key identifier has a zero byte is not sealed data (`Integrity`),
  and no envelope seals with such a key: C text cannot hold it, so what named the key
  was another text there. With `kmipkit_c` 1.4.0.
- `Item.text`, `identifier`, `reference` and `nameReference` take a text with a zero character,
  as an item that was read can have one. The text fields of a request still refuse it.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. With `kmipkit_c` 1.4.0.
- The depth and the number of attributes of an XML are looked at before it is parsed. With `kmipkit_c` 1.4.0.

## [1.3.0] - 2026-12-24

The first release.

### Added

- A client of KMIP 2.0, 2.1 and 3.0 for Node.js 22.13 or later, in TypeScript and
  JavaScript, with what the other bindings of KMIPKit have at 1.3.0: every operation, over
  TLS or HTTPS, in TTLV, JSON or XML; pools and batches; profiles and vendor extensions;
  answering a server; the probe; logs, traces and OpenTelemetry. Every call to a server
  gives a promise, and none of them holds the thread of JavaScript.
- `Envelope`: envelope encryption of data, files and streams, with a limit for the data
  keys it reuses and `clearDataKeys()` ([docs/node/envelope.md](../../docs/node/envelope.md));
  and `BlindIndex`, which finds a row by the exact value of an encrypted column. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- Keys that stay in the KMS and sign: `JwsKey` and `jwkSet`, for JSON Web Tokens
  ([docs/node/jwt.md](../../docs/node/jwt.md)), and `KmipKey`, for a library that asks the
  program for the signature. `node:tls` does not take it: the page says what to use
  ([docs/node/platform-keys.md](../../docs/node/platform-keys.md)).
- Keys that leave it wrapped: `byok.wrap`, to AWS KMS, Azure Key Vault or Google Cloud KMS
  ([docs/node/byok.md](../../docs/node/byok.md)), and `transfer.run`, which moves the keys and
  other objects to another KMIP server ([docs/node/transfer.md](../../docs/node/transfer.md)).
  The transfer has not run on a real server from Node.js; the library that does it has, on
  Cosmian KMS and Utimaco ESKM.
- The native library is in the package, for Linux (x86-64 and arm64), macOS (both) and
  Windows (x86-64). With an older one of yours, what it lacks is a `LibraryError`, and the
  rest works.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/node-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/node-v1.3.0
