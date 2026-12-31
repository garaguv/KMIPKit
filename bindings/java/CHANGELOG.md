# Changelog: the Java binding

All notable changes to the jar `io.github.kmipkit:kmipkit` (`bindings/java`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

Up to 1.0.0 the jar does not carry the native library: it loads a
`kmipkit_c` of the binary interface it was generated for
(`Abi.ABI_VERSION`). From 1.1.0 on it carries one too, and a fix of the
library inside (of OpenSSL in it, say) is also a release of the jar.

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

- `Batch.clearSettings()` takes back how a batch is to be sent, for one that is sent again after an
  attempt that sent nothing. Its requests stay.
- `KmipException.unreadEncoding()`: the encoding that an answer that cannot be read arrived in, kept
  or not.
- `spec.Pkcs11ReturnCode`: the return codes of PKCS#11 (`Pkcs11ReturnCode.OK` is 0), for
  the return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `Tape` and `TapeFormat`: the attributes of the key of a tape, as the
  *Tape Library Client* profile of KMIP asks. The barcode goes in an *Alternative Name*,
  and the KAD of the tape, as a text, in the *Application Specific Information* by which
  the key is found ([docs/java/tape.md](../../docs/java/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `Kmip.loadVendor` and `Kmip.loadVendorText` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `Kmip.vendorValue` takes the tag of the vendor.
- `ClientOptions.maxMessageItems`, `ListenerOptions.maxMessageItems` and `Responder.maxMessageItems`: the
  largest number of items a message may have, counting each structure and each field, in TTLV, JSON and XML. 0
  is the default: 262,144, or one for each 64 bytes of `maxMessageSize` if that is more. `Item.decode` takes
  it as its last argument. ([docs/java/settings.md](../../docs/java/settings.md))
- `ListenerOptions.serverNames`: the names of the servers that a listener accepts, host names or
  IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/java/server-requests.md](../../docs/java/server-requests.md#what-the-listener-accepts)).
- `ListenerOptions.crlFile` and `crlPem`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerOptions.maxHandshakes` and `maxHandshakesPerAddress`: how many servers may be between
  connecting to a listener and the end of their TLS handshake at once, 64 in all and 16 from one
  address unless told otherwise. A connection past either limit is closed, and the listener goes
  on.
- The sealed key of a blind index can be of one column: `BlindIndex.newKey` with a context makes
  it with the name of the column, and it opens for no other. One that opens for any, as every one
  of 1.5, is still read by the constructor, which says so in the logs; `BlindIndex.bindKey` seals
  it again for its column, with the same fingerprints, and `BlindIndex.openBound` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `crlFile` or `crlPem`. `ClientOptions.disableTlsSessionReuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `ClientOptions.requireSubjectAltName`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is an error of kind `TLS` that says so. Without it, as before, the *Common Name* of such a certificate counts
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
- An asynchronous pool can be opened without holding the thread, and its opening
  ended: `AsyncPool.openAsync` in Java and `AsyncPool::open_async` in C++.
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
- `HeaderFields` can be read, compared, and put over others with `or`, as `Settings`
  can.
- A link of KMIP 3.0 to the *Name* of an object: it is made from an identifier of any kind, and read with
  its kind. Before, one to a name was read as if it were to an identifier
  ([what each language has](../../docs/languages.md)).
- The *Object Type* of an item that is a managed object, read from its tag, as Rust, C and C++
  have it: `objectType`, as each language writes it.

### Changed

- Breaking: the probe refuses fields for the header (`header_fields`, in the form of each language)
  in its connection, as it does every other setting that is not for it. They were ignored.
- Breaking: the library inside the jar comes before one installed on the system, which is the last
  looked for. A program that uses the installed one names it, with `-Dkmipkit.library.path` or
  `KMIPKIT_LIBRARY`
  ([docs/java/install.md](../../docs/java/install.md#finding-the-native-library)).
- Breaking: in a program with more rights than who started it (setuid, setgid, or a file with
  capabilities) `KMIPKIT_LIBRARY` and `KMIPKIT_OPENSSL` are not read: whoever started it chose
  its environment. The properties `kmipkit.library.path` and `kmipkit.openssl` serve there.
- Breaking: on Windows the library of the jar is not copied to a disk without access lists (FAT).
  Name another directory with `-Dkmipkit.library.extractDir`.
- Breaking: a message with more than 262,144 items is refused, unless `maxMessageSize`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `TtlvProblem.TOO_MANY_ITEMS` reports it for TTLV.
- Breaking: `Item.describe()`, `Item.toString()`, a trace and a preview hide a text or a
  number whose meaning KMIP does not define, as `(hidden)`: the value of a vendor's
  attribute, and what is under a tag that is not KMIP's. The message as it arrived has
  them ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `rewrapFile` that is a link to another file than the source is an error:
  give that file. In place, the path is followed once: the file that is read is the one that is
  replaced, whatever the path leads to by then. On Unix, if another file has taken its place when
  it ends, that file is left as it is and the call fails ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope.openFile`, `rewrapFile`, `rewrapFiles` and `Envelope.info(Path)` take
  regular files. A pipe or a device is an error (`ErrorKind.CONFIGURATION`), and is not waited
  for: `openStream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `ErrorKind.CONFIGURATION` for a link and, on Unix, for a file of another user or that others can
  write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`checkUse`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes (`crlFile`
  or `crlPem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless `handshakeTimeout` says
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
- `Client.serve`, `Connection.serve` and `Kmip.respond` answer a server with at most the
  bytes its *Maximum Response Size* says, and at most those of a message they would read
  (never fewer than 64 KiB). The first request whose answer does not fit is refused with
  *Response Too Large*, and those after it are neither performed nor answered.
- `Listener.accept` makes the handshakes of several servers beside each other: one that connects
  and says nothing does not hold up the others. Closing the listener closes the ones under way
  instead of finishing one of them.
- The adapter for OpenTelemetry measures a *Result Reason* that KMIP does not name as `_OTHER`, since
  the server chooses its number: a backend keeps a series for each value. The span still has the
  number ([docs/telemetry.md](../../docs/telemetry.md#names)).
- `ClientOptions.toString()` shows `httpsPath` without its query, which may hold a token.
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- `KmipException.nothingWasSent` is false for a request that is refused before it
  is sent if the call had sent others: `Client.retire`, `Envelope.rewrap` or a transfer, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- `Client.tlsDetails()` gives the version, the cipher suite and the group of one connection, also over
  a transport that connects again meanwhile.
- An error of the kind Configuration of a signing key, an envelope, a wrapping for a cloud or a transfer no
  longer says that nothing was sent: it may come after the server was asked, as when a signature cannot be
  checked here. An error that comes before any request does not say it either.
- The text of an answer that cannot be read does not end at a zero byte in it, which is
  written U+FFFD.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `Attributes.vendorAttribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- The working directory is not searched for the library: the entries of `java.library.path` that
  are not whole paths are left out.
- On Windows the directory that the library of the jar is copied to is open to its user only,
  wherever it is ([docs/java/install.md](../../docs/java/install.md#the-library-inside-the-jar)).
- `Kmip.libraryPath()` says the whole path of a library found in `java.library.path`.
- `SealedInfo.toString` is one line: a control character of the key that the data names is escaped.
- `Envelope.clearDataKeys` does not wait behind a setting or a close that waits for the calls
  running: a stream that stopped does not hold it.
- What a stream gave before it failed is erased from the buffer of the binding.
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
  is that of the attempt that may have reached the server: `KmipException.nothingWasSent` is false
  for it.
- `Listener.accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- The loop in the documentation of `Listener` goes on after a server that is not accepted, and
  after a connection that fails.
- `ListenerOptions` prints the path of HTTPS without its query, which may have a token.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `requestedIdentifier()`
  and `answeredIdentifier()` of `ErrorValues` are
  whole, as before ([docs/java/errors.md](../../docs/java/errors.md)).
- A message or a hint of more than 4096 characters, which none of the library's
  own has, stays as it is: the names in it are not rewritten in those of Java.
- `Event.text()` and `Event.error()` have what the server wrote as it wrote it:
  only the hint is rewritten in the names of Java.
- The `toString()` of a request, a response and the options writes each text on one line: a line
  break or another control character is an escape (`\n`), as in an `Item`.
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
- A `Retry` of no attempts whose longest wait is given as 30 seconds, the default, is
  accepted. It was refused.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the jar, which macOS and Windows use, and Linux where the system has none, is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at. The fix is in the native library, which the
  jar carries: one of your own has to be `kmipkit_c` 1.5.1.

## [1.5.0] - 2026-12-27

### Added

- `Structures.attributeReference`: the *Attribute Reference* of an attribute, by its tag or, for a vendor
  attribute, by its name, that *Adjust Attribute* and *Delete Attribute* take
  ([docs/java/requests.md](../../docs/java/requests.md)).
- *Message Extensions*: `Call.messageExtension`
  send them with a request, `Batch.messageExtensions` with one request of a batch, and
  `Response.messageExtensions()` has those of the answer that are not critical
  ([docs/java/vendors.md](../../docs/java/vendors.md#message-extensions)).
- `Kmip.loadVendor` and `Kmip.loadVendorText`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/java/vendors.md](../../docs/java/vendors.md#defining-your-own-vendor)).
- A vendor attribute by its name, the pair of its vendor and its name: `Item.vendorAttribute`,
  `Attributes.addVendorAttribute` and `.vendorAttribute(name, value)` of a call set one,
  a
  `VendorAttributeName` in `getAttributes(id).attribute(..)` and `deleteAttribute` serves to
  ask for it and delete it, and
  `Attributes.vendorAttribute` reads its value. The value is a Java
  value
  ([docs/java/vendors.md](../../docs/java/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `Cosmian.Attribute.REQUESTED_VALIDITY_DAYS`.
- `BatchResults.error(receipt)`: the error of one request, or null, without
  throwing it.
- `Batch.valuesAsGiven()`: that of a `Call`, for the requests added after.
- `ClientOptions.version(KmipVersion)`: the KMIP version to speak, without asking the
  server.
- `ClientOptions.caFiles` and `ListenerOptions.caFiles`: more files of authorities,
  beside `caFile` ([settings](../../docs/java/settings.md)). They need `kmipkit_c`
  1.5.0.
- The example `ConfigSecret`: a method to copy that reads a password of the program's
  settings from the KMS when it starts, for a program without Spring Boot
  ([docs/java/keys.md](../../docs/java/keys.md#a-secret-for-the-programs-settings)).
- `ListenerOptions.acceptTimeout(Duration.ZERO)`: `accept()` does not wait. It was
  refused.
- `Connection.receive()` and `reply(response)`: answering the requests of a server one
  by one. `Kmip.respond` with a time and limits: the time of the response and the limits
  of the request.
- A function of a handler can close its own `Connection`, and `closedHere()` of an error
  says that the program closed the connection, and that it was not lost.
- A transport of the program says the limits of what it receives (`maxMessageSize()` and
  `maxDepth()`), and an asynchronous one is told the limit of a call
  (`limitNextExchange`).
- The probe takes `maxMessageSize` and `maxDepth` of its connection.
- The meter and the tracer of the adapter for OpenTelemetry have the version of the
  library.
- `Connection.encoding()`: the encoding of the last request of a connection, which over
  HTTPS each request chooses. `ListenerOptions.handOverUnreadable`: the program is told
  of a request over HTTPS whose JSON or XML cannot be read, and answers it with `reply`.
  Both need `kmipkit_c` 1.5.0.
- `Incoming.readExactly(length)`: reads what comes before the TLS handshake of a server that
  connected, the header of a balancer that says who it is, within the time of the handshake
  ([docs/java/server-requests.md](../../docs/java/server-requests.md#behind-a-balancer)).
- `ClientOptions.crlPem`: the revocation lists in memory, beside `crlFile`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `ClientOptions.checkTls`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `ErrorValues.setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `AsyncPool.get()` and `AsyncClient`: one connection of an `AsyncPool`, for several
  requests that go over the same one. It is a pool of one connection, with every method of
  one. A wait that is cancelled loses no connection
  ([concurrency](../../docs/java/concurrency.md#keeping-one-connection)).
- `Client.exchange` and `AsyncPool.exchange`: send a message that the program encoded
  itself, in TTLV, through the connection of the library, and give the answer as it is.
  The credentials of the client are not added
  ([requests](../../docs/java/requests.md#a-message-already-encoded)).
- `sendOperation` and `Batch.addOperation` take the number of an operation of KMIP too,
  for a payload the program writes itself
  ([requests](../../docs/java/requests.md#a-payload-you-write-yourself)). It was refused
  before.
- `Batch.keepPayloads(true)`: `BatchResults.payload` gives the payload of every answer of
  the batch, those that were read too. Off by default
  ([batches](../../docs/java/batches.md)).
- `Kmip.fipsState()`: whether OpenSSL's FIPS module is in use by the native library, and which: the
  version of OpenSSL, whether `fips=yes` is asked for by default, and the name and version that the
  provider gives itself. It needs `kmipkit_c` 1.5.0 ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `Envelope.suite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  It needs the C library 1.5.0.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `ClientOptions.signatureAlgorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)). It needs `kmipkit_c` 1.5.0.
- `ClientOptions.crlFile`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)). It needs `kmipkit_c` 1.5.0.
- `Pool.send(request)` and `send(request, call)`: one request without taking a client. The
  pool takes one for it and has it back at the end.
- `AsyncPool.wasSent(future)`: whether a request that was cancelled had been sent.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: `tag`, `parentTag`, `expectedTag`, `expectedType` and `foundType` of `ErrorValues` are an
  `Integer`: null is what the failure does not say. It was 0.
- Breaking: the record of each response (`CreateResponse`...), `PollResponse` too, has one
  more component, the last, `messageExtensions`. A program that makes one itself, in a
  test or to answer a *Query* of the server, gives it too: `List.of()`.
- Breaking: the names of a product are inside its class by kind, as in Python and Node.js:
  `Cosmian.Tag.CERTIFICATE_ATTRIBUTES` and `Cosmian.CryptographicAlgorithm.COVERCRYPT`, where they were
  `Cosmian.TAG_CERTIFICATE_ATTRIBUTES` and `Cosmian.CRYPTOGRAPHIC_ALGORITHM_COVERCRYPT`. The class
  `CosmianCertificateAttributes` is `Cosmian.CertificateAttributes`
  ([vendors](../../docs/java/vendors.md)).
- Breaking: `name` of `CreateKeyPairCall` takes a name for each key:
  `.name("signing", "verifying")`. `name(String)` of the other shortcuts is now in `NamedCall`.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `httpsPort` of `ProbeOptions` is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: a batch is sent once. After it was sent, adding to it, changing it and
  sending it again throw a `KmipException` of the kind of an invalid request: make
  another with `client.batch()`, and set its options again. It was left empty, to be
  filled again. If the exception says that nothing was sent
  (`KmipException.nothingWasSent()`), the batch keeps its requests and can be sent
  again: do not add them again.
- Breaking: a request that the KMIP version of the connection does not have, or that
  cannot be written, is refused by `Batch.add` and `Batch.addOperation`, and the batch
  keeps the others. It was refused when the batch was sent, and the others were lost.
  Catch it where the request is added.
- Breaking: a port of 0 is refused, and `ClientOptions.port` takes an `Integer`: null,
  or not calling it, is 5696. A program that gave the probe its connection with `port(0)`
  writes `port(null)`.
- Breaking for a program that was compiled with 1.4.0: compile it again, and every library of
  yours that uses this one. `port` and `name` have another signature, and without that they
  fail with a `NoSuchMethodError` when they are called.
- Breaking: a list of one version in `ClientOptions.versions` asks the server whether it
  has it, as a longer one does. To speak a version without asking, write
  `version(KmipVersion.V2_1)`.
- Breaking: a `Retry` with a `backoff` of 0 is refused: write 2, which it meant, or
  `Retry.of`. So is one without `attempts` that says anything else.
- `Client.version`, `AsyncPool.version`, `Listener.port` and `Listener.address` are
  given after closing too.
- Breaking: `fromPoll` of a response takes the version of the connection too, and reads
  the answer of a *Poll* in that version and in no other: write
  `CreateResponse.fromPoll(client.poll(request), client.version())`. It needs
  `kmipkit_c` 1.5.0.
- Breaking: it needs `kmipkit_c` 1.5.0 or newer, whose ABI is 2, and refuses an earlier
  one when it loads it. The jar brings its own; a library of your own has to be of the
  same release or newer.
- `Id` is `Serializable`, as an exception that has one must be.
- Breaking: `httpsPath` turns HTTPS on by itself, as in Rust.
  A path without `https(true)` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- Breaking: `onMessageExtension` of the handler is `onMessageExtensions`, called once
  for each request with all its *Message Extensions*, and gives a list of those to
  answer with. Rename it, look at each of what it is given, and refuse with
  `ResultReason.UNKNOWN_MESSAGE_EXTENSION` only if one it does not understand is
  critical. It needs `kmipkit_c` 1.5.0.
- Breaking: a `KmipException` of the kind `CONFIGURATION` that a transport of the
  program throws says that nothing was sent: the call fails with that kind and
  `nothingWasSent()`, and the transport stays open for the next one. For a transport
  whose connection is lost, throw any other exception.
- Breaking: `tlsDetails()` of a transport of the program is asked each time the client
  or the pool is asked, and not once. It has to be ready to answer at any time.
- Breaking: `ErrorValues.ttlvProblem()` is `TtlvProblem.UNKNOWN` for a problem that only
  a newer library knows. It was null, which now is only no problem. A `switch` over
  `TtlvProblem` needs a case for it.
- Breaking: `Envelope.key()` and `KmipKey.privateKeyId()` give an `Id`: write
  `envelope.key().text()` where a text is needed. Look for comparisons with a text:
  `envelope.key().equals("...")` still compiles, and is always false.
- `retire`, `Envelope`, `JwsKey`, `KmipKey.read` and `Byok.wrap` take the `Id` the server gave,
  a *Reference* of KMIP 3.0 too. `retire` with a place in a batch fails when it is sent, with
  `INVALID_REQUEST`, and no longer with an `IllegalArgumentException` before.
- A `Retry` whose `maxDelay` is `Duration.ZERO` does not wait, whatever its `delay`. It waited 1 ms.
- Breaking: the checks for a `kmipkit_c` older than 1.5.0 are gone: the jar needs ABI 2, which no earlier
  library has. `UnsupportedOperationException` is only for a library built without the asynchronous
  pool or the probe. A program that caught it to do without a newer function takes that out.

### Fixed

- `ClientOptions.poolWait(Duration.ZERO)` does not wait for a connection. It waited one
  millisecond.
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
  example) is an error of kind `ErrorKind.CONFIGURATION`. It was `ErrorKind.INTEGRITY`, as if the
  data had been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `sealFile`, `openFile` or `rewrapFile` replaced the target and only writing the rename to the
  disk fails (Unix), the error says that the target was replaced. It said that it cannot be written.
  `RewrapReport.failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `CreateResponse.fromPoll(polled)`, and of every response: the answer of *Poll*, read as the response
  of the operation polled, in place of a list of items
  ([docs/java/operations/poll.md](../../docs/java/operations/poll.md#basic-example)).
- `Client.sendOperation`, `AsyncPool.sendOperation` and `Batch.addOperation`:
  an operation of a vendor (`0x80000000` to `0x8FFFFFFF`) by its number and the
  fields of its payload
  ([vendors](../../docs/java/vendors.md#operations-of-a-vendor)).
- `HeaderFields`, in `ClientOptions`, `Call` and `Batch`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/java/settings.md#the-fields-of-the-request-header)).
- `Batch.anyOrder`: lets the server perform the requests of a batch in any
  order (KMIP 2.0 and 2.1).
- `Batch.extensions(receipt, fields)`: fields of a vendor for one request of a
  batch, as `Call.extension` gives them to one sent alone.
- `Attributes` has a method for each of the 122 attributes of KMIP, to add it
  (`addActivationDate`, `addUsageLimits`...), and what reads it (`activationDate()`, `usageLimits()`...), with
  no tag
  ([docs/java/requests.md](../../docs/java/requests.md#every-attribute-by-its-name)).
- The package `io.github.kmipkit.types`: a class for each structure of KMIP
  (`UsageLimits`, `KeyWrappingSpecification`, `SplitKey`, `OpaqueObject`, `Digest`, the
  transparent keys, every credential...), with a method for each field. `item()` makes the
  item a request takes and `of(Item)` reads the one of a response. `CryptographicParameters`
  is one of them now: it is read from an item too, and `equals` and `hashCode` compare its
  fields, where they compared the object.
- `ClientOptions.credential(Item)`: a credential of any type (device, attestation, one-time
  password, ticket...) sent by every connection made with the options, those of a `Pool` or
  an `AsyncPool` included.
- `Item.decode(encoding, bytes, naming, maxMessageSize, maxDepth)`: an item read within
  limits of the program's own, the most bytes and the deepest nesting;
  `Item.describe(Naming)`: the text of an item with what is a vendor's by its name; and
  `ListenerOptions.verifiesClients()`, whether the options ask whoever connects for a
  certificate.
- `AsyncPool.tlsDetails()`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `Kmip.vendorTags` and `Kmip.vendorValues`: every tag and enumeration value
  that a vendor's product adds to KMIP, each a `VendorEntry`.
- `KmipException.values()`: what an error knows as values, an
  `ErrorValues`: the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- `Listener.incoming()`, which gives an `Incoming` before the TLS handshake, and its `handshake()`: a slow
  server holds no other; and `Listener.address()`, the whole address a listener is at
  ([docs/java/server-requests.md](../../docs/java/server-requests.md)).
- An RSA `KmipKey` decrypts with OAEP: with a `Cipher` of the `KmipProvider`, and with
  `KmipKey.decrypt` ([docs/platform-keys.md](../../docs/platform-keys.md#decrypting)).
- A `Transport` may carry JSON or XML (`encoding()`), say its TLS details
  (`tlsDetails()`) and limit one exchange (`limitNextExchange`), and one that is also a `Responder`
  carries the requests of the server for `Client.serve`. `AsyncTransport` has the first two.
  They need kmipkit_c 1.4.0.
- `Kmip.messageLength`: the size of the TTLV message that starts with a header, for a transport
  that reads from a stream. It needs kmipkit_c 1.4.0.
- `Handler.onMessageExtension`: reads the *Message Extensions* a server puts in its
  requests, and may answer them. It needs kmipkit_c 1.4.0.
- The trace of an `AsyncPool` runs where the request was made: with `Telemetry`, the
  OpenTelemetry context of the thread that made it is current, also while its future
  completes, so the span of the call is under that of the program. It had no parent. A
  trace of your own does the same for something else by implementing the new
  `TraceContext`; `telemetry.andThen(...)` keeps it. With `kmipkit_c` 1.4.0
  ([docs/java/telemetry.md](../../docs/java/telemetry.md#the-parent-of-a-span)).
- `BatchResults.payload` gives the payload of an answer of the batch that could not
  be read, as the server sent it, and not only of an operation of a vendor
  ([batches](../../docs/java/batches.md#each-request-has-its-own-outcome)).
- The limits of an envelope as constants (`Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE`,
  `MAX_SEGMENT_SIZE`, `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`), and
  `Envelope.key()`, the identifier of the KMS key it seals with.
- `ErrorValues.missing()` and `unexpected()`: whether the item `tag` is what the structure
  `parentTag` lacks, or what does not belong in it.
- `Pool.validateRequest` and `Pool.previewRequest`: a request is checked, and shown, without a
  client of the pool and without a connection, as an `AsyncPool` does
  ([concurrency](../../docs/java/concurrency.md)).

### Changed

- Cancelling the future that an `AsyncPool` returned cancels its request: it is not sent, or its
  connection is closed. It went on, and only its answer was dropped.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- An item nested deeper than 128 levels, the most an item is read with, is refused before
  the request is written, with an error that names it.
- A `Retry` whose delay is above zero and below a millisecond waits one, not none.
- What a trace throws is logged on `io.github.kmipkit` as `a trace failed; the call
  goes on`. It was dropped.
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
  the last one, closed after its request: it gave an empty `Optional`, because no
  connection is open between requests.
- `close` and the settings of an `Envelope`, called from one of its own streams or from
  another function that its call calls (a trace), throw `IllegalStateException`, as
  those of a `Client` do: they waited for ever.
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
- `Envelope.reuseDataKey` and `cacheDataKeys`: a time above zero and below a millisecond
  is one millisecond. It was zero, which turns the setting off.
- `Envelope.segmentSize` refuses a negative size, and those two a time of less than zero
  by under a millisecond, with an `IllegalArgumentException`. The first failed only when
  sealing, and the second was taken for zero.
- `Envelope.rewrapFiles`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was there with its last error only. With
  `kmipkit_c` 1.4.0.
- A header whose KMS key identifier has a zero byte is not sealed data
  (`ErrorKind.INTEGRITY`), and no envelope seals with such a key: C text cannot hold it,
  so what named the key was another text there. With `kmipkit_c` 1.4.0.
- An item that was read with a zero character in a text can be written again. It was refused,
  as C text cannot hold it. The text fields of a request still refuse one.
- `ClientOptions.toString` shows also the ciphers, the groups, the versions of TLS, the limits
  of a message and `poolWait`: they were left out.
- The documentation of `Batch` says that one that was sent is empty and keeps its options for the
  next one.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. With `kmipkit_c` 1.4.0.
- The depth and the number of attributes of an XML are looked at before it is parsed. With `kmipkit_c` 1.4.0.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `reuseDataKey` and the native library of this release, a data key seals 1 GiB of
  data at most (`Envelope.reuseDataKeyBytes` changes it): at most one more *Encrypt* for
  each GiB. And more than 2^32 messages count as 2^32.

### Added

- `Transfer.run`, with `TransferOptions`, `TransferReport` and `TransferredObject`: moves the
  keys and other objects of a KMIP server to another, wrapped on the way, with a
  rehearsal, a run that can be stopped, a report and the table of old and new
  identifiers ([docs/java/transfer.md](../../docs/java/transfer.md)). Of the real servers, it has run
  on Cosmian KMS and Utimaco ESKM.
- `Byok.wrap` and `Cloud`: takes a key of the KMS to AWS KMS, Azure Key Vault or
  Google Cloud KMS, wrapped by the KMS in the file that the cloud imports
  ([docs/java/byok.md](../../docs/java/byok.md)).
- `KmipKey` and `KmipProvider`: a private key that stays in the KMS as a
  `java.security.PrivateKey`, with the provider of the JCA that signs with it and
  a key manager for `SSLContext`
  ([docs/java/platform-keys.md](../../docs/java/platform-keys.md)).
- `JwsKey`: signing JSON Web Tokens with a private key that never leaves
  the KMS, and publishing its public key as a JWK Set. The signature is as JWS
  writes it and checked before it is given; the example has the signer for Nimbus JOSE + JWT
  ([docs/java/jwt.md](../../docs/java/jwt.md)).
- `BlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Its key is made once, kept sealed by the envelope, and used
  in memory: no call to the KMS for each value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- `Envelope.reuseDataKeyBytes`: how many bytes of data a data key reused by
  `reuseDataKey` seals, 1 GiB unless told otherwise. No setting makes a data key seal
  more than 2^32 messages or be shared for more than 1 TiB.
- `Envelope.clearDataKeys`: erases the data keys kept by `reuseDataKey`
  and `cacheDataKeys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/java/envelope.md](../../docs/java/envelope.md)).
- `Transfer`, `Byok`, `KmipKey`, `JwsKey`, `BlindIndex`, `Envelope.reuseDataKeyBytes` and
  `Envelope.clearDataKeys` need a kmipkit_c of 1.3.0 or later, which the jar has inside:
  with an older one of yours only they fail.
- `encrypt`, `decrypt`, `sign`, `signatureVerify`, `mac` and `macVerify` of a `Client` and an
  `AsyncPool` take an `OperationData` too: the output of an earlier request of a batch
  ([docs/java/shortcuts.md](../../docs/java/shortcuts.md)). A `null` written as is for the
  data (`client.encrypt(key, null)`, which threw) does not compile any more.
- `parameters(CryptographicParameters)` of the cryptographic shortcuts, without `item()`,
  and `Attributes.addUsage`.
- `isClosed` of `Pool`, `AsyncPool`, `Listener`, `Connection` and `Envelope`, as `Client`
  has it.
- `Kmip.libraryPath`: the file the native library was loaded from.

### Fixed

- `Connection.peer` and `Connection.peerCertificate` answer inside a function of the
  handler, where they threw, in another thread while `serve` runs, where they waited for
  it, and once the connection is closed.
- The hint of an error of integrity names `Envelope.accept` and not the method of Rust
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
  the connection, unless `ListenerOptions.messageTimeout` says otherwise, or
  its `timeout` is longer or off.
- `Connection.close` in another thread ends a `serve` under way at once, with
  an error of kind connection, instead of waiting for it. With a native library
  older than 1.2.0 it waits, as before.
- A trace that prints every event prints one more line per call, the new
  `CALL`.

### Added

- Metrics and traces: `EventKind.CALL`, once per call when it ends, and
  `EventKind.POOL_WAITED`; `Event` gets `operation`, `durationMicros`,
  `errorKind` and `resultReason`, its last components (its constructor of
  ten values stays; a program that takes it apart with a record pattern adds
  them); a trace receives the two new kinds, so a `switch` over `kind()` without
  a `default` needs one;
  `Pool.inUse` and `AsyncPool.inUse`. `io.github.kmipkit.telemetry.Telemetry`
  makes OpenTelemetry metrics and spans of them, with
  `io.opentelemetry:opentelemetry-api` as an optional dependency
  ([docs/java/telemetry.md](../../docs/java/telemetry.md)).
- `Envelope.rewrapFiles`: moves sealed files to the envelope's KMS key in
  place; `RewrapReport` says how many were rewrapped or already done, and each
  file that failed with its exception. A stopped run goes on when it is run
  again.
- `ListenerOptions.minimumTlsVersion`, `cipherList` and `cipherSuites`: the
  oldest TLS a listener accepts and the cipher suites of TLS 1.2 and of
  TLS 1.3 it accepts, as `ClientOptions` has them. Unset, a listener
  behaves as before. They need the native library of this release: with
  an older one, giving them throws `UnsupportedOperationException`.
- `ListenerOptions.messageTimeout`: the longest a whole message may take on
  a connection of a listener, from its first byte to its last, received or
  sent; 120 s by default, negative for no limit. With an older native
  library, giving it is refused in the same way.
- `Call.clientCorrelationValue` and `Batch.clientCorrelationValue`: the
  *Client Correlation Value* of a request header, a text a server may write
  in its logs. An older native library ignores it.

### Fixed

- With the native library of this release, `Envelope.rewrapFile` over a file
  that exists keeps its permissions, its owner and its group (on Unix), or
  fails and leaves it as it was if the system does not let the program: the
  file was its owner's alone afterwards, and of whoever ran the program. A
  target that is a link is followed instead of replaced.
- Sealing, opening and rewrapping a file write its directory to the disk after
  the rename (on Unix), so a power cut does not undo it. With the native
  library of this release.

## [1.1.1] - 2026-12-18

### Fixed

- Envelope streams: an unchecked exception or an error thrown by the
  caller's stream is thrown by `sealStream` and `openStream`, instead of a
  `KmipLibraryException` "the read function failed (2)" without its cause.

## [1.1.0] - 2026-12-18

### Added

- Envelope encryption: `Envelope` seals bytes, streams and files here
  with a data key of their own that a KMS key protects, opens them,
  rewraps them for another KMS key, and `Envelope.info` reads what sealed
  data says of itself ([docs/java/envelope.md](../../docs/java/envelope.md)).
  `ErrorKind.INTEGRITY` (15): sealed data that does not open. Needs a
  library of 1.1.0 or later.
- The jar carries the C library for linux-x86_64, linux-aarch64,
  macos-arm64, macos-x86_64 and windows-x86_64, with OpenSSL's licence: a
  program runs with the jar alone. It is looked for last, after a library
  named or installed on the system, and also when that one is of another
  ABI. On Linux the one linked to the system's OpenSSL 3 is tried first,
  and the one with OpenSSL inside when it does not load;
  `KMIPKIT_OPENSSL=system|bundled` or `-Dkmipkit.openssl` forces one. It is
  copied to a new private directory (`-Dkmipkit.library.extractDir` to
  change where) and removed once loaded.
- `Kmip.openSslVersion()`: the OpenSSL the library runs with. With a library
  older than 1.1.0 it throws `UnsupportedOperationException`.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program is a
MAJOR version. What to change in a program of 0.4.0, with code, is in
[stability](https://github.com/garaguv/KMIPKit/blob/java-v1.0.0/docs/java/stability.md#from-04-to-10). It needs a `kmipkit_c`
of ABI 1, and the one of 1.0.0 (`c-v1.0.0`) for the request hook, the TLS
groups and everything else that is new here.

### Added

- The request hook: `ClientOptions.requestHook` and `Client.setRequestHook`
  take a `RequestHook`, which answers each request message with a `Verdict`
  (`send`, `refuse`, `fill`). A refused request throws, with
  `ErrorKind.REFUSED`, and nothing is sent ([the request
  hook](https://github.com/garaguv/KMIPKit/blob/java-v1.0.0/docs/java/request-hook.md)). The package `kmipkit-agility`
  applies its policies with it.
- `ClientOptions.groups` sets the key exchange groups to offer, such as the
  hybrid post-quantum `X25519MLKEM768`, and `Client.tlsDetails()` says what TLS
  agreed on (`TlsDetails`: version, cipher suite, group).
- `Batch.ephemeral(receipt)` marks a request of a batch *Ephemeral*: the server
  keeps its *Data* output instead of returning it, for a later request of the
  batch to name (`OperationData.outputOf`). The example `ReencryptExample`
  changes the key under encrypted data with it.
- An `AsyncPool` can be changed while it is used, from any thread:
  `addCredential`, `removeCredential`, `addVendor`, `setUnreadableAttributes`,
  `setSettings`, `settings`, `setTrace` and `setRequestHook` ([changing the
  pool](https://github.com/garaguv/KMIPKit/blob/java-v1.0.0/docs/java/concurrency.md#changing-the-asynchronous-pool)).
- `AsyncPool.over`: an `AsyncPool` over a transport of the program, an
  `AsyncTransport`, whose `exchange` returns a `CompletionStage<byte[]>`.
- `ListenerOptions.handshakeTimeout`: how long a server's whole TLS handshake
  may take.

### Changed

- **Breaking:** `ErrorKind` has a new constant, `REFUSED`. A `switch`
  expression over it with no `default` stops compiling: add the case, or a
  `default`.
- The whole TLS handshake is bounded by the `timeout`, in a client and in a
  listener, not only each read and write of it.
- What a server sends: a batch stops at the first request that fails, as KMIP
  says, unless it says *Continue*, and *Undo* is refused (*Feature Not
  Supported*). Before, the rest was always performed. `Client.serve` is refused
  at once on a client that opens a connection per request or uses HTTPS.
- Refused now, with an exception, where it was changed or waited for ever:
  - a negative `maxMessageSize` or `maxDepth` (`ClientOptions`,
    `ListenerOptions`) or size of a `Pool` or an `AsyncPool`, and a version of
    a `Vendor` over 65535 (`IllegalArgumentException`): they were taken as
    other numbers;
  - a text with half of a surrogate pair (`INVALID_ARGUMENT`), and an
    identifier with a NUL character in `Item.link`: they were sent changed, and
    could name another object;
  - `Pool.get()` in a trace or a request hook of a client of the pool, and one
    that waits while the pool is closed (`IllegalStateException`).
- With the library of 1.0.0, answers that KMIP does not allow and were taken
  are refused: those of [the C library](https://github.com/garaguv/KMIPKit/blob/java-v1.0.0/crates/kmipkit-ffi/CHANGELOG.md),
  under *Changed*. An identifier with a zero byte is one: it arrived with
  another character in its place.

### Fixed

- **Security**: `Item.toString()` hides what the library hides: everything
  inside a *Credential Value* but who it is for, and the texts and numbers that
  stand where a secret goes. The bytes a text of an `Item` is read from, a
  password perhaps, are erased.
- **Security**: a list of a request that closed the batch the request was being
  added to freed memory the library then read, and one that another thread adds
  to while it is sent could be read past its end. Its length is read once.
- The garbage collector cannot free a client, a pool, a listener or a
  connection while its last call runs, and frees a `Client`, a `Pool` or an
  `AsyncPool` nobody closed also if its trace refers to it.
- With the library of 1.0.0, a request that is not repeated (*Create*,
  *Encrypt*, *Sign*...) no longer fails because the server closed the
  connection while it was idle: that is seen before it is written, and it goes
  on a new connection
  ([connections](https://github.com/garaguv/KMIPKit/blob/java-v1.0.0/docs/connections.md#a-lost-connection-is-opened-again)).
- `Pool.close()` waited for ever if a thread waited in `get()` for a client the
  pool had lent.
- `AsyncPool.close()` was refused in any function the library calls, such as a
  trace of a `Client`. Now it is only where it would wait for itself. A second
  one at the same time waits for the first, as it said.
- An executor of an `AsyncPool` that did not take a completion left its future
  without an end, or completed it on the library's thread, where what was
  chained could stop the pool. The common pool completes it.
- An `Error` while a request of an `AsyncPool`, an `Item` or an `Attributes` is
  written leaves nothing behind: what had been made was never freed. The
  asynchronous call throws it.
- A `Handler` changed while it serves goes on with the functions it had: one
  taken out failed the request. The `extensions` of the answer it gives to a
  *Query* are sent: they were left out.
- `Item.decode` reads TTLV of any size: it refused more than 16 MiB. What a
  server sends keeps the limit of its connection.
- `toString()` of a `Client`, a `Pool`, a `Listener` or a `Connection` that
  another thread closes meanwhile says it is closed: it could throw.
- `Kmip.objectKeyBytes` returns an empty array, never null, for a key of no
  bytes, and `KmipException.from` ends for two exceptions that are the cause of
  each other.
- The logs turned on or off in a trace or a handler wait for another thread
  that does the same.
- The documentation said that connecting agrees on the newest version both ends
  speak: it is the one the server prefers. The Javadoc says *absent* only of
  the fields that may be.

## [0.4.0] - 2026-12-12

### Fixed

- Retiring an Active object over KMIP 3.0 marked it Compromised whatever the
  reason was, because *Revoke* always does there. Now it is deactivated
  (*Deactivate*), and revoked only if the reason is a compromise. KMIP 2.0 and
  2.1 are as they were ([retiring an object](../../docs/shortcuts.md#retiring-an-object)).
- *Check*: the library refused the answer that denies the use, because KMIP
  leaves the *Unique Identifier* out of it. `uniqueIdentifier()` of `CheckResponse` is null then.
- `getAttributes(id).attribute(Tag.LINK)` failed: *Link* is an attribute of
  KMIP 2.0 and 2.1 and no longer of 3.0.


### Added

- The built-in profile of Utimaco ESKM 8.50.0 and 8.54.9: `Profile.find` with
  `"utimaco_eskm"`.
- `ClientOptions.maximumTlsVersion`: the newest TLS offered, to see whether
  a server accepts TLS 1.2.
- `spec.Pkcs11Function`: the number of each function of PKCS#11 3.0 for
  `pkcs11` (`C_INITIALIZE` is 1).
- Links in every version: `Item.link`, `Item.linkTag` and `Item.asLink`.
- `Call.exchangeTimeout` and `Batch.exchangeTimeout`: a time limit for one
  call or batch, instead of the connection's.
- `Client.removeCredential`: stops sending a credential, such as a ticket
  after *Logout*.
- `Handler.onMessage`: told the KMIP version of each message the server sends.
- The probe also looks at what no setting changes, and says what departs
  from KMIP: `ProbeResult.observations()`, with `ProbeObservation` and `ProbeVerdict`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `ProbeOptions.productVendor`: who makes the product, for a
  server that does not say it.

### Changed

- The probe measures nothing of a server that does not say its name, its
  version (`major.minor.patch`) or its vendor until they are given: the run
  fails at once and says which option gives each. Before, it took the
  vendor's name for the product's, and a missing version ended the run with
  code 2 after measuring.

## [0.3.0] - 2026-12-11

### Added

- Where an error comes from: every exception of the binding is now a
  `KmipServerException` (the server answered in KMIP, and its answer is not
  a success: the kinds `SERVER`, `PENDING` and `NOT_PERFORMED`) or a
  `KmipLibraryException` (there is no KMIP answer to act on: every other
  kind), both a `KmipException`, so two `catch` tell them apart and
  `catch (KmipException e)` still catches both. `origin()` gives it as a
  value (`Origin.SERVER`, `Origin.LIBRARY`); an exception made with `new
  KmipException(kind, message)` has the origin of its kind
  (docs/java/errors.md).
- `KmipException.detail()`: the technical detail of an error, apart from
  its message (what OpenSSL or the operating system said, where in the
  server's answer the problem is), or null.
- The library's logs, off by default: `Kmip.enableLogging(level)` gives
  them to the `System.Logger` `io.github.kmipkit` and those under it,
  `Kmip.disableLogging()` turns them off and `Kmip.loggingLevel()` says the
  level in force. Without changing the program, `KMIPKIT_LOG=debug` or
  `-Dkmipkit.log=debug` writes them to the standard error, and
  `KMIPKIT_LOG_FILE` to a file. An `AsyncPool` logs its TLS and HTTPS as a
  `Client` does. They never carry a key, a password or data
  (docs/java/diagnostics.md, "The library's logs").
- The [profile probe](../../docs/java/probe.md): `Probe.run` measures what a
  server needs beyond the standard and gives its profile and a report
  (`ProbeOptions`, `ProbeResult` with `ProbeFinding`, `ProbeObject` and
  `ProbeLost`); `Probe.cleanup` finishes a run that was killed. It leaves
  nothing of its own on the server that can be used, however the run ends:
  an interruption of the thread, at any moment, and the end of the JVM clean
  up first, and `ProbeResult.stopped()` says it.
  `examples/ProbeExample.java`.
- The command `kmipkit-probe`, the same as in every language: `java -jar
  kmipkit-VERSION.jar`, and `Probe.command` to run it inside a program.

### Changed

- The text of every error. `getMessage()` starts with where the error comes
  from, `KMIP server: ` or `KMIPKit: `, and is a sentence for a person:
  `KMIP server: Get refused (Item Not Found): "no object with id 42"`,
  `KMIPKit: could not connect to kms.example.com:5696 (connection
  refused)`. OpenSSL's errors and the system's are in `detail()`. A program
  that looks for words in a message has to change: decide by the class,
  `kind()` and `resultReason()`, which are the same as before.
- `toString()` starts with the class of the exception:
  `KmipServerException[SERVER]: ...`, where it was `KmipException[SERVER]`.
- The library's own words are ASCII everywhere, so that any console shows
  them: a duration in a trace's text or a message is written `226.454us`,
  where it was `226.454µs`.
- A message, a hint and a detail are one line each, whatever the server
  said: a control character in it is written as an escape (`\n`).
- A TLS handshake that takes longer than it may says so: `KMIPKit: could not
  connect to kms.example.com:5696 in time`, of kind `TIMEOUT`, and
  `nothingWasSent()` is true, as it is now of every connection that could
  not be opened. It was `TLS`, with the words `a nonblocking read
  call would have blocked`.
- The hints that said a profile can be written for a server the library has
  none for now name the program that writes it, `kmipkit-probe`.
- The format of a profile file is settled: a file with `format: 1` will be
  read the same way by every later version.

### Fixed

- On Windows with a JDK before 28, a server could end the process with an
  answer nested deep, through a defect of the JDK (JDK-8394484). The fix is in
  the native library: use this jar with a `kmipkit_c` that has it. The JVM
  needs no option for it (docs/java/troubleshooting.md).

## [0.2.0] - 2026-12-10

### Added

- `client.detectProfile()` asks the server what it is (*Query Server
  Information*) and gives a `Profile.Detected`: what it said
  (`vendorIdentification()`, `serverName()`, `productName()`,
  `serverVersion()`, `version()`), the product a profile recognises
  (`product()`), the profiles for it (`profiles()`, `profile()`), the
  nearest older one when there is none (`nearest()`), and a sentence
  (`toString()`). Only a suggestion: nothing is applied to the connection.
  `pool.detectProfile()` does the same on an `AsyncPool`, with a future.
  `Profile.identify(answer)` does the same with an answer to *Query* the
  program has (from an `AsyncPool`, a `Pool`, or its own *Query*): only
  *Vendor Identification* and *Server Information* are given to the
  library, so what else the answer holds is never an error.
- Profiles loaded at run time from a file or a text, in the format of
  docs/profiles/format.md (provisional, `format: 1`): `Profile.fromFile(path, version)`,
  `Profile.fromString(text, version)`, `Profile.load(path)`,
  `Profile.loadText(text)`, and `Profile.validate(text)`. A refusal is a
  `KmipException` of kind `INVALID_ARGUMENT` whose message names the file,
  the line, the column and the key. A loaded profile is the library's for
  as long as the program runs: `Profile.find`, `Profile.all()` (after the
  built-in ones), the detection and the hints know it.
- `profile.builtIn()`, `profile.source()` and `profile.identifies()` (a
  `Profile.Identifies`, with `Profile.VersionFrom`): where a profile comes
  from, and how its server is recognised.
- The hints that name the profiles also name `Client.detectProfile()`.
- `examples/Profiles.java` prints what each server says it is, and loads
  `KMIP_PROFILE_FILE` first if it is set.

### Fixed

- The identifier check (`identifierCheck`) no longer fails a request of a
  batch that goes on with a multi-part operation (a *Correlation Value* and
  no *Unique Identifier*, KMIP 2.x) after a request that made another
  object: its key is the one of the operation it continues, and it is not
  compared.
- A host with a port (`kms.example.com:5696`), an IPv6 address in brackets
  (`[::1]`), or a host with `/`, `?`, `#`, `@`, `\`, `%` (outside the zone
  of an IPv6 address), a space or a control character, fails to connect
  with `CONFIGURATION` that says why, before any address is looked up; the
  port is a setting of its own, and the hint says so
  (`ClientOptions.port`). Before, the name was looked up and not found.
  An IPv6 address with a zone (`fe80::1%eth0`) is now verified over TLS
  as the address without its zone, which names an interface of this
  computer, and no server name is sent for it; before, `fe80::1%eth0` was
  sent as the server name and checked as a DNS name, so a certificate for
  the address `fe80::1` was refused.
- The deepest nesting read (`maxDepth`, of a client and of a listener) is
  at most 128 levels: a larger value is taken as 128. With a very large
  one, a deep enough message could overflow the stack of the thread
  reading it and abort the process.
- A JSON or XML message nested deeper than 64 levels was refused, even
  with a `maxDepth` that allows it (up to 128): the TTLV made of it was
  written with the default limits. It is now written with those that read
  it.
- `Profile.find` and the detection took a version with a sign (`+5.30.0`) as `5.30.0`: each part of
  a version is digits only, as in a profile file.
- `Item.describe()` and `Item.toString()` keep a text on its line: a line
  break, a tab or another control character is written escaped (`\n`,
  `\t`, `\u{1b}`), and so a backslash is `\\`. The documentation of
  `describe()` said it shows bytes: like `toString()`, it shows their size.
- With an exchange timeout (now the default), a connection the server had
  closed failed on macOS with an error other than a lost connection, and
  no hint: macOS refuses to change the timeout of such a socket. It is now
  reported as the lost connection it is.
- The hint of a timeout names `ClientOptions.exchangeTimeout` too, the
  bound on a whole exchange, and not only the one on each read and write.

### Changed

- `ClientOptions.exchangeTimeout` is 120 seconds when not set (null): a
  server that answers a few bytes at a time can no longer hold a call for
  ever. A negative duration still sets no bound beyond `timeout`.
- `profile.name()` is the product in lower case with `_` between its
  words, as the C library now gives it; for the built-in profile it is
  the same as before (`"cosmian_kms"`).

## [0.1.0] - 2026-12-10

The first release of the Java binding, published on Maven Central as
`io.github.kmipkit:kmipkit:0.1.0`: every operation, setting and feature of
the C library `kmipkit_c`, on the Foreign Function & Memory API of Java 22
or later (no JNI). The jar carries no native library: it loads a
`kmipkit_c` of ABI 1, from the archive of the GitHub release `c-v0.1.0` or
built from source. The library it calls is tested against the test cases
OASIS publishes with KMIP and against one real server, Cosmian KMS 5.30.0.

### Added

**The binding**

- Every operation, setting and feature of the C library, on the Foreign
  Function & Memory API of Java 22 (no JNI): typed requests and responses,
  clients, pools, the asynchronous pool, batches, items, listeners.
- Loading the native library from `-Dkmipkit.library.path`,
  `KMIPKIT_LIBRARY`, or where the system looks; a library of another ABI is
  refused with the file and both numbers (`-Dkmipkit.library.checkAbi=false`
  lets it in). A function the loaded library lacks throws a new
  `UnsupportedOperationException` at each call, with the stack trace of
  that call.
- `Kmip.abiVersion()` and `Kmip.libraryVersion()`.
- A panic of the native library (a defect) does not end the process: a
  call throws a `KmipException` of the kind `INTERNAL`, a request of an
  `AsyncPool` that the library loses completes its future with one, and a
  getter of the library returns an empty value (docs/java/safety.md).
- `Client.connect`, `Client.over`, `Client.setTrace`, `Pool.open` and
  `AsyncPool.open` leave no trace or transport registered when they fail,
  with a `RuntimeException` or with an `Error` (an `UnsatisfiedLinkError`
  from a library that cannot be used).
- The published pom is flattened by `flatten-maven-plugin`: the
  coordinates, the project's description, licence, developer and source,
  and the dependencies; no build section, properties or profiles of this
  repository.

**Connections, calls and the raw send**

- `ClientOptions.connectRetry(Retry)`: Rust's `ClientBuilder::connect_retry`.
- `ClientOptions.exchangeTimeout(Duration)`: the longest a whole exchange
  may take (writing a request and reading its whole response), which
  `timeout` alone, a bound on each read and write, does not set. Null, the
  default, or negative: no bound; zero is refused. When it passes the call
  fails with `TIMEOUT`, and is sent again only as `retry` says. Rust's
  `ClientBuilder::exchange_timeout`. `connectTimeout` bounds opening the
  connection, to each address of the host; `timeout` the TLS handshake and
  each read and write after it, and opening the connection when
  `connectTimeout` is not set. `ClientOptions.toString()` shows
  `connectTimeout` and `exchangeTimeout`.
- `identifierCheck`: a response to an operation on one object (Get,
  Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes...)
  must carry the Unique Identifier its request named, or the call fails
  with `INVALID_RESPONSE`; in a batch, a request by an ID placeholder or by
  an earlier item must be answered with an identifier an earlier item
  returned. The enum `IdentifierCheck` (`MATCH`, the default, and `OFF`,
  which compares nothing, for a server that writes identifiers in a form of
  its own); `ClientOptions.identifierCheck`, `Call.identifierCheck`,
  `Batch.identifierCheck` and `Settings.identifierCheck`, which
  `Client.setSettings` and `Client.settings()` carry. No profile sets it.
  Nothing changes on the wire. Its hint names the Java setters.
- `Client.sendRaw(request)` and `sendRaw(request, call)`: the payload as
  the server sent it, every attribute included, also with
  `UnreadableAttributes.KEEP` in the call, the connection or its profile.
  `sendRaw(request)` is `sendRaw(request, null)`, as
  `AsyncPool.sendRaw(request)` and `Client.send(request)` have.
- `AsyncPool.sendRaw(request)` and `sendRaw(request, call)`: the raw send
  without waiting, a `CompletableFuture<Item>` of the payload as the server
  sent it, with the same guarantee as `Client.sendRaw`.
- `AsyncPool.validateRequest` and `previewRequest` need no connection of
  the pool: they neither open one nor wait for one, and may be called from
  any thread, from what a future runs on the library's thread included.
- `Batch.sendAsync` on a closed `AsyncPool` leaves the batch with its
  requests, as the library does.
- `KmipException.from(Throwable)`: the `KmipException` inside a
  `CompletionException` or an `ExecutionException` (what `join()`, `get()`,
  `exceptionally` and `handle` give from a future of an `AsyncPool`), as an
  `Optional`.
- A client over a transport of the caller (`Client.over`) closes the
  transport (`Transport.close()`) as soon as an exchange fails, and every
  later call fails with `CONNECTION` without sending anything: a new client
  over a new transport is needed. A `Transport` whose `exchange` returns
  null fails that exchange with the message `Transport.exchange returned
  null`. The `byte[]` a `Transport` is handed, which holds the whole
  request message, is filled with zeros as soon as `exchange` returns or
  throws.

**Settings and server profiles**

- Server profiles and the settings of a connection, a call and a batch
  (`docs/profiles.md`, decision 0022): `Profile.find(product, version)`,
  which refuses a version the profile was not prepared for and names the
  known ones, and gives the product by its own name whatever name it was
  given (`Profile.find("cosmian_kms", "5.30.0").product()` is
  `"Cosmian KMS"`, and equals `Profile.find("Cosmian KMS", "5.30.0")`);
  `ClientOptions.profile`, `tagNames`, `maskNames`, `jsonNumbers`,
  `jsonDateTimes`, `structureTypes`, `xmlNamespace`, `textReading` and
  `negotiation`, besides `enumerationNames`, `extensionNames` and
  `unreadableAttributes`; the same on `Call` and on `Batch` (all but
  `negotiation`), which come before the connection's; the enums
  `TagNames`, `MaskNames`, `JsonNumbers`, `JsonDateTimes`,
  `StructureTypes`, `XmlNamespace`, `TextReading` and `Negotiation`.
  `Naming` has `hexadecimalTags`, `maskNumbers`, `hexadecimalNumbers`,
  `hexadecimalDateTimes`, `structureTypes`, `xmlNamespace` and
  `strictReading`, and `ListenerOptions.naming` gives them to a listener.
- Everything the Rust library has of profiles and settings: `Profile.all()`;
  `Profile.name()`, `vendor()`, `entries()` (each a `Profile.Entry` with the
  setting, its value, the versions that need it and a `Profile.Note` with
  the reason), `settings()` and `negotiation()`; `Settings`, the
  settings as one immutable value, with `or`; `ClientOptions.settings`,
  `Call.settings` and `Batch.settings`; `Client.setSettings` and
  `Client.settings()`, to change and read the settings of a client already
  connected (on a client lent by a pool, until it is given back).
- Masks are written by the names of their bits in JSON and XML, as in
  KMIP's test cases: `.maskNames(MaskNames.NUMBER)`, or the profile of
  Cosmian KMS, writes their numbers.
- `Client.addVendor`: besides checking requests against the product's
  version, from then on the product's names in JSON and XML (tags,
  enumerations...) are written and read as that product does, as a vendor
  given in the options does from the start.

**Building requests and reading responses**

- Builders for the structures almost every program sends, each giving the
  `Item` the C library builds, as the Rust API does, so that no tag is
  written by hand: `CryptographicParameters` (a setter per field, KMIP
  3.0's too, and `item()`); `Structures.name`, `revocationReason`,
  `cryptographicDomainParameters`, `keyBlock`, `symmetricKey`,
  `privateKey`, `publicKey`, `secretData` and `certificate`. The examples
  and the guide use them.
- `ProtocolVersion`, a record (`major`, `minor`): `ProtocolVersion.of(item)`
  and `ProtocolVersion.all(response.protocolVersions())` read the answer of
  Discover Versions, versions this library does not speak too;
  `toString()` is `"2.1"`; `of(KmipVersion)`, `kmipVersion()`, `item()`
  and `compareTo`.
- `io.github.kmipkit.vendors.CosmianCertificateAttributes`: Cosmian KMS's
  Certificate Attributes, the subject of Certify as Cosmian KMS 5.30.0
  reads it (it refuses KMIP's standard attributes), with its 24 fields
  (`subjectCn`... `issuerDnQualifier`), `subject(commonName)` and `item()`;
  the same item as Rust's `vendors::cosmian::CertificateAttributes`.
- The shortcuts of the Rust client, with its names in Java's case
  (`docs/java/shortcuts.md`, decision 0028): the 24 starts of
  `docs/shortcuts.md` on `Client` (the interface `Shortcuts`) and on
  `AsyncPool` (`AsyncShortcuts`), from `createAesKey(256, KeyPurpose.ENCRYPT)` to
  `macVerify(id, data, mac)`, each taking an identifier as a `String` or an
  `Id`; they return `CreateCall`, `GetCall`, `EncryptCall`... (and
  `OperationCall` for the operations with nothing to refine), generic in
  what `send()` returns: the response from a `Client`, its
  `CompletableFuture` from an `AsyncPool`. Their methods are Rust's
  refinements (`name`, `attribute`, `usage`, `keyFormat`, `wrappedWith`,
  `compromisedAt`, `parameters`, `iv`, `additionalData`, `tag`,
  `firstPart`...), and every one has `send`, `request`, `with`, `call`,
  `asynchronous`, `extensionField`, `validate` and `preview`. They build
  the request of the request form, with the same defaults as Rust. The
  examples use them; `Diagnostics.java` keeps the request form. A start
  shares its name with the method of the request form where Rust's does
  (`register(Item)`, `register(RegisterRequest)`).
- Where a start shares its name and its number of arguments with the
  method of the request form (`register`, `get`, `getAttributes`,
  `activate`, `destroy`, `reKey`, `reKeyKeyPair`, `certify`, on `Client`
  and `AsyncPool`), a `null` literal as the argument does not compile
  (*reference to register is ambiguous*); neither method takes null. A
  variable of the request's type chooses the request form
  (docs/java/shortcuts.md, "Starting calls").
- `deleteAttribute(id, Item)` on `Client` and `AsyncPool` and
  `GetAttributesCall.attribute(Item)`: the attribute named by an
  *Attribute Reference* item, sent as it is, beside the overloads that
  take a tag. A vendor's attribute named by its vendor and name (Rust's
  `AttributeReference::Vendor`) is asked for and deleted with the
  shortcuts, as in Rust and Python
  ([docs/java/vendors.md](https://github.com/garaguv/KMIPKit/blob/java-v0.1.0/docs/java/vendors.md#vendor-attributes-by-vendor-and-name)).
- `client.retire(id, reason)`, a `RetireCall` with `.state(..)` and
  `send()`: Rust's `client.retire`, over `kmip_retire`.
- `asyncPool.retire(id, reason)`: the same without waiting, over
  `kmip_async_retire`; its `send()` returns a
  `CompletableFuture<DestroyResponse>`. `RetireCall<T>` is typed by what
  `send()` returns, as the other shortcuts are:
  `RetireCall<DestroyResponse>` from a `Client`.
- `Item.toString()` names the value of an enumeration (`State=Pre-Active`,
  a vendor's value in hexadecimal) and the bits of a mask
  (`Cryptographic Usage Mask=Encrypt | Decrypt`).
- `Kmip.objectKeyBytes` on an object with no key in bytes says which it is
  and what to read instead: a Certificate, a Certificate Request or an
  Opaque Object (whose bytes are their *Certificate Value*, *Certificate
  Request Value* or *Opaque Data Value*, the hint says), a wrapped key, a
  key in a transparent format or a credential. It is an invalid argument.

**Errors and hints**

- `keepUnreadAnswer`: the start of an answer that arrived whole and cannot
  be read (TTLV that is not valid, JSON or XML that is not KMIP) kept in
  the exception, for diagnosing a server. `ClientOptions.keepUnreadAnswer`,
  `Call.keepUnreadAnswer` and `Settings.keepUnreadAnswer` (an `Integer`:
  null says nothing, 0 keeps nothing, a number keeps up to that many
  bytes, at most `UnreadAnswer.MAX`, 1 MiB), `Batch.keepUnreadAnswer(int)`;
  `Client.setSettings` and `Client.settings()` carry it, no profile sets it.
  Off by default: the answer can hold secrets. `KmipException.unreadAnswer()`
  gives an `Optional<UnreadAnswer>` with `encoding()`, `bytes()`,
  `length()`, `isTruncated()`, `text()` and `erase()`; the message, the
  hint, `toString()` and the trace never show it, and serializing the
  exception leaves it out.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...`, of `ErrorKind.INVALID_RESPONSE`. A request that
  cannot be written in XML (a control character in a text) is
  `ErrorKind.INVALID_REQUEST`, and nothing was sent.
- The hints name Java: the settings and profiles they suggest
  (`ClientOptions.profile(Profile.find(product, version))`,
  `Profile.find("Cosmian KMS", "5.30.0")`, named once per hint), the
  setting of unreadable attributes
  (`ClientOptions.unreadableAttributes(UnreadableAttributes.KEEP)` and the
  response's `unreadAttributes()`), `LocateRequest.maximumItems` and
  `LocateRequest.offsetItems` for too many items,
  `CosmianCertificateAttributes.item()` and `client.retire` where the C
  library names its functions. `HintNamesTest` checks every hint of the
  library for names of C or Rust left in it and for Java names that do
  not exist.
- The hint of a mask or of an enumeration value refused in JSON or XML
  names the setting and the Cosmian profile; the hints that suggest a
  setting or a profile leave it out when the connection has it already, or
  is in TTLV, where it changes nothing. On a connection in TTLV, the hint
  of a server that does not know a value of an enumeration (*Unknown
  Enumeration*) says to check the values given.
- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding: a trace has no message for bytes that are not
  one. The hints of an answer that cannot be read (TTLV, JSON or XML) say
  how to see it: `ClientOptions.keepUnreadAnswer` or
  `Call.keepUnreadAnswer`, and `KmipException.unreadAnswer()`. The hint of
  a JSON or XML answer that is not KMIP (`the response is not valid KMIP
  JSON: ...`) says what to do, with the names of this language: the
  profile of a server that writes names of its own and the raw send on a
  connection in TTLV (`ClientOptions.profile` and `Client.sendRaw`).
- Hints for what an independent evaluation against Cosmian KMS 5.30.0 met:
  a mask of one bit refused by name in JSON or XML (`Encrypt`) has the
  hint a mask of several bits has; *Permission Denied* names the object's
  state besides the client's identity (Cosmian denies a *Get* of a
  Deactivated key, and gives it with *Export*); *Wrong Key Lifecycle State*
  says what each state allows and names revoke and retire; Cosmian's
  refusal of a *Certify* subject names its *Certificate Attributes*
  structure, and the profile when the connection has none.
- The messages of OpenSSL's errors leave out the file and line of
  OpenSSL's source (`../ssl/statem/statem_clnt.c:2124`), and a failed
  handshake reads `TLS handshake failed: error:...`, as the Rust library's
  do.

**Being a server: the listener**

- `Listener.close()` interrupts an `accept()` that waits, in any thread,
  within a few milliseconds (it throws a `KmipException` of kind
  `LISTENER_CLOSED`, `ErrorKind.LISTENER_CLOSED`, 13), then waits for it
  and releases the port. `accept()` on a closed listener throws the same
  `KmipException`.
- `ListenerOptions.acceptTimeout`: null, the default, is 5 minutes; a
  negative duration waits for as long as it takes. A `TIMEOUT` from
  `accept()` is "accept again"; the examples and the guide do so.
- `Listener.bind` refuses half an identity (`certificateFile` without
  `keyFile`, `certificatePem` without `keyPem`) with `INVALID_ARGUMENT`,
  as `Client.connect` does.

**Examples and tests**

- The examples take the server's profile from `KMIP_PROFILE`
  (`"Cosmian KMS 5.30.0"`), `examples/Quickstart.java` among them; the
  guide shows setting it in its first pages. `Certificate.java` sends
  Cosmian's subject structure when it names Cosmian KMS; `Common.retire`
  and `KeyLifecycle` use `client.retire`.
- `examples/Profiles.java`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and one request with a setting of its
  own.
- The tests take the test server from `KMIPKIT_TEST_SERVER` when it names
  one, and otherwise build it with cargo; they delete the directories they
  make in the system's temporary directory.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/java-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/java-v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v1.0.0
[0.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v0.4.0
[0.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v0.3.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-v0.1.0
