# Changelog: the Go module

All notable changes to the Go module `github.com/garaguv/KMIPKit/bindings/go` are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

The module is compiled against the headers of the C library and runs with
its shared library: the notes of each release say which release of
`kmipkit_c` (and which ABI) it needs.

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, for
  `kmipkit.FindProfile`. They set nothing: those servers were measured and need nothing beyond KMIP, and a connection
  with one is the same as without it.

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
- The three are in the native library: they need `kmipkit_c` 1.6.1. The ABI is the same, so that of 1.6.0
  loads too, without them.
- `kmipkit-library -agility`, of the module `bindings/go` 1.6.1, downloads `kmipkit_agility_c` 1.6.1. In it, a store that
  follows a central server reads its list again when a policy is taken away while it reads it, also if the
  server says it with *Object Not Found* or *Object Destroyed*, and not only with *Item Not Found*.

## [1.6.0] - 2026-12-30

### Added

- `Error.UnreadEncoding`: the encoding that an answer that cannot be read arrived in, kept or not.
- `Item.Equal`: whether two items are the same, their tags, types and values and those of all that
  is inside. A *Big Integer* is its bytes.
- `PKCS11ReturnCode`: the return codes of PKCS#11 (`PKCS11ReturnCodeOk` is 0), for the
  return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `TapeAttributesToCreate`, `TapeAttributesToLocate`, `TapeKeyIdentifier` and
  `TapeFormat`: the attributes of the key of a tape, as the *Tape Library Client*
  profile of KMIP asks. The barcode goes in an *Alternative Name*, and the KAD of the
  tape, as a text, in the *Application Specific Information* by which the key is found
  ([docs/go/tape.md](../../docs/go/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `LoadVendor` and `ParseVendor` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `VendorValue` takes the tag of the vendor.
- `Options.MaxMessageItems`, `ListenerOptions.MaxMessageItems`, and `MaxMessageItems()` of a `Responder`: the
  largest number of items a message may have, counting each structure and each field, in TTLV, JSON and XML. 0
  is the default: 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more. `DecodeWithin` reads
  an item with it, in a `DecodeLimits`. ([docs/go/settings.md](../../docs/go/settings.md))
- `ListenerOptions.ServerNames`: the names of the servers that a listener accepts, host names or
  IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/go/server-requests.md](../../docs/go/server-requests.md#what-the-listener-accepts)).
- `ListenerOptions.CRLFile` and `CRLPEM`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerOptions.MaxHandshakes` and `MaxHandshakesPerAddress`: how many servers may be between
  connecting to a listener and the end of their TLS handshake at once, 64 in all and 16 from one
  address unless told otherwise. A connection past either limit is closed, and the listener goes
  on.
- The sealed key of a blind index can be of one column: `NewBlindIndexKeyFor` makes it with the
  name of the column, and it opens for no other. One that opens for any, as every one of 1.5, is
  still read by `OpenBlindIndex`, which says so in the logs; `BindBlindIndexKey` seals it again
  for its column, with the same fingerprints, and `OpenBoundBlindIndex` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `CRLFile` or `CRLPEM`. `Options.DisableTLSSessionReuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `Options.RequireSubjectAltName`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is an error of kind `StatusTLS` that says so. Without it, as before, the *Common Name* of such a certificate counts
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

### Changed

- Breaking: the probe refuses fields for the header (`header_fields`, in the form of each language)
  in its connection, as it does every other setting that is not for it. They were ignored.
- Breaking: a message with more than 262,144 items is refused, unless `MaxMessageSize`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `TTLVProblemTooManyItems` reports it for TTLV.
- Breaking: `Item.String`, a trace and a preview hide a text or a number whose meaning
  KMIP does not define, as `(hidden)`: the value of a vendor's attribute, and what is
  under a tag that is not KMIP's. The message as it arrived has them
  ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `RewrapFile` that is a link to another file than the source is an error:
  give that file. In place, the path is followed once: the file that is read is the one that is
  replaced, whatever the path leads to by then. On Unix, if another file has taken its place when
  it ends, that file is left as it is and the call fails ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope.OpenFile`, `RewrapFile`, `RewrapFiles` and `EnvelopeInfoFile` take regular
  files. A pipe or a device is an error (`StatusConfiguration`), and is not waited for:
  `OpenStream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `StatusConfiguration` for a link and, on Unix, for a file of another user or that others can
  write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`CheckUse`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes (`CRLFile`
  or `CRLPEM`). A revocation list is read only where
  it is given as one.
- Breaking: `WithReplacing(nil)` and `WithWrapping(nil)` are refused when the request is sent, as
  `WithAttribute(nil)` is: `Name` of a text that cannot be a name is nil. A program that gives nil for
  "none" leaves the option out.
- Breaking: an `Item` of type Integer, Enumeration or Interval whose `Number` does not fit in 32
  bits is refused when it is sent.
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
- `Client.Serve`, `Connection.Serve` and `Respond` answer a server with at most the
  bytes its *Maximum Response Size* says, and at most those of a message they would read
  (never fewer than 64 KiB). The first request whose answer does not fit is refused with
  *Response Too Large*, and those after it are neither performed nor answered.
- `Listener.Accept` makes the handshakes of several servers beside each other: one that connects
  and says nothing does not hold up the others. Closing the listener closes the ones under way
  instead of finishing one of them.
- The adapter for OpenTelemetry measures a *Result Reason* that KMIP does not name as `_OTHER`, since
  the server chooses its number: a backend keeps a series for each value. The span still has the
  number ([docs/telemetry.md](../../docs/telemetry.md#names)).
- An `Options` has a `Format`: it prints `HTTPSPath` without its query, which may hold a token.
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- `Error.NothingWasSent` is false for a request that is refused before it
  is sent if the call had sent others: `Client.Retire`, `Envelope.Rewrap` or a transfer, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- `Client.TLSDetails` gives the version, the cipher suite and the group of one connection, also over a
  transport that connects again meanwhile.
- An error of the kind Configuration of a signing key, an envelope, a wrapping for a cloud or a transfer no
  longer says that nothing was sent: it may come after the server was asked, as when a signature cannot be
  checked here. An error that comes before any request does not say it either.
- The text of an answer that cannot be read does not end at a zero byte in it, which is
  written U+FFFD.
- A setting of a batch that is taken back after an attempt that sent nothing is not sent in the
  next one.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `Attributes.VendorAttribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- A `SealedInfo` is printed as one line (`String`), with the key that the data names quoted.
- `Envelope.ClearDataKeys` does not wait behind a setting or a close that waits for the calls
  running: a stream that stopped does not hold it.
- A transfer does not copy an *Alternative Name* of the source that is the mark of another
  transfer (`kmipkit-transfer:`): it is reported under `lost`.
- A transfer without its journal looks for what is archived or destroyed in the target too, so
  that what somebody destroyed there is not made again. If the target refuses to, has too many
  to read each, or gives a list that may not be whole, a note of the report says so.
- In the table of a transfer, what a spreadsheet would run as a formula has a `'` before it also
  after blanks, a `;`, a tab or the end of a line inside a cell; and an object with a zero byte in
  one of its identifiers has no line, since it would be read as another: it is in the JSON.
- An object of the report of a transfer with a zero byte in one of its identifiers is given
  without that identifier, and the reason says why.
- A transfer of an object with thousands of attributes no longer takes long to compare them,
  and a server that lists more than 64 MiB of identifiers is reported as one whose list does
  not end.
- The error of a request that was sent, and could not be sent again after the connection was lost,
  is that of the attempt that may have reached the server: `Error.NothingWasSent` is false for it.
- `Listener.Accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- The loop in the documentation of `Listener` goes on after a server that is not accepted, and
  after a connection that fails.
- `ListenerOptions` prints the path of HTTPS, and writes it in JSON, without its query, which may
  have a token.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `RequestedIdentifier`
  and `AnsweredIdentifier` of `ErrorValues` are
  whole, as before ([docs/go/errors.md](../../docs/go/errors.md)).
- A message or a hint of more than 4096 characters, which none of the library's
  own has, stays as it is: the names in it are not rewritten in those of Go.
- `ProbeOptions` prints its `Connection` with the passwords and the keys as `<redacted>`, whatever
  the verb.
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
- `ClientOver` and `AsyncPoolOver` let go of a transport that is refused for its `Encoding` or its
  details of TLS. It was kept until the program ended.

## [1.5.1] - 2026-12-28

### Changed

- `kmipkit-library` fetches the C library 1.5.1, whose archives for macOS and Windows have
  OpenSSL 4.0.4 inside ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).

### Fixed

- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at. The fix is in the native library: it needs
  `kmipkit_c` 1.5.1. The ABI is the same, so an older one loads too, without the fix.

## [1.5.0] - 2026-12-27

### Added

- `NewAttributeReference`: the *Attribute Reference* of an attribute, by its tag or, for a vendor
  attribute, by its name, that *Adjust Attribute* and *Delete Attribute* take
  ([docs/go/requests.md](../../docs/go/requests.md)).
- *Message Extensions*: `CallOptions.MessageExtensions`
  send them with a request, `Batch.MessageExtensions` with one request of a batch, and
  `MessageExtensions` of the response has those of the answer that are not critical
  ([docs/go/vendors.md](../../docs/go/vendors.md#message-extensions)).
- `LoadVendor` and `ParseVendor`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/go/vendors.md](../../docs/go/vendors.md#defining-your-own-vendor)).
- A vendor attribute by its name, the pair of its vendor and its name: `VendorAttributeItem`,
  `Attributes.AddVendorAttribute` and the option `WithVendorAttribute` set one,
  a `VendorAttributeName`
  in `WithAttributeReference` and `NewDeleteAttributeRequest` serves to
  ask for it and delete it, and
  `Attributes.VendorAttribute` reads its value. The value is a Go
  value
  ([docs/go/vendors.md](../../docs/go/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `cosmian.AttributeRequestedValidityDays`.
- `Batch.ValuesAsGiven`: that of `CallOptions`, for every request of a batch.
- `EmptyText`: an empty text that is given, where "" means "not given".
- `Options.Version`: the KMIP version to speak, without asking the server.
- `NoWait`: with it `Options.PoolWait` does not wait for a connection.
- `Options.CAFiles` and `ListenerOptions.CAFiles`: more files of authorities, beside
  `CAFile` ([settings](../../docs/go/settings.md)). They need `kmipkit_c` 1.5.0.
- `ListenerOptions.AcceptTimeout` of `NoWait`: `Accept` does not wait.
- `Connection.Receive` and `Connection.Reply`: answering the requests of a server one by
  one. `RespondWith`: the time of the response and the limits of the request.
- A function of a handler can close its own `Connection`, and `ClosedHere` of an error
  says that the program closed the connection, and that it was not lost.
- A transport of the program says the limits of what it receives (`MaxMessageSize` and
  `MaxDepth`), and an asynchronous one is told the limit of a call
  (`LimitNextExchange`).
- The probe takes `MaxMessageSize` and `MaxDepth` of its connection.
- The meter and the tracer of the adapter for OpenTelemetry have the version of the
  library.
- `Connection.Encoding`: the encoding of the last request of a connection, which over
  HTTPS each request chooses. `ListenerOptions.HandOverUnreadable`: the program is told
  of a request over HTTPS whose JSON or XML cannot be read, and answers it with `Reply`.
  Both need `kmipkit_c` 1.5.0.
- `Incoming.ReadExactly`: reads what comes before the TLS handshake of a server that
  connected, the header of a balancer that says who it is, within the time of the handshake
  ([docs/go/server-requests.md](../../docs/go/server-requests.md#behind-a-balancer)).
- `Options.CRLPEM`: the revocation lists in memory, beside `CRLFile`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `Options.CheckTLS`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `ErrorValues.Setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `AsyncPool.Acquire` and `AsyncClient`: one connection of an `AsyncPool`, for several
  requests that go over the same one. It is a pool of one connection, with every method of
  one. A wait that is cancelled loses no connection
  ([concurrency](../../docs/go/concurrency.md#keeping-one-connection)).
- `Client.Exchange` and `AsyncPool.Exchange` (and `GoExchange`): send a message that the
  program encoded itself, in TTLV, through the connection of the library, and give the
  answer as it is. The credentials of the client are not added
  ([requests](../../docs/go/requests.md#a-message-already-encoded)).
- `SendOperation` and `Batch.AddOperation` take the number of an operation of KMIP too,
  for a payload the program writes itself
  ([requests](../../docs/go/requests.md#a-payload-you-write-yourself)). It was refused
  before.
- `Batch.KeepPayloads`: `BatchResults.Payload` gives the payload of every answer of the
  batch, those that were read too. Off by default ([batches](../../docs/go/batches.md)).
- `FIPSState()`: whether OpenSSL's FIPS module is in use by the native library, and which: the
  version of OpenSSL, whether `fips=yes` is asked for by default, and the name and version that the
  provider gives itself. It needs `kmipkit_c` 1.5.0 ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `Envelope.SetSuite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  It needs the C library 1.5.0.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `Options.SignatureAlgorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)). It needs `kmipkit_c` 1.5.0.
- `Options.CRLFile`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)). It needs `kmipkit_c` 1.5.0.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: a batch of an `AsyncPool` is sent only through that pool, or a client taken from
  it: through another it is a `StatusInvalidArgument`, and nothing is sent. Another pool of the same
  KMIP version took it, and its server may be another. Make the batch with the pool that
  sends it.
- Breaking: the names of a product are in a package of its own,
  `github.com/garaguv/KMIPKit/bindings/go/cosmian`: `cosmian.TagCertificateAttributes`,
  `cosmian.CryptographicAlgorithmCovercrypt` and `cosmian.CertificateAttributes`, where they were
  `kmipkit.CosmianTagCertificateAttributes`, `kmipkit.CosmianCryptographicAlgorithmCovercrypt` and
  `kmipkit.CosmianCertificateAttributes`. `cosmian.Product` is the name of the product
  ([vendors](../../docs/go/vendors.md)).
- Breaking: `NewCreateKeyPairRequest` takes `WithKeyPairName(private, public)`, a name for
  each key, and no longer `WithName`, which returns a `NameOption`.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `HTTPSPort` of `ProbeOptions` is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: a batch is made by what sends it, `client.NewBatch()` or
  `asyncPool.NewBatch()`, and sent once. Sending it again, or adding to it then, is a
  `StatusInvalidRequest`; it was sent again, and repeated every request. If nothing was
  sent, it stays as it was. `kmipkit.NewBatch()` and a `&kmipkit.Batch{}` written by the
  program are gone: a program writes `batch := client.NewBatch()`, and makes another for
  more requests.
- Breaking: `Batch.Add` reads the request at once and returns `(Receipt, error)`: what
  the version of the connection does not have, or cannot be written, is an error there,
  and no longer of `SendBatch`. A program writes `receipt, err := batch.Add(request,
  response)`, and adds a request again after changing it. A `batch.Add(...)` alone still
  compiles, and loses that error: the batch is sent without the request.
  `ValuesAsGiven` of a batch is for the requests added after it is set.
- Breaking: a `Receipt` says which batch it is of, and is no longer the place of the
  request: another batch and its results refuse it with `StatusInvalidArgument`. A
  program that wrote `results.Err(0)`, which still compiles, keeps the receipt that `Add`
  returned.
- Breaking: a batch with no request is a `StatusInvalidRequest`, and no longer a
  `StatusInvalidArgument`; `GoBatch` returns it at once.
- Breaking: a call whose context ends fails with an `*Error` of kind `StatusCancelled`
  that says whether the request was sent (`NothingWasSent`), and not with the error of
  the context. `errors.Is(err, context.Canceled)` is true as before; `err ==
  context.Canceled` is not.
- Breaking: `KeyBlock.CryptographicLength` and `CryptographicDomainParameters.QLength`
  are `*int32`: nil is absent, and a 0 is sent and read as a 0. Write a pointer to the
  number.
- Breaking: a list of one version in `Options.Versions` asks the server whether it has
  it, as a longer one does. To speak a version without asking, write `Version:
  kmipkit.Version21`.
- Breaking: a `Retry` with `Attempts` at 0 that says anything else is refused
  (`StatusInvalidArgument`).
- Breaking: `Pool.Close` closes the clients the pool lent, waiting for the call each is
  in. They went on working. Close the pool when their work is done.
- `Pool.ValidateRequest` and `PreviewRequest` need no connection: they neither open one
  nor wait for one.
- `Listener.Port` and `Address` are given after closing too.
- Breaking: no identifier (`ID{}`) in a request that a constructor makes
  (`NewDestroyRequest(ID{})`) is a `StatusInvalidArgument` when it is sent or added to a
  batch: it was sent without it, with a warning in the log, and in a batch the server
  took the object of the request before. Write
  `PlaceholderID(UniqueIdentifierIDPlaceholder)`.
- Breaking: `Transfer` moves nothing without `TransferOptions.Only`: a `nil` list, as
  one nothing was appended to, moved all that the client can see. Set `Everything` for
  that. `OnlyThese` is gone.
- Breaking: `PollResponse.Into` takes the version of the connection too, and reads the
  answer of a *Poll* in that version and in no other: write `answer.Into(&created,
  client.Version())`. It needs `kmipkit_c` 1.5.0.
- Breaking: it needs `kmipkit_c` 1.5.0 or newer, whose ABI is 2, and refuses an earlier
  one when it loads it. Take the library of the same release, or a newer one.
- Breaking: `TransferOptions.WrappingKeyInSource` and `WrappingKeyInTarget` are an `ID`:
  write `kmipkit.TextID("kek")`. Two empty texts, as two settings that nobody filled
  in, were taken as "no wrapping key", and with `AllowClearMaterial` the keys went in
  clear: now they are refused, as in the other languages. The zero `ID` is no key.
- Breaking: `HTTPSPath` turns HTTPS on by itself, as in Rust, in a client and in a listener.
  A path without `HTTPS` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- Breaking: `OnMessageExtension` of the handler is `OnMessageExtensions`, called once
  for each request with all its *Message Extensions*, and gives a slice of those to
  answer with. Rename it, look at each of what it is given, and refuse with
  `ResultReasonUnknownMessageExtension` only if one it does not understand is critical.
  It needs `kmipkit_c` 1.5.0.
- Breaking: an `*Error` of kind `StatusConfiguration` that a transport of the program
  returns says that nothing was sent: the call fails with that kind and
  `NothingWasSent`, and the transport stays open for the next one. For a transport whose
  connection is lost, return any other error.
- Breaking: `TLSDetails` of a transport of the program is asked each time the client or
  the pool is asked, and not once. It has to be ready to answer at any time.
- Breaking: `ErrorValues.Waited` is negative when the failure is not of a pool, and 0
  when the wait was less than a millisecond. Both were 0. Compare it with `>= 0`.
- Breaking: `NewEnvelope`, `Envelope.Accept`, `Rewrap` and `RewrapFile`, `ReadJWSKey`,
  `JWSKey.Sign`, `ReadSigningKey` and `BYOKWrap` take an `ID`, and `Envelope.Key` and
  `SigningKey.PrivateKeyID` give one: a server of KMIP 3.0 may name its objects by a
  *Reference* and take nothing else back. Give the one of the response; for a text, write
  `kmipkit.TextID(id)`.
- `Retire` takes a *Reference* too. With a place in a batch it fails with
  `StatusInvalidRequest`, and no longer with `StatusInvalidArgument`.
- `kmipkit-library` accepts a link in an archive only to a file beside it, as those of the
  releases are (`libkmipkit_c.so` to `libkmipkit_c.so.1`). A link to a file in a directory below
  was accepted too.
- Breaking: the checks for a `kmipkit_c` older than 1.5.0 are gone: the module needs ABI 2, which no earlier
  library has. `OpenSSLVersion()` and `FIPSState()` give one value, without an error: write
  `state := kmipkit.FIPSState()`. `InUse` of a pool is no longer -1. Every function is linked, so
  all work with a library linked statically too.

### Fixed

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
- In JSON and XML, `TextReadingLenient`, the default, also reads the name of a tag that differs from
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
- Streams sealed at the same moment could pass the limit of `ReuseDataKeyBytes` together. Nothing
  shares the data key of a stream until it ends now: of several at once, each asks the KMS for its
  own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is an error of kind `StatusConfiguration`. It was `StatusIntegrity`, as if the data had
  been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `SealFile`, `OpenFile` or `RewrapFile` replaced the target and only writing the rename to the
  disk fails (Unix), the error says that the target was replaced. It said that it cannot be written.
  `RewrapReport.Failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `kmipkit-library -release X.Y.Z`: the release of KMIPKit that has the versions given with
  `-version` and `-agility-version`, when its number is not theirs. From 1.4.0 on, GitHub has
  [one release for every package](../../docs/releases.md#one-release-for-every-package), and the
  command looks there for the C libraries.
- `PollResponse.Into(&response)`: the answer of *Poll*, read as the response
  of the operation polled, in place of a list of items
  ([docs/go/operations/poll.md](../../docs/go/operations/poll.md#basic-example)).
- `Client.SendOperation`, `AsyncPool.SendOperation`, `AsyncPool.GoOperation`
  and `Batch.AddOperation`: an operation of a vendor (`0x80000000` to
  `0x8FFFFFFF`) by its number and the fields of its payload
  ([vendors](../../docs/go/vendors.md#operations-of-a-vendor)).
- `HeaderFields`, in `Options`, `CallOptions` and `Batch`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/go/settings.md#the-fields-of-the-request-header)).
- `Batch.AnyOrder`: lets the server perform the requests of a batch in any
  order (KMIP 2.0 and 2.1).
- `Batch.Extensions(receipt, fields)`: fields of a vendor for one request of a
  batch, as `CallOptions.Extensions` gives them to one sent alone.
- `ErrClosed`: what `errors.Is` finds in the error of an object used after its
  `Close`.
- `TransferOptions.OnlyThese`: `Only` is the whole list, even if it is empty. Without
  it a `nil` list still moves all the client can see.
- `Attributes` has a method for each of the 122 attributes of KMIP, to add it
  (`AddActivationDate`, `AddUsageLimits`...), and what reads it (`ActivationDate()`, `UsageLimits()`...), with
  no tag
  ([docs/go/requests.md](../../docs/go/requests.md#every-attribute-by-its-name)).
- A struct for each structure of KMIP (`UsageLimits`, `KeyWrappingSpecification`,
  `SplitKey`, `OpaqueObject`, `Digest`, the transparent keys, every credential...), with a
  field for each of its own. `ToItem` makes the item a request takes, and says why when it
  cannot; `FromItem` reads the one of a response. Those there were have both too, and
  `KeyBlock` has fields for a key that is wrapped or transparent.
- `Options.Credentials`: credentials of any type (device, attestation, one-time password,
  ticket...) sent by every connection made with the options, those of a `Pool` or an
  `AsyncPool` included.
- `DecodeWith`: an item read within limits of the program's own, the most bytes and the
  deepest nesting; `Item.DescribeNaming`: the text of an item with what is a vendor's by
  its name; and `ListenerOptions.VerifiesClients`, whether the options ask whoever
  connects for a certificate.
- `AsyncPool.TLSDetails`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `VendorTags` and `VendorValues`: every tag and enumeration value
  that a vendor's product adds to KMIP, each a `VendorEntry`.
- `Error.Values`: what an error knows as values, an
  `ErrorValues`: the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- `Options.WithC` gives the options, as `kmipkit.h` has them, to another C
  library of KMIPKit: `kmipkit-agility` uses it.
- `Listener.Incoming`, which gives an `*Incoming` before the TLS handshake, and its `Handshake`: a slow
  server holds no other; and `Listener.Address`, the whole address a listener is at
  ([docs/go/server-requests.md](../../docs/go/server-requests.md)).
- `Pending.Cancel`, and `StatusCancelled`: a request given with `Go`, `GoRaw` or `GoBatch` can be
  abandoned.
- A `Transport` may carry JSON or XML (`Encoding`), say its TLS details
  (`TLSDetails`) and limit one exchange (`LimitNextExchange`), and one that is a `Responder` carries
  the requests of the server for `Client.Serve`. They need kmipkit_c 1.4.0.
- `MessageLength`: the size of the TTLV message that starts with a header, for a transport
  that reads from a stream. It needs kmipkit_c 1.4.0.
- `Handler.OnMessageExtension`: reads the *Message Extensions* a server puts in its
  requests, and may answer them. It needs kmipkit_c 1.4.0.
- `Event.Context`: the `context.Context` of the call an event is of, for a client, a pool and
  an `AsyncPool`; and `Client.WithContext`, `Pool.WithContext`, `AsyncPool.WithContext` and
  `SigningKey.WithContext`, a view whose calls have a context, for what takes a client and no
  `ctx` (an `Envelope`, `Transfer`). `Record` of the module `otel` makes the span of each call under
  that of its context. It had no parent
  ([docs/go/telemetry.md](../../docs/go/telemetry.md#the-parent-of-a-span)).
- `BatchResults.Payload` gives the payload of an answer of the batch that could not
  be read, as the server sent it, and not only of an operation of a vendor
  ([batches](../../docs/go/batches.md)).
- The limits of an envelope as constants (`EnvelopeSegmentSize`,
  `EnvelopeMinSegmentSize`, `EnvelopeMaxSegmentSize`, `EnvelopeReuseBytes`,
  `EnvelopeMaxReuseMessages` and `EnvelopeMaxReuseBytes`), and `Envelope.Key`, the
  identifier of the KMS key it seals with.
- `ErrorValues.Missing` and `Unexpected`: whether the item `Tag` is what the structure
  `ParentTag` lacks, or what does not belong in it.

### Changed

- A request of an `AsyncPool` whose context ends is abandoned: it is not sent, or its connection is
  closed. It went on, and only its answer was dropped. `AsyncPool.Retire`, which sends several,
  stops where it is: the object may be left revoked, or deactivated, and not destroyed.

### Deprecated

- No identifier (`ID{}`) in a request that a constructor makes. It is
  sent as before, with a warning in the log (`log/slog`): in a batch the server takes
  the object of the request before. The next MAJOR refuses it. Write
  `PlaceholderID(UniqueIdentifierIDPlaceholder)`.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before. With the shared library 1.4.0.
- What a trace panics with is logged (`log/slog`) as `a trace failed; the call goes
  on`. It was dropped.
- A copy of an `Envelope` or of a `BlindIndex` (`other := *envelope`) is the same
  object, as the documentation says. Closing one freed what the other went on
  using, and freed again.
- A copy of a `SigningKey` or of a `JWSKey` (`other := *key`) keeps the native key. It
  was freed with the original, when that was collected, and the copy went on using it.
- A `Pool` that `NewPool` did not make (`&Pool{}`) is a closed one, as an `AsyncPool` is:
  its `Close`, `Acquire`, `Idle` and `InUse` panicked.
- The `String` of a copy of a `Pending` says how the request went: it could wait for ever.
- The `Decrypter` of a `SigningKey` sends a nil ciphertext as an empty *Data*, and
  refuses a key whose private identifier is empty (`StatusConfiguration`). It sent
  neither, and with no identifier the server uses the last key of the connection.
- A call of a `Client`, a `Connection` or an `AsyncPool` could, very rarely, be
  taken for one made in a function of the same object, and fail with
  `StatusInvalidArgument`: when its goroutine moved to the thread that such a
  function had just left.
- A *Rotate Name* given as an item is sent in the form of the connection's version,
  whichever form it was written in (the text of KMIP 3.0 or the structure of KMIP 2.1),
  as a *Name* is: it was refused when the two differed. With the shared library 1.4.0.
- A request message whose *Credential* is of a type for which KMIP gives no structure
  (any but Username and Password, Device, Attestation, One Time Password, Hashed
  Password and Ticket) is read whatever its *Credential Value* is, and the value is kept
  as it came: one that was not a structure was refused, and the whole message with it.
  With the shared library 1.4.0.
- A listener on macOS does not fail with an error of the connection when a server is
  gone just after connecting: it is the handshake of that connection that fails, as on
  the other systems. With the shared library 1.4.0.
- `SetTrace(nil)` removes the trace in the library as well: an empty one stayed there, for
  which the text of every exchange was still made. With the shared library 1.4.0.
- `client.TLSDetails()`, with a connection for each request, gives what TLS agreed on for
  the last one, closed after its request: it gave `false`, because no connection is open
  between requests. With the shared library 1.4.0.
- `Close` and the settings of an `Envelope`, called from one of its own streams or from
  another function that its call calls (a trace), are an error of kind
  `StatusInvalidArgument`, as those of a `Client` are: they waited for ever. And a
  stream that seals or opens with its own envelope no longer waits for ever while
  another goroutine closes it.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- Moving keys between servers refuses a wrapping key whose *State* cannot be read: it was
  taken for an *Active* one. With the shared library 1.4.0.
- The hint of a refused connection says that HTTPS may be on another port, not that it
  usually is: KMIP asks for 5696 for both. With the shared library 1.4.0.
- When OpenSSL cannot check here a signature that the server made, the error says so (its kind
  is that of a configuration), and not that the server's signature is wrong. The signature is
  not given, as before. With the shared library 1.4.0.
- The answer of a transport of the program is refused by its size, over 16 MiB, before the
  library copies it, not after.
  With the shared library 1.4.0.
- An ECDSA signature is checked by the provider of OpenSSL in use, as the others are: with
  its FIPS provider on, the check went round it. What it answers is the same. With
  the shared library 1.4.0.
- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md). With the shared
  library 1.4.0.
- `TextID("")` is an identifier that is an empty text, and is sent as it is, for the server to
  refuse. It was no identifier: in a batch of KMIP 2.x, the ID Placeholder, so a *Destroy* of
  it could destroy the object an earlier request made.
- `Envelope.SealStream` and `OpenStream` fail with `io.ErrShortWrite` if a writer takes
  fewer bytes than it was given and says no error. What it did not take was lost.
- `Envelope.SealStream` and `OpenStream` fail with the `io.ErrUnexpectedEOF` of a
  reader, that of the body of an HTTP answer cut short. It was taken for the end, and a
  part of the data was sealed as if it were whole.
- `Envelope.ReuseDataKey` and `CacheDataKeys`: a time above zero and below a millisecond
  is one millisecond. It was zero, which turns the setting off. A negative one is an
  error of kind `StatusInvalidArgument`: it was zero too.
- `Envelope.RewrapFiles`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was in its list twice. With `kmipkit_c` 1.4.0.
- A header whose KMS key identifier has a zero byte is not sealed data
  (`StatusIntegrity`), and no envelope seals with such a key: C text cannot hold it, so
  what named the key was another text there. With `kmipkit_c` 1.4.0.
- An item that was read with a zero character in a text can be written again. It was refused,
  as C text cannot hold it. The text fields of a request still refuse one.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. With `kmipkit_c` 1.4.0.
- The depth and the number of attributes of an XML are looked at before it is parsed. With `kmipkit_c` 1.4.0.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `ReuseDataKey` and the native library of this release, a data key seals 1 GiB of
  data at most (`Envelope.ReuseDataKeyBytes` changes it): at most one more *Encrypt* for
  each GiB. And more than 2^32 messages count as 2^32.

### Added

- `Transfer`, with `TransferOptions`, `TransferReport` and `TransferredObject`: moves
  the keys and other objects of a KMIP server to another, wrapped on the way, with a
  rehearsal, a run that can be stopped, a report and the table of old and new
  identifiers ([docs/go/transfer.md](../../docs/go/transfer.md)). Of the real servers, it has run
  on Cosmian KMS and Utimaco ESKM.
- `BYOKWrap` and `Cloud`: takes a key of the KMS to AWS KMS, Azure Key Vault or
  Google Cloud KMS, wrapped by the KMS in the file that the cloud imports
  ([docs/go/byok.md](../../docs/go/byok.md)).
- `SigningKey` and `ReadSigningKey`: a private key that stays in the KMS as a
  `crypto.Signer` and a `crypto.MessageSigner`, for `crypto/tls` and `crypto/x509`,
  and a `crypto.Decrypter` of RSA
  ([docs/go/platform-keys.md](../../docs/go/platform-keys.md)).
- `JWSKey`, `ReadJWSKey` and `JWKSet`: signing JSON Web Tokens with a private key that never leaves
  the KMS, and publishing its public key as a JWK Set. The signature is as JWS
  writes it and checked before it is given; the example, a module of its own, has the signer for go-jose
  ([docs/go/jwt.md](../../docs/go/jwt.md)).
- `BlindIndex`, `NewBlindIndexKey` and `OpenBlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Its key is made once, kept sealed by the envelope, and used
  in memory: no call to the KMS for each value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
  `Fingerprint` of a `sqlfield.Field` gives that column to a statement
  ([docs/go/field-encryption.md](../../docs/go/field-encryption.md#finding-a-row-by-its-value)).
- `Envelope.ReuseDataKeyBytes`: how many bytes of data a data key reused by
  `ReuseDataKey` seals, 1 GiB unless told otherwise. No setting makes a data key seal
  more than 2^32 messages or be shared for more than 1 TiB.
- `Envelope.ClearDataKeys`: erases the data keys kept by `ReuseDataKey`
  and `CacheDataKeys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/go/envelope.md](../../docs/go/envelope.md)).
- `Transfer`, `BYOKWrap`, `SigningKey`, `JWSKey`, `BlindIndex`, `Envelope.ReuseDataKeyBytes`
  and `Envelope.ClearDataKeys` need a kmipkit_c of 1.3.0 or later: with an older one only
  they fail.
- `Closed` of `Client`, `Pool`, `AsyncPool`, `Listener`, `Connection` and `Envelope`.
- `LibraryPath`: the file the native library was loaded from.
- `Attributes.AddUsage`: the *Cryptographic Usage Mask*, as `WithUsage` adds it.

### Fixed

- `Connection.Peer` and `Connection.PeerCertificate` answer inside a function of the
  handler and once the connection is closed, where they gave `""` and `nil`, as if there
  were no certificate, and in another goroutine while `Serve` runs, where they waited
  for it.
- The hint of an error of integrity names `Envelope.Accept` and not the method of Rust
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
- `Connection.Close` in another thread ends a `Serve` under way at once, with
  an error of kind connection, instead of waiting for it. With a native library
  older than 1.2.0 it waits, as before.
- A trace that prints every event prints one more line per call, the new
  `EventCall`.

### Added

- The package `sqlfield`: columns sealed with an envelope through
  `database/sql`, with any driver. `Column.String`, `NullString` and `Bytes`
  are arguments of a statement that are sealed and destinations of `Scan`
  that are opened, bound to their column
  ([docs/go/field-encryption.md](../../docs/go/field-encryption.md)).
- Metrics and traces: `EventCall`, once per call when it ends, and
  `EventPoolWaited`; `Event` gets `Operation`, `Duration`, `ErrorKind` and
  `ResultReason`; `Pool.InUse` and `AsyncPool.InUse` (-1 with a
  kmipkit_c older than 1.2.0). The module
  `github.com/garaguv/KMIPKit/bindings/go/otel` makes OpenTelemetry metrics
  and spans of them ([docs/go/telemetry.md](../../docs/go/telemetry.md)).
- `Envelope.RewrapFiles`: moves sealed files to the envelope's KMS key in
  place; `RewrapReport` says how many were rewrapped or already done, and each
  file that failed with its error. Needs kmipkit_c 1.2.0 or later: with an
  older one it returns an error of kind `Configuration`. A stopped run goes on
  when it is run again.
- `ListenerOptions.MinimumTLSVersion`, `CipherList` and `CipherSuites`: the
  oldest TLS a listener accepts and the cipher suites of TLS 1.2 and of
  TLS 1.3 it accepts, as `Options` has them. Unset, a listener behaves as
  before. They need the shared library of this release: with an older
  one, giving them is an error of `Listen`.
- `ListenerOptions.MessageTimeout`: the longest a whole message may take on
  a connection of a listener, from its first byte to its last, received or
  sent; 120 s by default, negative for no limit. With an older native
  library, giving it is refused in the same way.
- `CallOptions.ClientCorrelationValue` and `Batch.ClientCorrelationValue`:
  the *Client Correlation Value* of a request header, a text a server may
  write in its logs. An older native library ignores it.

### Fixed

- With the native library of this release, `Envelope.RewrapFile` over a file
  that exists keeps its permissions, its owner and its group (on Unix), or
  fails and leaves it as it was if the system does not let the program: the
  file was its owner's alone afterwards, and of whoever ran the program. A
  target that is a link is followed instead of replaced.
- Sealing, opening and rewrapping a file write its directory to the disk after
  the rename (on Unix), so a power cut does not undo it. With the native
  library of this release.

## [1.1.1] - 2026-12-18

### Fixed

- Envelope streams: what the caller's reader or writer panics with,
  `SealStream` and `OpenStream` panic with, instead of returning "the read
  function failed (2)" without its cause.

## [1.1.0] - 2026-12-18

### Added

- Envelope encryption: `Envelope` seals bytes, streams and files here
  with a data key of their own that a KMS key protects, opens them,
  rewraps them for another KMS key, and `EnvelopeInfo` reads what sealed
  data says of itself ([docs/go/envelope.md](../../docs/go/envelope.md)).
  `StatusIntegrity`: sealed data that does not open. Its functions are
  not linked as the others are: with a library older than 1.1.0 the
  program still loads, and `NewEnvelope` fails.
- The command `kmipkit-library` (`go run
  github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@vX.Y.Z`):
  downloads the archive of the C library's release for this platform,
  checks it against the release's `SHA256SUMS`, unpacks it in the user's
  cache and prints what to set; `-agility` for the library of
  crypto-agility too. It needs neither cgo nor the C library.
- `OpenSSLVersion()`: the OpenSSL the library runs with. It is looked up at
  run time, so the module still builds and runs with a library older than
  1.1.0, where it returns an error.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program is a
MAJOR version. The breaking changes since 0.4.0 come first under *Changed*; how
to adapt a program, with code, is in
[stability](https://github.com/garaguv/KMIPKit/blob/bindings/go/v1.0.0/docs/go/stability.md#from-04-to-10). It needs the headers and
the library of `kmipkit_c` 1.0.0 (`c-v1.0.0`, ABI 1) or a newer one of that
ABI.

### Added

- The request hook: `Options.RequestHook` and `Client.SetRequestHook` take a
  `RequestHook`, which answers each request message with a `Verdict` (`Send`,
  `Refuse`, `Fill`, or `FillAndWipe` for a message made for one request, which
  may carry a key). A refused request fails with `StatusRefused`, and nothing
  is sent ([the request hook](https://github.com/garaguv/KMIPKit/blob/bindings/go/v1.0.0/docs/go/request-hook.md)). The module
  `go-agility` applies its policies with it.
- `Options.Groups` sets the key exchange groups to offer, such as the hybrid
  post-quantum `X25519MLKEM768`, and `Client.TLSDetails` says what TLS agreed
  on (`TLSDetails`: version, cipher suite, group).
- `Batch.Ephemeral(receipt)` marks a request of a batch *Ephemeral*: the server
  keeps its *Data* output instead of returning it, for a later request of the
  batch to name (`DataOutputOf`). The example `reencrypt` changes the key under
  encrypted data with it.
- An `AsyncPool` can be changed while it is used, from any goroutine:
  `AddCredential`, `RemoveCredential`, `AddVendor`, `SetUnreadableAttributes`,
  `SetSettings`, `Settings`, `SetTrace` and `SetRequestHook` ([changing the
  pool](https://github.com/garaguv/KMIPKit/blob/bindings/go/v1.0.0/docs/go/concurrency.md#changing-the-asynchronous-pool)).
- `AsyncPoolOver`: an `AsyncPool` over a `Transport` of the program.
- `ListenerOptions.HandshakeTimeout`: how long a server's whole TLS handshake
  may take.

### Changed

- **Breaking:** the module is `github.com/garaguv/KMIPKit/bindings/go`: the
  GitHub account `NeverWe1come` is now `garaguv`. Change the path in the
  imports and in `go.mod`. The versions up to 0.4.0 keep the old path, where
  `go get -u` finds no newer one.
- **Breaking:** `CryptographicParameters.Random` is a `Secret`, as
  `InputKeyMaterial`: it was printed. A `[]byte` and a `Secret` are assigned to
  each other as they are; where the exact type counts (a `*[]byte`), convert
  it.
- **Breaking:** a type of a request is no longer a `Response`, nor one of a
  response a `Request`. A program that gave one for the other stops compiling:
  the library read one structure of C as another, and the program could crash.
  A type of the program that embeds a request and has an `Op` of its own is
  refused.
- What used or closed, from a trace, a transport or a handler, the client or
  the connection that is calling it waited for ever. It gets an error of kind
  `StatusInvalidArgument`, and so does `AsyncPool.Close` in a trace, in the
  `Exchange` of its own transport or in a handler of the library's logs.
- `LinkAttribute` refuses an identifier with a zero byte: it made a link to
  nothing.
- The whole TLS handshake is bounded by the `Timeout`, in a client and in a
  listener, not only each read and write of it.
- What a server sends: a batch stops at the first request that fails, as KMIP
  says, unless it says *Continue*, and *Undo* is refused (*Feature Not
  Supported*). Before, the rest was always performed. `Client.Serve` is refused
  at once on a client that opens a connection per request or uses HTTPS.
- Answers that KMIP does not allow and were taken are refused: those of [the C
  library](https://github.com/garaguv/KMIPKit/blob/bindings/go/v1.0.0/crates/kmipkit-ffi/CHANGELOG.md), under *Changed*.

### Fixed

- Changing `Pending.Response` while a request of an `AsyncPool` was in flight
  made the answer be read as another structure, and the program could crash.
  The answer is written in the response given to `Go`. Printing a `Pending`
  while its answer arrived was a race.
- A copy of a `Client`, an `AsyncPool`, a `Listener` or a `Connection` (which
  `go vet` reports) used, or freed again, what the original had freed. It is
  now the same object as the original.
- `Send` without a response, and a request of a batch without one, copied the
  answer, a key perhaps, into Go memory that nobody could wipe.
- A request that is not repeated (*Create*, *Encrypt*, *Sign*...) no longer
  fails because the server closed the connection while it was idle: that is
  seen before it is written, and it goes on a new connection
  ([connections](https://github.com/garaguv/KMIPKit/blob/bindings/go/v1.0.0/docs/connections.md#a-lost-connection-is-opened-again)).
- `Pool.Acquire` could fail as if the pool were closed when the garbage
  collector ran at the last use of the pool, and one that waited while the pool
  was closed could give a client of a closed pool.
- Using an `AsyncPool` from its trace while another goroutine was in `Close`
  blocked both for ever. Now the use fails, as the pool is closed.
- A `Handler` changed while it serves goes on with the functions it had.
- `Decode` and `DecodeNaming` read TTLV of any size: they refused more than 16
  MiB. What a server sends keeps the limit of its connection.
- A trace put names of Go in what the server said (`Event.Text`,
  `Event.Error`): only the hint is translated. A handler of the logs that set
  them while another goroutine did could leave the level of one with the logger
  of the other.
- The documentation said that connecting agrees on the newest version both ends
  speak: it is the one the server prefers. That of
  `CryptographicParameters.IVLength` says bits, as KMIP does, not bytes.

## [0.4.0] - 2026-12-12

### Fixed

- Retiring an Active object over KMIP 3.0 marked it Compromised whatever the
  reason was, because *Revoke* always does there. Now it is deactivated
  (*Deactivate*), and revoked only if the reason is a compromise. KMIP 2.0 and
  2.1 are as they were ([retiring an object](../../docs/shortcuts.md#retiring-an-object)).
- *Check*: the library refused the answer that denies the use, because KMIP
  leaves the *Unique Identifier* out of it. `UniqueIdentifier` of `CheckResponse` is the zero `ID` then.


### Added

- The built-in profile of Utimaco ESKM 8.50.0 and 8.54.9: `FindProfile` with
  `"utimaco_eskm"`.
- `Options.MaximumTLSVersion`: the newest TLS offered, to see whether a
  server accepts TLS 1.2.
- `PKCS11Function`: the number of each function of PKCS#11 3.0 for
  `PKCS11` (`PKCS11FunctionCInitialize` is 1).
- Links in every version: `LinkAttribute`, `LinkTag` and `Item.Link`.
- `ExchangeTimeout` of `CallOptions` and `Batch`: a time limit for one call
  or batch, instead of the connection's.
- `Client.RemoveCredential`: stops sending a credential, such as a ticket
  after *Logout*.
- `Handler.OnMessage`: told the KMIP version of each message the server sends.
- The probe also looks at what no setting changes, and says what departs
  from KMIP: `ProbeResult.Observations`, with `ProbeObservation` and `ProbeVerdict`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `ProbeOptions.ProductVendor`: who makes the product, for a
  server that does not say it.

### Changed

- The probe measures nothing of a server that does not say its name, its
  version (`major.minor.patch`) or its vendor until they are given: the run
  fails at once and says which option gives each. Before, it took the
  vendor's name for the product's, and a missing version ended the run with
  code 2 after measuring.

## [0.3.0] - 2026-12-11

### Added

- Where an error comes from: `errors.Is(err, kmipkit.ErrServer)` (the
  server answered in KMIP, and its answer is not a success: `StatusServer`,
  `StatusPending`, `StatusNotPerformed`) and `errors.Is(err,
  kmipkit.ErrLibrary)` (there is no KMIP answer to act on: every other
  kind). `Error.Origin` and `Status.Origin` give it as a value,
  `OriginServer` or `OriginLibrary` (docs/go/errors.md).
- `Error.Detail`: the technical detail of an error, apart from its message
  (what OpenSSL or the operating system said, where in the server's answer
  the problem is).
- The library's logs, off by default: `EnableLogging(level, logger)` gives
  them to a `log/slog` logger (`slog.Default()` if it is nil),
  `DisableLogging` turns them off, `LoggingLevel` says the level in force
  and `LevelTrace` is the most detailed. Without changing the program,
  `KMIPKIT_LOG=debug` writes them to the standard error and
  `KMIPKIT_LOG_FILE` to a file. An `AsyncPool` logs its TLS and HTTPS as a
  `Client` does. They never carry a key, a password or data
  (docs/go/diagnostics.md, "The library's logs").
- The [profile probe](../../docs/go/probe.md): `Probe` measures what a
  server needs beyond the standard and gives its profile and a report
  (`ProbeOptions`, `ProbeResult` with `ProbeFinding`, `ProbeObject` and
  `ProbeLost`); `ProbeCleanup` finishes a run that was killed. It leaves
  nothing of its own on the server that can be used, however the run ends:
  the end of the context, at any moment, cleans up before `Probe` returns,
  with both the result (`ProbeResult.Stopped`) and the context's error.
  `examples/probe`.
- The command `cmd/kmipkit-probe`, the same as in every language, and
  `ProbeCommand` to run it inside a program.
- The build tag `kmipkit_no_probe`, for a library built without the probe.

### Changed

- The text of every error. `Message` starts with where the error comes
  from, `KMIP server: ` or `KMIPKit: `, and is a sentence for a person:
  `KMIP server: Get refused (Item Not Found): "no object with id 42"`,
  `KMIPKit: could not connect to kms.example.com:5696 (connection
  refused)`. OpenSSL's errors and the system's are in `Detail()`.
  `Error()` is that message, without `kmipkit: ` and the kind in front
  (`kmipkit: SERVER: ...`). A program that looks for words in an error has
  to change: decide by `Kind` and `ResultReason`, which are the same as
  before.
- The library's own words are ASCII everywhere, so that any console shows
  them: a duration in a trace's text or a message is written `226.454us`,
  where it was `226.454µs`.
- A message, a hint and a detail are one line each, whatever the server
  said: a control character in it is written as an escape (`\n`).
- A TLS handshake that takes longer than it may says so: `KMIPKit: could not
  connect to kms.example.com:5696 in time`, of kind `StatusTimeout`, and
  `NothingWasSent` is true, as it is now of every connection that could
  not be opened. It was `StatusTLS`, with the words `a nonblocking read
  call would have blocked`.
- The hints that said a profile can be written for a server the library has
  none for now name the program that writes it, `kmipkit-probe`.
- The format of a profile file is settled: a file with `format: 1` will be
  read the same way by every later version.

## [0.2.0] - 2026-12-10

### Added

- Which profile a server needs: `Client.DetectProfile` asks it (*Query
  Server Information*), `AsyncPool.DetectProfile` asks it through the
  pool, and `IdentifyProfile` reads an answer to *Query* the program has
  (only its `VendorIdentification` and `ServerInformation` are given to
  the library, so what else it holds is never an error); all give a
  `DetectedProfile`: what the server said, the
  product, `Profiles` (`Profile()`, the first), the `Nearest` older one
  when there is none for that version, and `String()`, the sentence for
  people. Nothing is applied: the program decides
  ([decision 0031](../../docs/decisions/0031-discovering-and-loading-server-profiles.md)).
- Profiles loaded at run time from a file or a text, in the format of
  `docs/profiles/format.md` (provisional, `format: 1`): `LoadProfile`,
  `ParseProfile`, `LoadProfileFile`, `LoadProfileText`, `ValidateProfile`.
  A loaded profile is the library's for the rest of the program:
  `FindProfile`, `Profiles`, `Options.Profile`, the detection and the hints
  know it; a file is refused with an error of kind `StatusInvalidArgument`
  that says its line, column and key.
- `Profile.Source`, `Profile.BuiltIn`, and `Profile.Identifies`, a
  `*ProfileIdentity` with `VersionFrom` (`VersionFromServerVersion`).
- The hints that name the profiles also name `Client.DetectProfile`; a
  request refused as malformed in JSON or XML on a connection without a
  profile has a hint that says so.
- The example `profiles` prints what each server says it is, and loads
  `KMIP_PROFILE_FILE` first if it is set.

### Fixed

- The identifier check (`IdentifierCheck`) no longer fails a request of a
  batch that goes on with a multi-part operation (a *Correlation Value* and
  no *Unique Identifier*, KMIP 2.x) after a request that made another
  object: its key is the one of the operation it continues, and it is not
  compared.
- A host with a port (`kms.example.com:5696`), an IPv6 address in brackets
  (`[::1]`), or a host with `/`, `?`, `#`, `@`, `\`, `%` (outside the zone
  of an IPv6 address), a space or a control character, fails to connect
  with `StatusConfiguration` that says why, before any address is looked
  up; the port is a setting of its own, and the hint says so
  (`Options.Port`). Before, the name was looked up and not found.
  An IPv6 address with a zone (`fe80::1%eth0`) is now verified over TLS
  as the address without its zone, which names an interface of this
  computer, and no server name is sent for it; before, `fe80::1%eth0` was
  sent as the server name and checked as a DNS name, so a certificate for
  the address `fe80::1` was refused.
- The deepest nesting read (`MaxDepth`, of a client and of a listener) is
  at most 128 levels: a larger value is taken as 128. With a very large
  one, a deep enough message could overflow the stack of the thread
  reading it and abort the process.
- A JSON or XML message nested deeper than 64 levels was refused, even
  with a `MaxDepth` that allows it (up to 128): the TTLV made of it was
  written with the default limits. It is now written with those that read
  it.
- `FindProfile` and the detection took a version with a sign (`+5.30.0`) as `5.30.0`: each part of
  a version is digits only, as in a profile file.
- `Item.String` (and `Attributes.String`) keeps each item on its line: a
  line break, a tab or another control character in a text is written
  escaped (`\n`, `\t`, `\u{1b}`), and so a backslash is `\\`. Before, a
  text with a line break went on to the next line, where it looked like
  another item.
- With an exchange timeout (now the default), a connection the server had
  closed failed on macOS with an error other than a lost connection, and
  no hint: macOS refuses to change the timeout of such a socket. It is now
  reported as the lost connection it is.
- The hint of a timeout names `Options.ExchangeTimeout` too, the bound on
  a whole exchange, and not only the one on each read and write.

### Changed

- `Profile.Name` is the product in lower case with `_` between its words,
  for a loaded profile too; for a built-in profile it is what it was.
- `Profiles` lists the loaded profiles after the built-in ones, and reads
  the list again on each call.

- The C memory a call is written into (which may hold a key or a password)
  is overwritten through a volatile pointer before it is freed, in one C
  function (`kmipkit_go_wipe_free`, shim.c), instead of a `memset` and a
  `free` called from Go: the zeros cannot be left out by a compiler that
  sees the memory freed next, and each block takes one cgo call instead of
  two.
- `Options.ExchangeTimeout` is 120 seconds when 0 (the default): a server
  that answers a few bytes at a time can no longer hold a call for ever. A
  negative duration still sets no bound beyond `Timeout`.

## [0.1.0] - 2026-12-10

The first release of the Go module
`github.com/NeverWe1come/KMIPKit/bindings/go`, tagged
`bindings/go/v0.1.0`
(`go get github.com/NeverWe1come/KMIPKit/bindings/go@v0.1.0`): every
operation, setting and feature of the C library `kmipkit_c` through cgo,
for Go 1.24 or later, with no dependency outside the standard library. The
module is compiled against the headers of a `kmipkit_c` of ABI 1 and runs
with its library: the archive of the GitHub release `c-v0.1.0`, or one
built from source, found with pkg-config (or `CGO_CFLAGS` and
`CGO_LDFLAGS`). The library it calls is tested against the test cases
OASIS publishes with KMIP and against one real server, Cosmian KMS 5.30.0.

### Added

**The module**

- Every operation, setting and feature of the C library through cgo:
  typed requests and responses, clients, pools, the asynchronous pool,
  batches, items, listeners; contexts and goroutines.
- Linking with pkg-config, or with `CGO_CFLAGS` and `CGO_LDFLAGS` (tag
  `kmipkit_manual`); without the asynchronous pool (tag
  `kmipkit_no_async`).
- `ABI`, `ABIVersion()`, `LibraryVersion()` and `ModuleVersion`.
- A program built for one ABI stops when it starts with a library of
  another, saying which file it loaded and both numbers.
- A panic of the native library (a defect) does not end the process: a
  call returns an `*Error` of kind `StatusInternal`, a request of an
  `AsyncPool` that the library loses arrives on its channel with
  `StatusInternal`, and a getter of the library returns an empty value
  (docs/go/safety.md).
- The names of the specification as Go writes initialisms: the item
  constructors `Text` and `Bytes` (the `ItemType` constants keep the
  type's name: `ItemTypeTextString`); the methods of `Client`, `Pool` and
  `AsyncPool` `MAC`, `MACVerify`, `PKCS11`, `RNGRetrieve` and `RNGSeed`,
  with their types `MACRequest`/`MACResponse`,
  `MACVerifyRequest`/`MACVerifyResponse`, `PKCS11Request`/`PKCS11Response`,
  `RNGRetrieveRequest`/`RNGRetrieveResponse` and
  `RNGSeedRequest`/`RNGSeedResponse`; the fields named after a tag keep
  the capitals of the tag's name: `IVCounterNonce` (of `EncryptRequest`,
  `EncryptResponse`, `DecryptRequest`), `MACData` (of `MACResponse`,
  `MACVerifyRequest`), `RNGParameters` (of `QueryResponse`).
- A getter for every optional field of a request or response that is a
  pointer to a value (`QueryResponse.GetVendorIdentification()`): the
  value, or its zero value when it is absent, as protobuf's getters.

**Connections, calls and the raw send**

- `Options.ConnectRetry`: Rust's `ClientBuilder::connect_retry`.
- `Options.ExchangeTimeout`: the longest a whole exchange may take,
  writing the request and reading its whole response (Rust's
  `ClientBuilder::exchange_timeout`). 0, the default, or negative: no bound
  beyond `Timeout` for each read and write. When it passes, the call fails
  with `StatusTimeout`, and is sent again as `Retry` says.
  `Options.ConnectTimeout` bounds the TCP connection only, to each address
  of the host; `Options.Timeout` each read and write after it, the TLS
  handshake's too.
- `IdentifierCheck`, with `IdentifierCheckMatch` (the default) and
  `IdentifierCheckOff`, a field of `Options`, `CallOptions`, `Batch` and
  `Settings` (`client.SetSettings`, `client.Settings`): a response to an
  operation on one object (Get, Activate, Revoke, Destroy, Encrypt,
  Decrypt, Sign, Get Attributes...) must name the object its request
  named, as KMIP says, or the call fails with `StatusInvalidResponse`,
  with a message that names both identifiers and a hint that names the
  setting. In a batch, a request by ID placeholder must be answered with
  an identifier an earlier item returned. Nothing changes on the wire;
  `IdentifierCheckOff` stops the comparison, for a server that writes
  identifiers in a form of its own. No profile sets it.
- `Client.SendRaw` gives the payload as the server sent it, every
  attribute included, also with `UnreadableAttributesKeep` in the call,
  the connection or its profile.
- `AsyncPool.SendRaw(ctx, request, options)` and `AsyncPool.GoRaw(request,
  options, done)`: the raw send through the asynchronous pool, with the same
  guarantee as `Client.SendRaw`; `Pending.Payload` holds the payload of
  `GoRaw`.
- `Pool.ValidateRequest(request, options)` and `Pool.PreviewRequest(request,
  options)`: those of `Client` and `AsyncPool`, on a connection the pool
  takes for the check and gives back; nothing is sent. `ValidateRequest`
  and `PreviewRequest` of an `AsyncPool` need no connection of the pool:
  they do not wait while every connection is in use.
- A client over a transport of the program's own (`ClientOver`) closes the
  transport as soon as an exchange fails (its `Close`, if it is an
  `io.Closer`), and every later call fails with `StatusConnection` without
  sending anything: a late answer must not be read as the answer to the
  next request. Make a new client over a new transport then. The request a
  `Transport` is handed is erased when `Exchange` returns or panics.

**Settings and server profiles**

- Server profiles and the settings of a connection, a call and a batch
  ([docs/profiles.md](https://github.com/garaguv/KMIPKit/blob/bindings/go/v0.1.0/docs/profiles.md)): `Profile` and
  `FindProfile(product, version)` (an error naming the known versions for
  any other; the product as the library names it, `"Cosmian KMS"` for
  `"cosmian_kms"` or `"cosmian kms"`, so that two profiles found by
  different spellings are equal), `Options.Profile`; the settings
  `TagNames`, `MaskNames`, `JSONNumbers`, `JSONDateTimes`,
  `StructureTypes`, `XMLNamespace`, `TextReading` and `Negotiation`, with
  their constants, as fields of `Options` (and so of `Pool` and
  `AsyncPool`); those that concern one message (and `EnumerationNames`,
  `ExtensionNames`, `UnreadableAttributes`) as fields of `CallOptions` and
  `Batch`, which come before the connection's, which come before its
  profile's; `ListenerOptions.Naming`, and the flags `HexadecimalTags`,
  `MaskNumbers`, `HexadecimalNumbers`, `HexadecimalDateTimes`,
  `StructureTypes`, `XMLNamespace` and `StrictReading` of `Naming`. Masks
  are written by the names of their bits in JSON and XML unless told
  (`MaskNamesNumber`, or the Cosmian KMS profile), as the C library does.
- Everything the Rust library has of profiles and settings: `Profiles()`
  lists the profiles of the library, and each `Profile` says what it sets
  and why (`Name`, `Vendor`, `Entries` with `ProfileEntry` and
  `ProfileNote`, `Settings`, `Negotiation`); `Settings`, the twelve settings
  of a connection, a call and a batch as one value, with `Settings.Or`,
  `Options.SetSettings`, `CallOptions.SetSettings` and `Batch.SetSettings`;
  `Client.SetSettings` and `Client.Settings`, to change the settings of a
  client already connected (on a client lent by a `Pool`, until it is
  given back). The example `examples/profiles`: two servers that need
  different things, with the same code.
- `client.AddVendor(vendor)` gives the product's names in JSON and XML:
  from then on every exchange writes and reads them as the product does,
  as a vendor of `Options.Vendors` does from the start, besides checking
  requests against the product's version. A product name that holds a
  zero byte fails with `StatusInvalidArgument`, and says so.
- `DecodeNaming` with a vendor name that holds a zero byte in its `Naming`
  fails with `StatusInvalidArgument`. No function of the binding sends
  what it wrote into C memory without checking it first.

**Building requests and reading responses**

- The shortcuts of the Rust client, with Rust's names and defaults
  ([decision 0028](https://github.com/garaguv/KMIPKit/blob/bindings/go/v0.1.0/docs/decisions/0028-shortcuts-in-every-binding.md),
  [docs/go/shortcuts.md](https://github.com/garaguv/KMIPKit/blob/bindings/go/v0.1.0/docs/go/shortcuts.md)): a constructor of
  the request for each of the 24 starts every binding has
  (`NewCreateRequest`, `NewSymmetricKeyRequest`, `NewAESKeyRequest`,
  `NewCreateKeyPairRequest`, `NewRegisterRequest`, `NewLocateRequest`,
  `NewGetRequest`, `NewGetAttributesRequest`, `NewActivateRequest`,
  `NewRevokeRequest`, `NewDestroyRequest`, `NewAddAttributeRequest`,
  `NewSetAttributeRequest`, `NewModifyAttributeRequest`,
  `NewDeleteAttributeRequest`, `NewReKeyRequest`,
  `NewReKeyKeyPairRequest`, `NewCertifyRequest`, `NewEncryptRequest`,
  `NewDecryptRequest`, `NewSignRequest`, `NewSignatureVerifyRequest`,
  `NewMACRequest`, `NewMACVerifyRequest`), refined with typed options
  (`WithName`, `WithAttribute`, `WithUsage`, `WithKeyPairUsage`,
  `WithPrivateKeyAttribute`, `WithPublicKeyAttribute`, `WithMaximumItems`,
  `WithOffsetItems`, `WithKeyFormat`, `WithKeyWrapType`,
  `WithKeyCompression`, `WithWrapping`, `WithAttributeReference`,
  `WithCompromisedAt`, `WithReplacing`, `WithParameters`, `WithIV`,
  `WithAdditionalData`, `WithTag`, `WithFirstPart`, `WithNextPart`,
  `WithLastPart`; one interface of options per request, so that an option
  given to a request it does not refine does not compile); and the methods
  `CreateAESKey` and `CreateSymmetricKey` of `Client`, `Pool` and
  `AsyncPool`. The examples and the guide use them.
- `AttributeReference`, what `NewDeleteAttributeRequest(id, attribute)`
  and `WithAttributeReference(attribute)` take: a `Tag`, or an `*Item`
  that is the *Attribute Reference* itself, sent as it is. A vendor's
  attribute named by its vendor and name (Rust's
  `AttributeReference::Vendor`) is asked for and deleted with the
  shortcuts, as in Rust and Python
  ([docs/go/vendors.md](https://github.com/garaguv/KMIPKit/blob/bindings/go/v0.1.0/docs/go/vendors.md#vendor-attributes-by-vendor-and-name)).
  A number written without a type is not taken there:
  `kmipkit.Tag(0x540001)`.
- `client.Retire(ctx, id, reason, options...)`, `Pool.Retire` and
  `AsyncPool.Retire`, with `WithState` (a `RetireOption`): Rust's
  `client.retire`, over `kmip_retire` and `kmip_async_retire`. A method,
  as it sends several requests.
- Typed structures, as the Rust API has them, each with an `Item()` that is
  the `*Item` a request takes (written by the C library, in the order of
  the specification): `Name(value)` for Add and Modify Attribute (the
  structure of KMIP 2.x, sent as the connection's version writes it);
  `RevocationReason`; `CryptographicParameters` (every field, those of
  KMIP 3.0 included); `CryptographicDomainParameters`; `KeyBlock` with
  `SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData` and
  `Certificate` for Register. `Item()` is nil when a field the structure
  needs is left out, and the request then refuses it as required.
- `Attributes.AddName(name, 0)` writes the type
  `NameTypeUninterpretedTextString`, as `WithName` does: the two lists are
  equal as Go values (`reflect.DeepEqual`), as their messages are.
- `CosmianCertificateAttributes`: Cosmian KMS's *Certificate Attributes*,
  its 24 fields (`SubjectCN` ... `IssuerDNQualifier`), with `Item()`
  writing every one of them under the vendor's tag, as Certify on that
  server needs. `examples/certificate` uses it.
- `Item.AsProtocolVersion()` and `DiscoverVersionsResponse.Versions()`:
  the versions a server lists, as `Version`, whose `String()` is `2.1`
  (and `1.4` for a version the library does not speak).
- `ObjectKeyBytes` on an object with no key in bytes says which it is and
  what to read instead: a Certificate, a Certificate Request or an Opaque
  Object (whose bytes are their *Certificate Value*, *Certificate Request
  Value* or *Opaque Data Value*, the hint says), a wrapped key, a key in a
  transparent format or a credential. It is an invalid argument.
- A value of an enumeration that no version of KMIP defines is sent as
  given; a Create without `ObjectType` is refused before it is sent; a Get
  without an identifier is valid (the ID Placeholder, KMIP 2.1 Table 220).

**Errors and hints**

- `KeepUnreadAnswer`, a field of `Options`, `CallOptions`, `Batch` and
  `Settings`: keeps the start of an answer that arrived whole and cannot be
  read (TTLV that is not valid, JSON or XML that is not KMIP) in the error,
  up to that many bytes (at most `UnreadAnswerMax`, 1 MiB); 0 says
  nothing, negative keeps nothing. Off by default, since the answer can
  hold secrets; no profile sets it. `Error.UnreadAnswer()` gives it, an
  `*UnreadAnswer` with `Encoding`, `Bytes` (a `Secret`), `Length`,
  `Truncated`, `Text` and `Wipe`, which prints as its sizes only; nothing
  else of the error shows it. The hint of such an answer names the
  setting.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...`, `StatusInvalidResponse`. A request that cannot be
  written in XML (a control character in a text) is
  `StatusInvalidRequest`, and nothing was sent.
- The hints name settings as Go writes them: `Options.MaskNames` or
  `CallOptions.MaskNames` set to `MaskNamesNumber`,
  `Options.UnreadableAttributes = UnreadableAttributesKeep`,
  `Options.CertificateFile` and `Options.KeyFile`, and a field by its
  structure (`LocateRequest.MaximumItems`,
  `ResponseInfo.UnreadAttributes`); `Attributes.Add` and `Client.Retire`
  where the C library names its functions. A test translates every hint
  of the library (`crates/kmipkit-ffi/tests/hints.txt`) and fails if a
  name of C or Rust is left, or a name that the package does not export.
- The hint of a server that does not know a value of an enumeration
  (`ResultReasonUnknownEnumeration`) says that the library sends values
  KMIP does not define as they are; the hints of an unreadable attribute
  and of an invalid response name the profile to use.
- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding: a trace has no message for bytes that are not
  one. The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) says what to do, with the
  names of this language: the profile of a server that writes names of its
  own and the raw send on a connection in TTLV (`Options.Profile` and
  `Client.SendRaw`).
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

- `Listener.Close()` interrupts an `Accept()` that waits, in any
  goroutine, within a few milliseconds (it fails with
  `StatusListenerClosed`, 13), then waits for it and releases the port.
  `Accept()` on a closed listener fails with `StatusListenerClosed`.
- `ListenerOptions.AcceptTimeout`: 0, the default, is 5 minutes; negative
  waits for as long as it takes. A `StatusTimeout` from `Accept()` is
  "accept again"; the examples and the guide do so.
- `Listen` refuses half an identity (`CertificateFile` without `KeyFile`,
  `CertificatePEM` without `KeyPEM`) with `StatusInvalidArgument`, as
  `Connect` does.

**Examples**

- The examples take the server's profile from `KMIP_PROFILE`, all of them
  (`common.Options`); the first pages of the guide show a server's
  profile when the server is known (Cosmian KMS). `certificate` sends
  Cosmian's subject structure when it names Cosmian KMS. `common.Retire`
  and `key_lifecycle` use `client.Retire`.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/bindings/go/v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v1.0.0
[0.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v0.4.0
[0.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v0.3.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/bindings/go/v0.1.0
