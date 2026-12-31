# Changelog: the Python package `kmipkit`

All notable changes to the Python package `kmipkit` (`bindings/python`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

A wheel for one platform carries the native library inside it: a fix of
the native library that should reach those wheels is also a PATCH release
of the package (docs/releases.md).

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

- `KmipError.unread_encoding`: the encoding that an answer that cannot be read arrived in, kept or
  not.
- `constants.Pkcs11ReturnCode`: the return codes of PKCS#11 (`Pkcs11ReturnCode.OK` is
  0), for the return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `kmipkit.tape` and `TapeFormat`: the attributes of the key of a tape, as the
  *Tape Library Client* profile of KMIP asks. The barcode goes in an *Alternative Name*,
  and the KAD of the tape, as a text, in the *Application Specific Information* by which
  the key is found ([docs/python/tape.md](../../docs/python/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `load_vendor` and `load_vendor_text` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `vendor_value` takes the tag of the vendor.
- `Options.max_message_items`, `ListenerOptions.max_message_items`, and that of a transport of the program:
  the largest number of items a message may have, counting each structure and each field, in TTLV, JSON and
  XML. 0 is the default: 262,144, or one for each 64 bytes of `max_message_size` if that is more.
  `Item.decode` takes it too. ([docs/python/settings.md](../../docs/python/settings.md))
- `ListenerOptions.server_names`: the names of the servers that a listener accepts, host names
  or IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/python/server-requests.md](../../docs/python/server-requests.md#what-the-listener-accepts)).
- `ListenerOptions.crl_file` and `crl_pem`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerOptions.max_handshakes` and `max_handshakes_per_address`: how many servers may be
  between connecting to a listener and the end of their TLS handshake at once, 64 in all and 16
  from one address unless told otherwise. A connection past either limit is closed, and the
  listener goes on.
- The sealed key of a blind index can be of one column: `BlindIndex.new_key` with a `context`
  makes it with the name of the column, and it opens for no other. One that opens for any, as
  every one of 1.5, is still read by `BlindIndex(...)`, which says so in the logs;
  `BlindIndex.bind_key` seals it again for its column, with the same fingerprints, and
  `BlindIndex.open_bound` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `crl_file` or `crl_pem`. `Options.disable_tls_session_reuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `Options.require_subject_alt_name`: the name of the server is looked for only in the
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
- Breaking: `==` compares the tag, the type and the value of each item, as the other languages do, and
  not what TTLV writes. A *Big Integer* is its bytes: one made of `01` is not equal to the one read,
  `00 00 00 00 00 00 00 01`. To compare as before, compare `encode()`; to compare the numbers,
  `int.from_bytes(item.get_bytes(), "big", signed=True)`.
  Only a MAJOR version changes such an answer; this is an exception, decided by the owner of the project
  because nobody uses the library in production yet.
- Breaking: in a program with more rights than who started it (setuid, setgid, or a file with
  capabilities) `KMIPKIT_LIBRARY` is not read: whoever started it chose its environment. It
  calls `load_library(path)`.
- Breaking: a message with more than 262,144 items is refused, unless `max_message_size`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `TtlvProblem.TOO_MANY_ITEMS` reports it for TTLV.
- Breaking: `Item.describe()`, the `repr` of an item, a trace and a preview hide a text
  or a number whose meaning KMIP does not define, as `(hidden)`: the value of a
  vendor's attribute, and what is under a tag that is not KMIP's. The message as it
  arrived has them
  ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `rewrap_file` that is a link to another file than the source is an error:
  give that file. In place, the path is followed once: the file that is read is the one that is
  replaced, whatever the path leads to by then. On Unix, if another file has taken its place when
  it ends, that file is left as it is and the call fails ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope.open_file`, `rewrap_file`, `rewrap_files` and `Envelope.info_file` take
  regular files. A pipe or a device is an error (`ConfigurationError`), and is not waited for:
  `open_stream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `ConfigurationError` for a link and, on Unix, for a file of another user or that others can
  write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`check_use`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes
  (`crl_file` or `crl_pem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless `handshake_timeout_ms`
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

- `nothing_was_sent` is false for a request that is refused before it
  is sent if the call had sent others: `Client.retire`, `Envelope.rewrap` or a transfer, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- `Client.tls_details` gives the version, the cipher suite and the group of one connection, also over
  a transport that connects again meanwhile.
- An error of the kind Configuration of a signing key, an envelope, a wrapping for a cloud or a transfer no
  longer says that nothing was sent: it may come after the server was asked, as when a signature cannot be
  checked here. An error that comes before any request does not say it either.
- The text of an answer that cannot be read does not end at a zero byte in it, which is
  written U+FFFD.
- A setting of a batch that is taken back after an attempt that sent nothing is not sent in the
  next one.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `Attributes.vendor_attribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- The working directory is not searched for the library on macOS either: one installed on the
  system is looked for in `/usr/local/lib` and where `ctypes.util.find_library` gives a whole path
  ([docs/python/install.md](../../docs/python/install.md#how-the-library-is-found)).
- The `UnicodeEncodeError` of a text that is not valid Unicode (half a surrogate pair) names the field, as
  `Options.password is not valid Unicode text`, and has nothing of the text.
- A request hook that ends before its first line, as with the exception of a signal (Ctrl+C) that
  comes right then, refuses the request, as one that fails later does
  ([docs/request-hook.md](../../docs/request-hook.md#the-rules-of-a-hook)). It needs `kmipkit_c` 1.6.0.
- The `repr` of `Options` shows `https_path` without its query.
- The `repr` of an `Item` and of `Attributes` makes no copy of what is inside a structure: it takes
  the memory of its text, however deep the item is nested. An empty text inside one is written
  `Comment=`.
- The example of an `AsyncTransport` over a stream asks `message_length` how much to read, which
  refuses an answer that is too large, and `Transport` and `AsyncTransport` say so
  ([docs/python/concurrency.md](../../docs/python/concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own)).
- `kmipkit.sqlalchemy`: a `StatementError` that comes before the statement is sent, as when another
  column refuses its value, does not have the parameters, which are not sealed yet. The errors of
  the database have them as always, as they were sent
  ([docs/python/field-encryption.md](../../docs/python/field-encryption.md#what-can-go-wrong)).
- What the handler of a signal raises during `seal_stream` and `open_stream` (a time limit,
  Ctrl-C) ends the call and is raised by it, also when the signal comes while the library runs.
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
  is that of the attempt that may have reached the server: `nothing_was_sent` is false for it.
- `Listener.accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- A request that arrives as a signal interrupts the program, before the method of the `Handler`
  has begun, is refused with *General Failure*, whatever the interpreter leaves as what the
  method returned.
- The loop in the documentation of `Listener` goes on after a server that is not accepted, and
  after a connection that fails.
- `ListenerOptions` prints the path of HTTPS without its query, which may have a token.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `requested_identifier`
  and `answered_identifier` of `ErrorValues` are
  whole, as before ([docs/python/errors.md](../../docs/python/errors.md)).
- A message or a hint of more than 4096 characters, which none of the library's
  own has, stays as it is: the names in it are not rewritten in those of Python.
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
- `Item.big_integer` makes the fewest bytes of -128, -32768 and the other numbers where a negative one
  begins to need a byte more, as Node.js does: `80`, and not `ff80`. In a message they are the same.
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

- The OpenSSL inside the wheels is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at. The fix is in the native library, which a
  wheel carries: one of your own has to be `kmipkit_c` 1.5.1.

## [1.5.0] - 2026-12-27

### Added

- `Item.attribute_reference`: the *Attribute Reference* of an attribute, by its tag or, for a vendor
  attribute, by its name, that *Adjust Attribute* and *Delete Attribute* take
  ([docs/python/requests.md](../../docs/python/requests.md)).
- *Message Extensions*: `Call(message_extensions=...)`
  send them with a request, `Batch.message_extensions` with one request of a batch, and
  `message_extensions` of the response has those of the answer that are not critical
  ([docs/python/vendors.md](../../docs/python/vendors.md#message-extensions)).
- `load_vendor` and `load_vendor_text`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/python/vendors.md](../../docs/python/vendors.md#defining-your-own-vendor)).
- A vendor attribute by its name, the pair of its vendor and its name: `Item.vendor_attribute`
  and `Attributes.add_vendor_attribute` set one,
  `("example", "tier")` in the
  `attribute_references` of `get_attributes` and in `delete_attribute` serves to
  ask for it and delete it, and
  `Attributes.vendor_attribute` reads its value. The value is a Python
  value
  ([docs/python/vendors.md](../../docs/python/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `Cosmian.Attribute.REQUESTED_VALIDITY_DAYS`.
- `Batch(client, values_as_given=True)`: that of a `Call`, for the requests added after
  it is set.
- `Options.version`: the KMIP version to speak, without asking the server.
- `Options.ca_files` and `ListenerOptions.ca_files`: more files of authorities, beside
  `ca_file` ([settings](../../docs/python/settings.md)). They need `kmipkit_c` 1.5.0.
- `Connection.receive()` and `reply(response)`: answering the requests of a server one
  by one. `time_stamp`, `max_message_size` and `max_depth` of `respond`: the time of the
  response and the limits of the request.
- A function of a handler can close its own `Connection`, and `closed_here` of an error
  says that the program closed the connection, and that it was not lost.
- A transport of the program says the limits of what it receives (`max_message_size` and
  `max_depth`), and an asynchronous one is told the limit of a call
  (`limit_next_exchange`).
- The probe takes `max_message_size` and `max_depth` of its connection.
- The meter and the tracer of the adapter for OpenTelemetry have the version of the
  library.
- `Connection.encoding`: the encoding of the last request of a connection, which over
  HTTPS each request chooses. `ListenerOptions.hand_over_unreadable`: the program is
  told of a request over HTTPS whose JSON or XML cannot be read, and answers it with
  `reply`. Both need `kmipkit_c` 1.5.0.
- `Incoming.read_exactly(length)`: reads what comes before the TLS handshake of a server
  that connected, the header of a balancer that says who it is, within the time of the
  handshake
  ([docs/python/server-requests.md](../../docs/python/server-requests.md#behind-a-balancer)).
- `Options.crl_pem`: the revocation lists in memory, beside `crl_file`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `Options.check_tls`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `ErrorValues.setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `AsyncPool.acquire` and `AsyncClient`: one connection of an `AsyncPool`, for several
  requests that go over the same one. It is a pool of one connection, with every method of
  one. A wait that is cancelled loses no connection
  ([concurrency](../../docs/python/concurrency.md#keeping-one-connection)).
- `Client.exchange` and `AsyncPool.exchange`: send a message that the program encoded
  itself, in TTLV, through the connection of the library, and give the answer as it is.
  The credentials of the client are not added
  ([requests](../../docs/python/requests.md#a-message-already-encoded)).
- `send_operation` and `Batch.add_operation` take the number of an operation of KMIP too,
  for a payload the program writes itself
  ([requests](../../docs/python/requests.md#a-payload-you-write-yourself)). It was refused
  before.
- `Batch(keep_payloads=True)`: `BatchResults.payload` gives the payload of every answer of
  the batch, those that were read too. Off by default
  ([batches](../../docs/python/batches.md)).
- The `asyncio.CancelledError` of a call of an `AsyncPool` has the `KmipError` of the library as its
  `__cause__`, whose `nothing_was_sent` says whether the request had been sent. A cancelled call ends
  once the library has let its request go, which is at once, and never later than a second.
- `fips_state()`: whether OpenSSL's FIPS module is in use by the native library, and which: the
  version of OpenSSL, whether `fips=yes` is asked for by default, and the name and version that the
  provider gives itself. It needs `kmipkit_c` 1.5.0 ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `Envelope.suite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  It needs the C library 1.5.0.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `Options.signature_algorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)). It needs `kmipkit_c` 1.5.0.
- `Options.crl_file`: a file with revocation lists (CRL). A server whose certificate, or one of its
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
- Breaking: `name=` of `create_key_pair` is a name for each key:
  `name=("signing", "verifying")`. One text is a `TypeError` that says so.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `https_port` of `ProbeOptions` is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: a batch is made for the client, or the asynchronous pool, that sends it:
  write `client.batch()`, or `Batch(client, ...)` with its options, where there was
  `Batch()` or `Batch(...)`. `client.send_batch(batch)` sends it, and refuses one of
  another client. To build a request without a client, use the functions of
  `kmipkit.operations` (`create_aes_key_request`...).
- Breaking: a batch is sent once. After it was sent, adding to it and sending it again
  raise `InvalidRequest`: make another. It could be sent again, and repeated every
  request. If the error says that nothing was sent (`nothing_was_sent`), the batch keeps
  its requests and can be sent again.
- Breaking: a request is read when it is added to a batch, and one that the KMIP version
  of the connection does not have, or that cannot be written, is refused by `Batch.add`
  and the methods of the operations: the batch keeps the others. It was refused by
  `send_batch`. Catch it where the request is added. What is changed in the request
  afterwards, a `bytearray` included, is not sent.
- Breaking: `Options.port`, `timeout_ms`, `connect_timeout_ms`, `exchange_timeout_ms`,
  `pool_wait_ms` and `keep_unread_answer` are `None` when they are not given, and so are
  those of `Call`, `Batch`, `Settings` and `ListenerOptions`. A 0 was one not given; now
  it is refused in a port and in the time limits (`ValueError`), `pool_wait_ms=0` does
  not wait and `keep_unread_answer=0` keeps nothing. Write `None`, or nothing, for the
  default. A program that reads the port writes `options.port or 5696`, and one that gave
  the probe its connection with `port=0` writes `port=None`.
- Breaking: a negative `keep_unread_answer` is refused: write 0 to keep nothing.
- Breaking: `Retry.backoff` is 2 by default and `max_delay_ms` 30,000. A `backoff` of 0
  is refused, `max_delay_ms=0` is no wait, and a `Retry` without `attempts` that says
  anything else is refused.
- Breaking: a list of one version in `Options.versions` asks the server whether it has
  it, as a longer one does. To speak a version without asking, write
  `Options(version=Version.V2_1)`.
- Breaking: `Client.over` and `AsyncPool.over` take `None`, and not 0, to ask the server
  for the version.
- Breaking: `KeyBlock.cryptographic_length` and `CryptographicDomainParameters.qlength` are
  `None` if absent, and a 0 is sent and read as a 0.
- `Client.version`, `AsyncPool.version`, `Listener.port` and `Listener.address` are
  given after closing too.
- Breaking: `None` as the identifier of a shortcut (`client.destroy(None)`), and as its
  data unless the call gives a digest or says that it is a part, is a `TypeError`: it
  was sent without it, with a `DeprecationWarning`, and in a batch the server took the
  object of the request before. Write `Id.placeholder()`, and `b""` for no data.
- Breaking: `from_poll` of a response takes the version of the connection too, and reads
  the answer of a *Poll* in that version and in no other: write
  `CreateResponse.from_poll(client.poll(...), client.version)`. It needs `kmipkit_c`
  1.5.0.
- Breaking: it needs `kmipkit_c` 1.5.0 or newer, whose ABI is 2, and refuses an earlier
  one when it loads it. The wheel brings its own; a library of your own has to be of the
  same release or newer.
- Breaking: `https_path` turns HTTPS on by itself, as in Rust, in a client and in a listener.
  A path without `https=True` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- Breaking: `on_message_extension` of the handler is `on_message_extensions`, called
  once for each request with all its *Message Extensions*, and gives a list of those to
  answer with. Rename it, look at each of what it is given, and refuse with
  `ResultReason.UNKNOWN_MESSAGE_EXTENSION` only if one it does not understand is
  critical. It needs `kmipkit_c` 1.5.0.
- Breaking: a `ConfigurationError` that a transport of the program raises says that
  nothing was sent: the call fails with one whose `nothing_was_sent` is true, and the
  transport stays open for the next one. For a transport whose connection is lost, raise
  any other exception.
- Breaking: `tls_details` of a transport of the program is asked each time the client or
  the pool is asked, and not once. It has to be ready to answer at any time.
- Breaking: `ListenerOptions.accept_timeout_ms` of 0 does not wait: `accept` takes a
  server that has already connected, or raises `TimeoutFailure` at once. It was the
  default. For the default, 5 minutes, leave it out or give `None`.
- Breaking for a type checker: `Envelope.key` and the `private_key_id` of a key are a
  `str | Id`, as they were given: an `Id` only if it was given one. Write
  `str(envelope.key)` where a text is needed.
- `retire`, `Envelope`, `JwsKey`, `byok.wrap` and `cryptography.private_key` take the `Id` the
  server gave, a *Reference* of KMIP 3.0 too, and not only a text.
- Breaking: the checks for a `kmipkit_c` older than 1.5.0 are gone: the package needs ABI 2, which no earlier
  library has. `NotImplementedError` is only for a library built without the asynchronous pool or the
  probe, and a library that lacks any other function is refused when it is loaded. A program that
  caught it to do without a newer function takes that out.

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
- Streams sealed at the same moment could pass the limit of `reuse_data_key_bytes` together. Nothing
  shares the data key of a stream until it ends now: of several at once, each asks the KMS for its
  own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is an error of the class `ConfigurationError`. It was `Integrity`, as if the data had
  been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `seal_file`, `open_file` or `rewrap_file` replaced the target and only writing the rename to
  the disk fails (Unix), the error says that the target was replaced. It said that it cannot be
  written. `RewrapReport.failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `CreateResponse.from_poll(polled)`, and of every response: the answer of *Poll*, read as the response
  of the operation polled, in place of a list of items
  ([docs/python/operations/poll.md](../../docs/python/operations/poll.md#basic-example)).
- `Client.send_operation`, `AsyncPool.send_operation` and
  `Batch.add_operation`: an operation of a vendor (`0x80000000` to
  `0x8FFFFFFF`) by its number and the fields of its payload
  ([vendors](../../docs/python/vendors.md#operations-of-a-vendor)).
- `HeaderFields`, in `Options`, `Call` and `Batch`: the fields of the request
  header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/python/settings.md#the-fields-of-the-request-header)).
- `Batch(any_order=True)`: lets the server perform the requests of a batch in
  any order (KMIP 2.0 and 2.1).
- `Batch.extensions(receipt, fields)`: fields of a vendor for one request of a
  batch, as `Call.extensions` gives them to one sent alone.
- `ClosedError`, a `ValueError`: an object used after its `close()`.
- `Attributes` has a method for each of the 122 attributes of KMIP, to add it
  (`add_activation_date`, `add_usage_limits`...), and what reads it (the properties `activation_date`, `usage_limits`...), with
  no tag
  ([docs/python/requests.md](../../docs/python/requests.md#every-attribute-by-its-name)).
- `kmipkit.structures` has a class for each structure of KMIP (`UsageLimits`,
  `KeyWrappingSpecification`, `SplitKey`, `OpaqueObject`, `Digest`, the transparent keys,
  every credential...), and all of them, those there were too, are read from an item with
  `from_item`. `KeyBlock` can hold a wrapped key or a transparent one.
- `Options.credentials`: credentials of any type (device, attestation, one-time password,
  ticket...) sent by every connection made with the options, those of a `Pool` or an
  `AsyncPool` included.
- `Item.decode(..., max_message_size=, max_depth=)`: an item read within limits of the
  program's own, the most bytes and the deepest nesting; `Item.describe(naming)`: the text
  of an item with what is a vendor's by its name; and `ListenerOptions.verifies_clients`,
  whether the options ask whoever connects for a certificate.
- `AsyncPool.tls_details`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `vendor_tags` and `vendor_values`: every tag and enumeration value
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
  ([docs/python/server-requests.md](../../docs/python/server-requests.md)).
- A `Transport` may carry JSON or XML (`encoding`), say its TLS details
  (`tls_details`), limit one exchange (`limit_next_exchange`) and carry the requests of the server for
  `Client.serve` (`receive`, `reply`). `AsyncTransport` has the first two. They need kmipkit_c 1.4.0.
- `message_length`: the size of the TTLV message that starts with a header, for a transport
  that reads from a stream. It needs kmipkit_c 1.4.0.
- `Handler.on_message_extension`: reads the *Message Extensions* a server puts in its
  requests, and may answer them. It needs kmipkit_c 1.4.0.
- The trace of an `AsyncPool` runs in the context (`contextvars`) of the task that made the
  request, so the span of the call is under that of the program. It had no parent. With
  `kmipkit_c` 1.4.0 ([docs/python/telemetry.md](../../docs/python/telemetry.md)).
- `BatchResults.payload` gives the payload of an answer of the batch that could not
  be read, as the server sent it, and not only of an operation of a vendor
  ([batches](../../docs/python/batches.md#each-request-has-its-own-outcome)).
- The limits of an envelope as constants (`Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE`,
  `MAX_SEGMENT_SIZE`, `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`), and
  `Envelope.key`, the identifier of the KMS key it seals with.
- `ErrorValues.missing` and `unexpected`: whether the item `tag` is what the structure
  `parent_tag` lacks, or what does not belong in it.
- `Pool.validate_request` and `Pool.preview_request`: a request is checked, and shown, without a
  client of the pool and without a connection, as an `AsyncPool` does
  ([concurrency](../../docs/python/concurrency.md)).

### Changed

- What a trace raises is logged on `kmipkit` too, as `a trace failed; the call goes
  on`, and not only given to `sys.unraisablehook`.
- A coroutine of an `AsyncPool` that is cancelled abandons its request: it is not sent, or its
  connection is closed. It was sent and answered all the same.

### Deprecated

- `None` as the identifier of a shortcut, and as its data unless the call gives a
  digest or says that it is a part. It is sent as before, with a `DeprecationWarning`:
  in a batch the server takes the object of the request before. The next MAJOR refuses
  it. Write `Id.placeholder()`, and `b""` for no data.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- `JwsKey`, its `sign`, `byok.wrap`, `transfer.run` and `jwk_set` raise `TypeError` for
  an object that is not the `Client`, or the `JwsKey`, they take: a `Pool` there could
  end the program.
- The `repr` of `Attributes` with a negative Integer, or with a mask that has its
  highest bit, shows it: it raised `ValueError`, and that of the `Item` left the value out.
- `BatchResults.get` and `error` raise `ValueError` for the receipt of a request added
  after the batch was sent, and not `IndexError`; what is not a receipt is a `TypeError`.
- An item nested deeper than 128 levels, the most an item is read with, is refused when it is
  added, with a `ValueError`: enough levels ended the program. A request of more than 64 levels
  fails when it is written, before it is sent, as before.
- A function given to `set_trace` or `set_request_hook` of an `AsyncPool` that is
  closed, or that refuses it, is not kept; and one given while another thread closes
  the pool no longer raises `IndexError`.
- `from kmipkit.errors import *` brings `Integrity`, `ListenerClosed` and `Refused`
  too.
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
- `set_trace(None)` removes the trace in the library as well: an empty one stayed there,
  for which the text of every exchange was still made.
- `client.tls_details`, with a connection for each request, gives what TLS agreed on for
  the last one, closed after its request: it gave `None`, because no connection is open
  between requests.
- A setting of an `Envelope`, changed from one of its own streams or from another
  function that its call calls (a trace), raises `RuntimeError`, as `close` did: it
  waited for ever.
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
- `Batch.add` and the methods of the operations take a copy of the request: what the program changes
  in it afterwards is not sent. One object changed and added again was sent as it was last. A
  `bytearray` is not copied, for the program to erase it.
- `Envelope.seal_stream` and `open_stream` lost data, with no error, if the `write` of
  the program took only a part of what it was given and said so, as that of an
  unbuffered file, a pipe or a socket can: it is called again with the rest until it has
  taken all. One that takes none is an `OSError`, and `None` from an `io.RawIOBase` a
  `BlockingIOError` ([docs/python/envelope.md](../../docs/python/envelope.md#streams)).
- `Envelope.clear_data_keys` may be called by a function that a call of the envelope
  calls (a stream, a trace, a request hook), as in the other languages: it was a
  `RuntimeError`.
- `Envelope.reuse_data_key` and `cache_data_keys`: a time above zero and below a
  millisecond is one millisecond. It was zero, which turns the setting off.
- `Envelope.rewrap_files`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was there with its last error only. With
  `kmipkit_c` 1.4.0.
- A header whose KMS key identifier has a zero byte is not sealed data (`Integrity`),
  and no envelope seals with such a key: C text cannot hold it, so what named the key
  was another text there. With `kmipkit_c` 1.4.0.
- `Item.text`, `identifier`, `reference` and `name_reference` take a text with a zero character,
  as an item that was read can have one. The text fields of a request still refuse it.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. With `kmipkit_c` 1.4.0.
- The depth and the number of attributes of an XML are looked at before it is parsed. With `kmipkit_c` 1.4.0.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `reuse_data_key` and the native library of this release, a data key seals 1 GiB
  of data at most (`Envelope.reuse_data_key_bytes` changes it): at most one more
  *Encrypt* for each GiB. And more than 2^32 messages count as 2^32.

### Added

- `kmipkit.transfer.run`: moves the keys and other objects of a KMIP server to
  another, wrapped on the way, with a rehearsal, a run that can be stopped, a report
  and the table of old and new identifiers
  ([docs/python/transfer.md](../../docs/python/transfer.md)). Of the real servers, it has run
  on Cosmian KMS and Utimaco ESKM.
- `kmipkit.byok.wrap` and `kmipkit.constants.Cloud`: takes a key of the KMS to AWS
  KMS, Azure Key Vault or Google Cloud KMS, wrapped by the KMS in the file that the
  cloud imports ([docs/python/byok.md](../../docs/python/byok.md)).
- `kmipkit.cryptography.private_key`, with the extra `kmipkit[cryptography]`: a
  private key that stays in the KMS as one of the package `cryptography`, for
  certificates, requests and PKCS#7. The module `ssl` does not take it: the page
  says what to use ([docs/python/platform-keys.md](../../docs/python/platform-keys.md)).
- `JwsKey` and `jwk_set`: signing JSON Web Tokens with a private key that never leaves
  the KMS, and publishing its public key as a JWK Set. The signature is as JWS
  writes it and checked before it is given; the example has the signer for PyJWT
  ([docs/python/jwt.md](../../docs/python/jwt.md)).
- `BlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Its key is made once, kept sealed by the envelope, and used
  in memory: no call to the KMS for each value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
  `kmipkit.sqlalchemy.fingerprint_of` fills that column of a SQLAlchemy class
  ([docs/python/field-encryption.md](../../docs/python/field-encryption.md#finding-a-row-by-its-value)).
- `Envelope.reuse_data_key_bytes`: how many bytes of data a data key reused by
  `reuse_data_key` seals, 1 GiB unless told otherwise. No setting makes a data key seal
  more than 2^32 messages or be shared for more than 1 TiB.
- `Envelope.clear_data_keys`: erases the data keys kept by `reuse_data_key`
  and `cache_data_keys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/python/envelope.md](../../docs/python/envelope.md)).
- `transfer`, `byok`, `kmipkit.cryptography`, `JwsKey`, `BlindIndex`,
  `Envelope.reuse_data_key_bytes` and `Envelope.clear_data_keys` need a kmipkit_c of 1.3.0 or
  later, which the wheels have inside: with an older one of yours only they fail.
- `closed` of `Pool`, `AsyncPool`, `Listener`, `Connection` and `Envelope`, as `Client` has it.
- `library_path`: the file the native library was loaded from.

### Fixed

- `Connection.peer` and `Connection.peer_certificate` answer inside a method of the
  handler, where they raised, in another thread while `serve` runs, where they waited for
  it, and once the connection is closed.
- An empty `cipher_list` or `cipher_suites` of `ListenerOptions` with a native library
  older than 1.2.0 fails, as any other value of them does, and is not left out without a word.
- The hint of an error of integrity names `Envelope.accept` and not the method of Rust
  (with the native library of this release).
- With `KMIPKIT_LOG`, a line is written without a lock. A process made with `fork` while
  another thread wrote one waited for ever at its own first line. With the native library
  of this release.
- On Windows, sealing, opening or rewrapping a file does not fail at once if
  another program (a reader, a backup, an antivirus) has the file it replaces
  open: the replacing is tried for a second. After that it fails and leaves
  the file as it was. With the native library of this release.
- On Windows, a library asked for by its bare name (`kmipkit_c.dll`: the last thing
  tried when the package carries none that loads, or `KMIPKIT_LIBRARY` without a
  directory) is no longer looked for in the working directory, where another user
  may have put one. Give a path to load one from there: `.\kmipkit_c.dll`.
- The error of a `DataSource` whose kind is not one of KMIPKit's names `DataKind.*`,
  and no longer `Data.*`, which is an enumeration of KMIP.

## [1.2.0] - 2026-12-23

### Changed

A program that changes nothing sees this:

- With the native library of this release, a message on a connection of a
  listener that takes longer than 120 s from its first byte to its last ends
  the connection, unless `ListenerOptions.message_timeout_ms` says otherwise,
  or its `timeout_ms` is longer or off.
- `Connection.close` in another thread ends a `serve` under way at once, with
  an error of kind connection, instead of waiting for it. With a native library
  older than 1.2.0 it waits, as before.
- A trace that prints every event prints one more line per call, the new
  `CALL`.

### Added

- `kmipkit.sqlalchemy`, with the extra `kmipkit[sqlalchemy]`:
  `EncryptedString` and `EncryptedBytes`, types of SQLAlchemy 2 for a column
  sealed with an envelope on write and opened on read, bound to its column
  ([docs/python/field-encryption.md](../../docs/python/field-encryption.md)).
- Metrics and traces: `EventKind.CALL`, once per call when it ends, and
  `EventKind.POOL_WAITED`; `Event` gets `operation`, `duration_us`,
  `error_kind` and `result_reason`; `Pool.in_use` and `AsyncPool.in_use`.
  `kmipkit.telemetry.Telemetry` makes OpenTelemetry metrics and spans of
  them, with the extra `kmipkit[otel]`
  ([docs/python/telemetry.md](../../docs/python/telemetry.md)).
- `Envelope.rewrap_files`: moves sealed files to the envelope's KMS key in
  place; `RewrapReport` says how many were rewrapped or already done, and each
  file that failed with its exception. Needs kmipkit_c 1.2.0 or later. A
  stopped run goes on when it is run again.
- `ListenerOptions.minimum_tls_version`, `cipher_list` and
  `cipher_suites`: the oldest TLS a listener accepts and the cipher suites
  of TLS 1.2 and of TLS 1.3 it accepts, as `Options` has them. Unset, a
  listener behaves as before. They need the native library of this
  release: with an older one, giving them raises `NotImplementedError`.
- `ListenerOptions.message_timeout_ms`: the longest a whole message may take on
  a connection of a listener, from its first byte to its last, received or
  sent; 120 s by default, negative for no limit. With an older native
  library, giving it is refused in the same way.
- `client_correlation_value` of a call and of a batch: the *Client
  Correlation Value* of a request header, a text a server may write in its
  logs. An older native library ignores it.

### Fixed

- `Envelope(key)` interrupted while it was made (Ctrl+C) frees the envelope of
  the C library. It passed it to the function that makes one instead.
- With the native library of this release, `Envelope.rewrap_file` over a file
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
  rewraps them for another KMS key, and `Envelope.info` reads what sealed
  data says of itself ([docs/python/envelope.md](../../docs/python/envelope.md)).
  `Integrity` (`Status.INTEGRITY`): sealed data that does not open. With a
  library older than 1.1.0 the package still loads, and making an
  `Envelope` raises `NotImplementedError`.
- `kmipkit.openssl_version()`: the OpenSSL the library runs with. With a
  library older than 1.1.0 it raises `NotImplementedError`; the package
  still loads such a library.
- The wheels carry OpenSSL's licence, `LICENSE-OpenSSL.txt`, next to the
  library in `kmipkit/_lib/`.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program is a
MAJOR version. The breaking changes since 0.4.0 come first under *Changed*; how
to adapt a program, with code, is in
[stability](https://github.com/garaguv/KMIPKit/blob/python-v1.0.0/docs/python/stability.md#from-04-to-10). The wheels carry
`kmipkit_c` 1.0.0.

### Added

- The request hook: `Options.request_hook` and `Client.set_request_hook` take a
  function that answers each request message with `Send()`, `Refuse(reason)` or
  `Fill(message)`; anything else, `None` included, refuses it. A refused
  request raises `kmipkit.Refused` (`Status.REFUSED`), and nothing is sent
  ([the request hook](https://github.com/garaguv/KMIPKit/blob/python-v1.0.0/docs/python/request-hook.md)). The package
  `kmipkit-agility` applies its policies with it.
- `Options.groups` sets the key exchange groups to offer, such as the hybrid
  post-quantum `X25519MLKEM768`, and `Client.tls_details` says what TLS agreed
  on (`TlsDetails`: version, cipher suite, group).
- `Batch.ephemeral(receipt)` marks a request of a batch *Ephemeral*: the server
  keeps its *Data* output instead of returning it, for a later request of the
  batch to name (`DataSource.output_of`); `Batch.ephemeral_requests` is the set
  of those marked. The example `reencrypt.py` changes the key under encrypted
  data with it.
- An `AsyncPool` can be changed while it is used, from any thread:
  `add_credential`, `remove_credential`, `add_vendor`,
  `set_unreadable_attributes`, `set_settings`, `settings`, `set_trace` and
  `set_request_hook` ([changing the
  pool](https://github.com/garaguv/KMIPKit/blob/python-v1.0.0/docs/python/concurrency.md#changing-the-asynchronous-pool)).
- `AsyncPool.over`: an `AsyncPool` over a transport of the program, an
  `AsyncTransport`, whose `exchange` is a coroutine.
- `handshake_timeout_ms` of a listener: how long a server's whole TLS handshake
  may take.

### Changed

- **Breaking:** `batch.requests` is read-only, a tuple: reordering the list
  changed which answer each receipt gave. Add with `batch.add`, in the order
  they go.
- **Breaking:** a `Client`, `Pool`, `AsyncPool`, `Listener`, `Connection` or
  `ProbeStop` cannot be copied nor pickled (`TypeError`): the copy used what
  the original had freed. Make one per process, from the same `Options`.
- **Breaking:** a `Connection` is made only by `Listener.accept`, and the
  `OPERATION` of a request cannot be assigned.
- **Breaking:** a `Handler` whose methods are coroutines is refused
  (`TypeError`), and a method that returns an awaitable refuses the request: a
  *Put* was accepted and never read. Write them as plain functions.
- **Breaking:** a receipt of another batch is a `ValueError` in
  `BatchResults.get` and `error`: it gave the answer of another request.
- Calls that waited for ever raise `RuntimeError`: `close` and `aclose` of an
  `AsyncPool` on the pool's own thread, also in a handler of the library's
  logs; and `Pool.get` and `Pool.close` in a function that a client of that
  pool calls.
- `Id.placeholder`, `DataSource.output_of` and the settings of a `Batch` refuse
  what is not a number of their range, as every other number, and
  `probe.command` a `stop` that is not a `ProbeStop`.
- `str()` of an `Id` is its text (`INDEX:2` of a form without one), not the
  repr of the dataclass.
- The whole TLS handshake is bounded by `timeout_ms`, in a client and in a
  listener, not only each read and write of it.
- What a server sends: a batch stops at the first request that fails, as KMIP
  says, unless it says *Continue*, and *Undo* is refused (*Feature Not
  Supported*). Before, the rest was always performed. `Client.serve` is refused
  at once on a client that opens a connection per request or uses HTTPS.
- Answers that KMIP does not allow and were taken are refused: those of [the C
  library](https://github.com/garaguv/KMIPKit/blob/python-v1.0.0/crates/kmipkit-ffi/CHANGELOG.md), under *Changed*.

### Fixed

- **Security**: the `repr` of an `Item` hides what the library hides:
  everything inside a *Credential Value* but who it is for, and the texts and
  numbers that stand where a secret goes.
- **Security**: an `Item` or an `Attributes` read by a thread while another
  adds to it no longer reads freed memory, and neither is freed at the exit of
  the interpreter under a thread that uses it.
- **Security**: closing a client, a pool or a listener from two threads, or
  from the `close` of its own transport, no longer waits for ever; `Pool.close`
  waits for a client that another thread is closing.
- **Security**: a Ctrl+C that arrives as the library returns no longer loses a
  connection or a response, nor the new trace the library had already been
  given.
- A batch with a request that cannot be written wipes the copies made of its
  secrets, and the comparison of two items leaves none in memory that cannot be
  erased.
- A request that is not repeated (*Create*, *Encrypt*, *Sign*...) no longer
  fails because the server closed the connection while it was idle: that is
  seen before it is written, and it goes on a new connection
  ([connections](https://github.com/garaguv/KMIPKit/blob/python-v1.0.0/docs/connections.md#a-lost-connection-is-opened-again)).
- A `Pool.get` that got its connection just as the pool was closed could return
  a client, for which `Pool.close` then waited.
- An `on_query` of a `Handler` that leaves out or empties a field the library
  proposed no longer sends what the library had there, and the `extensions` of
  its answer are sent: they were left out.
- `Item.decode` reads TTLV of any size: it refused more than 16 MiB. What a
  server sends keeps the limit of its connection.
- A closed or changed client or pool lets go the trace and the transport it
  had, instead of keeping every one until it is freed.
- The responses of a batch share one copy of its raw message, instead of one
  each.
- The documentation of `Options.versions` said that the newest version both
  have is used: it is the first of the server's list that the client has. That
  of `CryptographicParameters.iv_length` says bits, as KMIP does, not bytes.

## [0.4.0] - 2026-12-12

### Fixed

- Retiring an Active object over KMIP 3.0 marked it Compromised whatever the
  reason was, because *Revoke* always does there. Now it is deactivated
  (*Deactivate*), and revoked only if the reason is a compromise. KMIP 2.0 and
  2.1 are as they were ([retiring an object](../../docs/shortcuts.md#retiring-an-object)).
- *Check*: the library refused the answer that denies the use, because KMIP
  leaves the *Unique Identifier* out of it. `unique_identifier` of `CheckResponse` is None then.
- `get_attributes(id, attribute_references=[Tag.LINK])` failed: *Link* is an attribute of
  KMIP 2.0 and 2.1 and no longer of 3.0.


### Added

- The built-in profile of Utimaco ESKM 8.50.0 and 8.54.9: `Profile.find` with
  `"utimaco_eskm"`.
- `Options.maximum_tls_version`: the newest TLS offered, to see whether a
  server accepts TLS 1.2.
- `constants.Pkcs11Function`: the number of each function of PKCS#11 3.0 for
  `pkcs11` (`C_INITIALIZE` is 1).
- Links in every version: `Item.link`, `Item.link_tag` and `Item.as_link`.
- `exchange_timeout_ms` of `Call` and `Batch`: a time limit for one call or
  batch, instead of the connection's.
- `Client.remove_credential`: stops sending a credential, such as a ticket
  after *Logout*.
- `Handler.on_message`: told the KMIP version of each message the server sends.
- The probe also looks at what no setting changes, and says what departs
  from KMIP: `ProbeResult.observations`, with `ProbeObservation` and `ProbeVerdict`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `ProbeOptions.product_vendor`: who makes the product, for a
  server that does not say it.

### Changed

- A client makes OpenSSL's TLS context once, on its first connection, and
  keeps it: a connection opened again, one for each request, or another of
  a pool no longer reads the system's authorities and the certificate files
  again. A new connection takes about 1.6 ms instead of 5.3 ms on one
  machine. A certificate renewed on disk is used by clients connected after
  ([docs/performance.md](../../docs/performance.md#connections)).
- JSON and XML write and read byte strings (keys, data, signatures) much
  faster: 64 KiB of data is written in about a sixteenth of the time, and
  read in half the time or less ([docs/performance.md](../../docs/performance.md)).
- The probe measures nothing of a server that does not say its name, its
  version (`major.minor.patch`) or its vendor until they are given: the run
  fails at once and says which option gives each. Before, it took the
  vendor's name for the product's, and a missing version ended the run with
  code 2 after measuring.

## [0.3.0] - 2026-12-11

### Added

- Where an error comes from. Every `KmipError` is now a `KmipServerError`
  (the server answered in KMIP, and its answer is not a success:
  `ServerError`, `Pending`, `NotPerformed`) or a `KmipLibraryError` (there
  is no KMIP answer to act on: every other kind), so two `except` tell them
  apart. `KmipError.origin` gives it as a value (`kmipkit.Origin`). The
  classes of each kind are the same, under one of the two, and `except
  KmipError` still catches everything (docs/python/errors.md).
- `KmipError.detail`: the technical detail of an error, apart from its
  message (what OpenSSL or the operating system said, where in the
  server's answer the problem is), or `None`.
- The library's logs, off by default: `kmipkit.enable_logging(level)`
  gives them to the loggers under `kmipkit` of `logging`,
  `disable_logging()` turns them off, `logging_level()` says the level in
  force and `kmipkit.TRACE` is the most detailed. Without changing the
  program, `KMIPKIT_LOG=debug` writes them to the standard error and
  `KMIPKIT_LOG_FILE` to a file. An `AsyncPool` logs its TLS and HTTPS as a
  `Client` does. They never carry a key, a password or data
  (docs/python/diagnostics.md, "The library's logs").
- The [profile probe](../../docs/python/probe.md): `kmipkit.probe.run`
  measures what a server needs beyond the standard and gives its profile
  and a report (`ProbeOptions`, `ProbeResult` with `ProbeFinding`,
  `ProbeObject` and `ProbeLost`); `probe.cleanup` finishes a run that was
  killed. It leaves nothing of its own on the server that can be used,
  however the run ends: Ctrl-C, at any moment and as many times as it comes,
  cleans up before it raises `ProbeInterrupted`, `ProbeStop.now()` stops a run
  from another thread, and `ProbeResult.stopped` says it.
  `examples/probe.py`.
- The command `kmipkit-probe`, the same as in every language, which
  installing the package brings.

### Changed

- The text of every error. A message starts with where it comes from,
  `KMIP server: ` or `KMIPKit: `, and is a sentence for a person: `KMIP
  server: Get refused (Item Not Found): "no object with id 42"`, `KMIPKit:
  could not connect to kms.example.com:5696 (connection refused)`.
  OpenSSL's errors and the system's are in `detail`. `str(error)` is the
  message and the hint, without the kind in front or the reason behind
  (`SERVER: ... (result reason: ITEM_NOT_FOUND)`). A program that looks for
  words in a message has to change: decide by the class, `kind` and
  `result_reason`, which are the same as before.
- `kmipkit.errors.in_python(text)` takes only the text: what the server
  wrote is no longer passed through it.
- The library's own words are ASCII everywhere, so that any console shows
  them: a duration in a trace's text or a message is written `226.454us`,
  where it was `226.454µs`.
- A message, a hint and a detail are one line each, whatever the server
  said: a control character in it is written as an escape (`\n`).
- An error a program makes without a `kind` has that of its class
  (`TimeoutFailure("...")` is of `Status.TIMEOUT`), where it was
  `INVALID_ARGUMENT`; `KmipError("...")` still is. A `kind` that contradicts
  the class, the server's in an error of the library or the reverse, is a
  `ValueError`.
- A TLS handshake that takes longer than it may says so: `KMIPKit: could not
  connect to kms.example.com:5696 in time`, a `TimeoutFailure`, and
  `nothing_was_sent` is true, as it is now of every connection that could
  not be opened. It was a `TlsError`, with the words `a nonblocking read
  call would have blocked`.
- The hints that said a profile can be written for a server the library has
  none for now name the program that writes it, `kmipkit-probe`.
- The format of a profile file is settled: a file with `format: 1` will be
  read the same way by every later version.

## [0.2.0] - 2026-12-10

### Added

- `client.detect_profile()` asks the server which product it is (*Query*
  with *Query Server Information*) and which profile there is for it, built
  in or loaded: a `DetectedProfile` with what the server said
  (`vendor_identification`, `server_name`, `product_name`,
  `server_version`), its `version`, the `product` a profile recognises, the
  `profiles` prepared for it (`profile`, the first) and, when there is none
  for that version, the `nearest` older one. Only a suggestion: nothing is
  applied, the connection goes on as it was. `await
  async_pool.detect_profile()` on an `AsyncPool`, and
  `Profile.identify(answer)` with an answer to *Query* the program has,
  of which only `vendor_identification` and `server_information` are
  given to the library, so what else it holds is never an error
  (docs/python/connecting.md, "Detecting a server's profile").
- Profiles loaded at run time, from a file in the format of the built-in
  ones (docs/profiles/format.md, provisional, `format: 1`): `Profile.from_file(path, version)`,
  `Profile.from_text(text, version)`, `Profile.load(path)`,
  `Profile.load_text(text)` and `Profile.validate(text)`. A refused file is
  `InvalidArgument`, whose message says the line, the column and the key. A
  loaded profile is the library's for the rest of the program: `find`,
  `all()`, the detection and the hints know it.
- `Profile.source`, `Profile.built_in` and `Profile.identifies` (a
  `ProfileIdentity`: how a server says it is the product in its answer to
  *Query*), and the enumeration `VersionFrom`; a place of the version this
  package does not name (from a newer library) is its number.
- The hints that name the profiles also name `Client.detect_profile`, and a
  request refused as malformed in JSON or XML, on a connection without a
  profile, has a hint that says servers differ in the forms they read
  (from the native library).
- `examples/profiles.py` prints what each server says it is, and loads
  `KMIP_PROFILE_FILE` first if it is set.

### Fixed

- The identifier check (`identifier_check`) no longer fails a request of a
  batch that goes on with a multi-part operation (a *Correlation Value* and
  no *Unique Identifier*, KMIP 2.x) after a request that made another
  object: its key is the one of the operation it continues, and it is not
  compared.
- A host with a port (`kms.example.com:5696`), an IPv6 address in brackets
  (`[::1]`), or a host with `/`, `?`, `#`, `@`, `\`, `%` (outside the zone
  of an IPv6 address), a space or a control character, fails to connect
  with `ConfigurationError` that says why, before any address is looked
  up; the port is a setting of its own, and the hint says so
  (`Options.port`). Before, the name was looked up and not found.
  An IPv6 address with a zone (`fe80::1%eth0`) is now verified over TLS
  as the address without its zone, which names an interface of this
  computer, and no server name is sent for it; before, `fe80::1%eth0` was
  sent as the server name and checked as a DNS name, so a certificate for
  the address `fe80::1` was refused.
- The deepest nesting read (`max_depth`, of a client and of a listener) is
  at most 128 levels: a larger value is taken as 128. With a very large
  one, a deep enough message could overflow the stack of the thread
  reading it and abort the process.
- A JSON or XML message nested deeper than 64 levels was refused, even
  with a `max_depth` that allows it (up to 128): the TTLV made of it was
  written with the default limits. It is now written with those that read
  it.
- `Profile.find` and the detection took a version with a sign (`+5.30.0`) as `5.30.0`: each part of
  a version is digits only, as in a profile file.
- `Profile.name()` of a profile made directly with the name `find` takes
  (`Profile("cosmian_kms", "5.30.0")`) or in another case raised
  `AssertionError`; it is now the profile's name, as `find` would give it.
- `repr` of an `Item` (and of `Attributes`) decides what is a structure by
  the item's type, not by the lines of its description: a text with a line
  break was shown as a structure (`<Item NameValue={line2=}>`), and a
  *Name* holding one was cut at the break (`<Item Name='line1'>`). Now
  `<Item NameValue='line1\nline2'>` and `<Item Name='line1\nline2'>`.
  `describe()` keeps each item on its line: a line break in a text is
  written `\n`, a backslash `\\`.
- A pool collected on its own thread (where the collector may run) is
  freed by a `kmipkit-free` thread that the exit of the interpreter waits
  for, as documented. Started from the pool's thread, which Python did not
  start, it was a daemon, and an exit right after could cut the free short.
- With an exchange timeout (now the default), a connection the server had
  closed failed on macOS with an error other than a lost connection, and
  no hint: macOS refuses to change the timeout of such a socket. It is now
  reported as the lost connection it is.
- The hint of a timeout names `Options.exchange_timeout_ms` too, the bound
  on a whole exchange, and not only the one on each read and write.

### Changed

- `Options.exchange_timeout_ms` is 120 seconds when 0 (the default): a
  server that answers a few bytes at a time can no longer hold a call for
  ever. A negative value still sets no bound beyond `timeout_ms`.

## [0.1.0] - 2026-12-10

The first release of the Python package `kmipkit`, published on PyPI
(`pip install kmipkit`): every operation, setting and feature of the C
library `kmipkit_c` through `ctypes`, for Python 3.10 or later, with no
dependency. The wheels for linux-x86_64 and linux-aarch64
(`manylinux_2_34`), macOS arm64 and x86-64 (11.0 or later) and Windows
x86-64 carry `kmipkit_c` 0.1.0 (ABI 1, OpenSSL built in); the sdist carries
no library and needs a `kmipkit_c` of ABI 1, from the GitHub release
`c-v0.1.0` or built from source. The library it calls is tested against
the test cases OASIS publishes with KMIP and against one real server,
Cosmian KMS 5.30.0.

### Added

**The package**

- Every operation, setting and feature of the C library through `ctypes`,
  with no dependency: typed requests and responses as data classes,
  clients, pools, the asynchronous pool (asyncio), batches, items,
  listeners.
- Loading the native library from `load_library(path)`, `KMIPKIT_LIBRARY`,
  a copy inside the package, or where the system looks; a library of
  another ABI is refused with the file and both numbers
  (`load_library(check_abi=False)` lets it in).
- `abi_version()`, `library_version()` and `__version__`.
- `kmipkit.vendors` is imported with `kmipkit`.
- A panic of the native library (a defect) does not end the process: a
  call raises `InternalError` (`Status.INTERNAL`), a request of an
  `AsyncPool` that the library loses raises it, and a getter of the
  library returns an empty value (docs/c/safety.md).

**Connections, calls and the raw send**

- `Options.connect_retry`: Rust's `ClientBuilder::connect_retry`.
- `Options.exchange_timeout_ms`: the longest a whole exchange may take
  (writing a request and reading its whole answer), Rust's
  `ClientBuilder::exchange_timeout`. 0, the default, or negative: no bound
  beyond `timeout_ms` for each read and write. When it passes the call
  raises `TimeoutFailure`, and is sent again only as `retry` says.
  `timeout_ms` bounds the handshake and every read and write;
  `connect_timeout_ms`, when set, opening the connection.
- `identifier_check` on `Options`, `Call`, `Batch` and `Settings` (so
  `Client.set_settings` and `Client.settings()` too), with the enumeration
  `IdentifierCheck` (`MATCH`, the default, and `OFF`): a response to an
  operation on one object (Get, Activate, Revoke, Destroy, Encrypt,
  Decrypt, Sign, Get Attributes...) that names another object than its
  request did raises `InvalidResponse`, naming both; in a batch, an answer
  to a request by `Id.placeholder()` or `Id.index(n)` must name an object
  an earlier request returned. Nothing changes on the wire, and no profile
  sets it. Its hint names `identifier_check = IdentifierCheck.OFF` in
  `Options` or `Call`.
- `Client.send_raw` gives the payload as the server sent it, every
  attribute included, also with `UnreadableAttributes.KEEP` in the call,
  the connection or its profile.
- `AsyncPool.send_raw(request, call=None)`: the raw send as a coroutine,
  the payload as the server sent it, with the same guarantee as
  `Client.send_raw`.
- `AsyncPool.validate_request` and `AsyncPool.preview_request` need no
  connection of the pool: they neither open one nor wait for one, and
  return at once, without a thread.
- An `AsyncPool` is not collected while its requests run in the library:
  each request in flight keeps its pool, also when its awaits were
  cancelled. A pool nobody closed is freed on a `kmipkit-free` thread,
  never on the event loop's thread or on the pool's own thread; that
  thread holds the trace function until the free returns, and once the
  pool is collected its trace is not called. A trace of an `AsyncPool`
  runs marked as the pool's thread, so a `close()` from it raises
  `RuntimeError` instead of waiting for its own thread.
- `Client.version` and `AsyncPool.version` are a `Version` (equal to the
  number, `== 0x0201`; `str()` writes it `"2.1"`). The `version` given to
  `Handler.on_query` is a `Version` too.
- A client over a transport of the program's (`Client.over`) closes the
  transport (its `close`) as soon as an exchange fails; every later call
  raises `ConnectionFailure` without sending anything. The `bytes` a
  transport of the program's own is handed (`Transport.exchange`) cannot
  be erased.

**Settings and server profiles**

- Server profiles and the settings where servers differ
  ([docs/profiles.md](https://github.com/garaguv/KMIPKit/blob/python-v0.1.0/docs/profiles.md)):
  `Profile.find(product, version)` (an unknown product or version is
  `InvalidArgument`, naming those the library knows; the profile has the
  product's own name, so `Profile.find("cosmian_kms", "5.30.0") ==
  Profile("Cosmian KMS", "5.30.0")`) and `Options.profile`; the fields
  `tag_names`, `mask_names`, `json_numbers`, `json_date_times`,
  `structure_types`, `xml_namespace`, `text_reading` and `negotiation` of
  `Options`, with the enumerations `TagNames`, `MaskNames`, `JsonNumbers`,
  `JsonDateTimes`, `StructureTypes`, `XmlNamespace`, `TextReading` and
  `Negotiation` of `kmipkit.constants`; the same settings (but
  `negotiation`) on `Call` and on `Batch`, which come before the
  connection's, as the connection's come before its profile's.
- `Naming` has every form as a flag (`hexadecimal_tags`, `mask_numbers`,
  `hexadecimal_numbers`, `hexadecimal_date_times`, `structure_types`,
  `xml_namespace`, `strict_reading`), and `ListenerOptions.naming` says how
  a listener writes its answers and reads the requests.
- What a profile is, as Rust has it: `Profile.all()`, and `name()`,
  `vendor()`, `entries()` (each a `ProfileEntry` with its `ProfileNote`:
  date, change, reason, standard, test), `settings()` and `negotiation()`.
- `Settings`, the settings as one value, with `or_`; `Options.with_settings`,
  `Call.with_settings` and `Batch.set_settings`.
- `Client.set_settings` and `Client.settings()`: every setting a call can
  give changes on a connected client, for the calls that start after it;
  on a client lent by a pool, until it is given back.
- Masks are written by the names of their bits in JSON, as in XML and in
  KMIP's test cases; `mask_names=MaskNames.NUMBER`, or the server's
  profile, writes numbers.
- `Client.add_vendor` gives the product's names in JSON and XML: from the
  call on, every exchange writes and reads them as a vendor of
  `Options.vendors` does from the start, besides checking requests against
  the product's version.

**Building requests and reading items**

- The shortcuts of the Rust client (docs/shortcuts.md, decision 0028), on
  `Client`, `AsyncPool` (coroutines) and `Batch` (each adds its request):
  the methods of the 22 operations Rust has a shortcut for take the
  arguments of the Rust call first, by position or by name, in its order
  (`client.encrypt(key, data)`, `client.revoke(key, reason)`,
  `client.create_key_pair(algorithm, length, purpose)`), the other fields by name;
  `name=` (a *Name*) where Rust has `.name`, and `usage=` (a
  *Cryptographic Usage Mask*; for a key pair, `(private, public)`) where
  it has `.usage`. Two more methods, `create_symmetric_key(algorithm,
  length,
  purpose)` and `create_aes_key(length, purpose)`. `register(object)` reads the
  *Object Type* from the object when `object_type` is not given, and
  `delete_attribute` and `get_attributes` (and their `_request` functions)
  take the tag of a standard or a vendor's attribute where an *Attribute
  Reference* goes.
- The methods of the 24 shortcuts require the arguments of the Rust call,
  as Rust, Java and Go do: `create(object_type)`,
  `create_key_pair(algorithm, length, purpose)`, `register(object)`,
  `get(unique_identifier)`, `encrypt(unique_identifier, data)`... A call
  that leaves one out (`client.create(attributes=...)`) is a `TypeError`;
  pass the value, or `None` where the field may be absent
  (`client.delete_attribute(key, None, current_attribute=value)`), or send
  the request form. A *Create Key Pair* without algorithm and length is
  `client.send(CreateKeyPairRequest(...))`.
- Each start is also a function of `kmipkit.operations` that returns the
  request without sending it, Rust's `.into_request()`:
  `operations.create_aes_key_request(256, name="k")`,
  `operations.encrypt_request(key, data)`... (24 functions), to validate,
  preview, keep or batch. Each docstring names the Rust call;
  docs/python/shortcuts.md maps every Rust call and refinement to its
  Python, and tests/test_shortcuts.py checks each against the request form
  and makes a round trip with each the test server carries out. The
  examples and the guide use them; the request form stays, in
  `examples/diagnostics.py` and docs/python/requests.md.
- `Attributes.add_usage(bits)`: the attribute *Cryptographic Usage Mask*
  (`kmip_attributes_add_usage`), Rust's `.usage(mask)`.
- `client.retire(unique_identifier, reason, state=None)`: Rust's
  `client.retire`, over `kmip_retire`.
- `await pool.retire(unique_identifier, reason, state=None)` on an
  `AsyncPool`: the same without blocking, over `kmip_async_retire`.
  `Batch` has no `retire`: it is several messages, not one request.
- The structures built most, from named fields (`kmipkit.structures`,
  exported by `kmipkit`): `CryptographicParameters`,
  `CryptographicDomainParameters`, `RevocationReason`, `Name`, `KeyBlock`
  and the objects of *Register* (`SymmetricKey`, `PrivateKey`,
  `PublicKey`, `SecretData`, `Certificate`). Each is a frozen dataclass
  whose `to_item()` gives the `Item` a request takes, built by the C
  library (`kmip_item_cryptographic_parameters` and the others), as Rust
  builds them. The `repr` of a `KeyBlock` leaves the key material out.
- `Cosmian.CertificateAttributes` (in `kmipkit.vendors`): the 24 fields of
  Cosmian KMS's *Certificate Attributes* as keyword arguments, and
  `to_item()` (`kmip_item_cosmian_certificate_attributes`). `examples/certificate.py`
  uses it.
- `Item.bytes(tag, data)`: a Byte String; `get_bytes()` reads it.
- `Item.protocol_version(version)` and `Item.get_protocol_version()`: a
  *Protocol Version* from a `Version`, and read as one (the
  `protocol_versions` of Discover Versions).
- `Version` is written as people write a version: `str(Version.V2_1)` and
  `f"{Version.V2_1}"` are `"2.1"` (a format of numbers, `:#x`, formats the
  number). A version the library does not speak is a `Version` too:
  `Version(0x104)` is `V1_4`, `"1.4"`.
- `repr` of `Attributes` shows each attribute with its value, by the names
  KMIP gives them, hiding what may be secret:
  `<Attributes Name='k', State=PreActive, CryptographicUsageMask=Encrypt|Decrypt>`.
  `repr(item)` shows the item's value the same way: `<Item State=PreActive>`,
  `<Item CryptographicUsageMask=Encrypt|Decrypt>`, a structure with its
  fields in braces, a Byte String or a Big Integer by its size only, a
  password never.
- `Item.key_bytes` on an object with no key in bytes says which it is and
  what to read instead: a Certificate, a Certificate Request or an Opaque
  Object (whose bytes are their *Certificate Value*, *Certificate Request
  Value* or *Opaque Data Value*, the hint says), a wrapped key, a key in a
  transparent format or a credential. It is an invalid argument.

**Errors and hints**

- `keep_unread_answer` on `Options`, `Call`, `Batch` and `Settings`: keeps
  the start of an answer that arrives whole and cannot be read (TTLV that
  is not valid, JSON or XML that is not KMIP) in the `InvalidResponse`, up
  to that many bytes (at most `UnreadAnswer.MAX`, 1 MiB); 0 says nothing,
  negative keeps nothing. Off by default, and no profile sets it: the
  answer can hold secrets. `KmipError.unread_answer` gives it as an
  `UnreadAnswer` (`encoding`, `data`, `length`, `is_truncated`, `text`),
  which no message, hint, `str`, `repr` or trace shows. It applies to
  `send_raw`, batches, the asynchronous pool, and the agreement on the
  version with `Negotiation.ONLY_REFUSALS`.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...`, an `InvalidResponse`. A request that cannot be
  written in XML (a control character in a text) is `InvalidRequest`, and
  nothing was sent.
- The hints use Python's names: the names `kmip_error_*` become the
  attributes of `KmipError` (`KmipError.unread_answer`,
  `KmipError.correlation_value`); the hint of a server that refuses a form
  KMIP allows names the field of `Options` or `Call` and `Profile.find` as
  Python has them; a hint names `kmipkit.vendors.Cosmian.CertificateAttributes`,
  `Client.retire` and `Item.decode` where the C library names its
  functions. tests/test_hints.py checks that every hint of the library (the
  golden file of the C library) reads in Python names, with no name of C or
  Rust, no name the package does not have and no setting `Options` does
  not have.
- The hint of a server that does not know a value of an enumeration
  (*Unknown Enumeration*) on a connection in TTLV says to check the values
  given; the settings of JSON and XML names, and the profile, are named
  only where they can be the reason.
- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding: a trace has no message for bytes that are not
  one. The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) says what to do, with the
  names of this language: the profile of a server that writes names of its
  own and the raw send on a connection in TTLV (`Options.profile` and
  `Client.send_raw`).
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

- `ListenerClosed` (kind `Status.LISTENER_CLOSED`, 13): `Listener.close()`
  interrupts an `accept()` that waits, in any thread, within a few
  milliseconds (it raises `ListenerClosed`), then waits for it and
  releases the port; `accept()` on a closed listener raises
  `ListenerClosed`.
- `ListenerOptions.accept_timeout_ms`: 0, the default, is 5 minutes;
  negative waits for as long as it takes. A `TimeoutFailure` from
  `accept()` is "accept again"; the examples and the guide do so.
- `Listener(options)` refuses half an identity (`certificate_file`
  without `key_file`, `certificate_pem` without `key_pem`) with
  `InvalidArgument`, as `Client` does.

**Examples**

- The quickstart (`examples/quickstart.py`), the other examples, the
  README and the first pages of the guide say a known server's profile:
  `KMIP_PROFILE="Cosmian KMS 5.30.0"`, `Options(profile=Profile.find(...))`.
  `certificate.py` sends Cosmian's subject structure when `KMIP_PROFILE`
  names Cosmian KMS; `_common.retire` and `key_lifecycle.py` use
  `client.retire`.
- `examples/profiles.py`: two servers, one with its profile, and one call
  with a setting of its own.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/python-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v1.0.0
[0.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v0.4.0
[0.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v0.3.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/python-v0.1.0
