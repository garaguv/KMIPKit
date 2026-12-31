# Changelog: the Rust crate `kmipkit`

All notable changes to the crate `kmipkit` (`crates/kmipkit`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0,
  `profiles::keytend_kmip_server` and `profiles::pykmip`. They set nothing: those servers were measured and need
  nothing beyond KMIP, and a connection with one is the same as without it. `profiles::ALL` has them at its end, so
  it is an array of four.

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

- `Batch::clear_settings` takes back how a batch is to be sent, for one that is sent again after an
  attempt that sent nothing. Its requests stay.
- `Error::unread_encoding`: the encoding that an answer that cannot be read arrived in, kept or
  not.
- `spec::Pkcs11ReturnCode`: the return codes of PKCS#11 (`Pkcs11ReturnCode::Ok` is 0),
  for the return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `tape::attributes_to_create`, `tape::attributes_to_locate` and `tape::key_identifier`:
  the attributes of the key of a tape, as the *Tape Library Client* profile of KMIP
  asks. The barcode goes in an *Alternative Name*, and the KAD of the tape, as a text,
  in the *Application Specific Information* by which the key is found
  ([docs/rust/tape.md](../../docs/rust/tape.md)). With them the library claims that
  profile, for the program that uses them
  ([docs/client-profiles.md](../../docs/client-profiles.md#tape-library-client)).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `vendors::load_file` and `vendors::load_str` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- `Limits::max_message_items`: the largest number of items a message may have, counting
  each structure and each field, in TTLV, JSON and XML. 0 is the default: 262,144, or
  one for each 64 bytes of `max_message_size` if that is more.
  ([docs/configuration.md](../../docs/configuration.md#what-is-accepted))
- `ListenerConfig::server_name`: the names of the servers that a listener accepts, host names or
  IP addresses. Without them every certificate of the authorities given is accepted
  ([docs/rust/server-requests.md](../../docs/rust/server-requests.md#what-the-listener-accepts)).
- `ListenerConfig::crl_file` and `crl_pem`: the revocation lists that the certificate of whoever
  connects to a listener, and its chain, is looked for in. The file is read again for each
  connection, and while it cannot be used nobody is accepted.
- `ListenerConfig::max_handshakes` and `max_handshakes_per_address`: how many servers may be
  between connecting to a listener and the end of their TLS handshake at once, 64 in all and 16
  from one address unless told otherwise. A connection past either limit is closed, and the
  listener goes on.
- The sealed key of a blind index can be of one column: `BlindIndex::new_key_for` makes it with
  the name of the column, and it opens for no other. One that opens for any, as every one of 1.5,
  is still read by `BlindIndex::open`, which says so in the logs; `BlindIndex::bind_key` seals it
  again for its column, with the same fingerprints, and `BlindIndex::open_bound` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `crl_file` or `crl_pem`. `TlsConfig::disable_session_reuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `TlsConfig::require_subject_alt_name`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is an `Error::Handshake` that says so. Without it, as before, the *Common Name* of such a certificate counts
  ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML. `Vendor::value_of` and `Vendor::value_of_named` take the tag of the vendor, as
  `Vendor::value` and `Vendor::value_named` take one of KMIP.
- A value of an enumeration or a bit of a mask from its name, as a program reads it from its configuration
  (`"SHA-256"`, or `"SHA_256"`), and whether a version of KMIP has it; in the languages other than Rust, also
  a tag from its name. In C, `kmip_value_from_name`, `kmip_value_in_version` and `kmip_tag_from_name`.
- `vendors::check` is documented: it checks the text of the file of a vendor without loading it, as
  `kmipkit vendor check` does.
- `spec::value_wire_name` and `spec::values_of`: the name in JSON and XML of a value of the enumeration or the
  mask that a tag holds, and all of its values, for a tag that is known only when the program runs.
- `Pool::close_and_wait`, of the synchronous pool and of the one of `aio`: it closes
  the pool and waits for the calls under way
  ([concurrency](../../docs/rust/concurrency.md)).
- `DecodeError::other`: what a transport of the program found wrong in an answer, for
  the `Error::Framing` it fails with.

### Changed

- Breaking: a text of a request with a zero byte is refused with `Error::InvalidRequest`, and nothing is sent:
  an identifier, a link, a name, a credential, a *Client Correlation Value*, the vendor of a *Message
  Extension*. A text of C ends at that byte: the other languages refused it already, and so did an envelope.
  Use a text without it. To send one all the same, make the item: the payload of `send_operation`, a field of
  a vendor, the *Attribute Value* of a vendor attribute or a `Credential::Other`.
- Breaking: a message with more than 262,144 items is refused, unless `max_message_size`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `DecodeErrorKind::TooManyItems` reports it for TTLV.
- Breaking: `codec::describe`, a trace and a preview hide a text or a number whose
  meaning KMIP does not define, as `(hidden)`: the value of a vendor's attribute, and
  what is under a tag that is not KMIP's. `{:?}` of a response hides the same. The
  message as it arrived has them
  ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `Envelope::rewrap_file` that is a link to another file than the source is
  an error: give that file. In place, the path is followed once: the file that is read is the one
  that is replaced, whatever the path leads to by then. On Unix, if another file has taken its
  place when it ends, that file is left as it is and the call fails
  ([Files](../../docs/envelope.md#files)).
- Breaking: `Envelope::open_file`, `Envelope::rewrap_file`, `rewrap_files` and
  `envelope::info_file` take regular files. A pipe or a device is an error (`Error::Envelope`),
  and is not waited for: `Envelope::open_stream` opens what one gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `Error::Transfer` for a link and, on Unix, for a file of another user or that others can write
  ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`check_use`) shows that it is the same key.
- Breaking: a request that is refused before it is sent, of a call that had sent others, is an
  `Error::LaterRequest`, with the error of the request inside: `Client::retire`, `Envelope::rewrap` or
  `transfer`, stopped by the request hook at its second request; and also wrapping a key for a cloud (BYOK),
  sealing a file that grew meanwhile, and agreeing on a version of KMIP. `Error::nothing_was_sent` is false for
  it; it was true. `kind` answers as before, and a `match` on the variant looks at `cause()`.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes
  (`crl_file` or `crl_pem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless
  `ListenerConfig::handshake_timeout` says otherwise. It was the `timeout` of the listener, also
  when that is longer, or none.
- Breaking: a message that the program encoded itself is refused, and not sent, if the call has an option for an
  answer that the library reads: `Match`, which compares its identifier, or `Keep`, which keeps the attributes that
  cannot be read. They were ignored. `Off` and `Fail` are taken, since that is what happens anyway.
- A file of a vendor that is refused says all that is wrong, and not only the first thing, each with its
  line, what it must be and an example. `LoadError::others` has those after the first.
- The documentation of the tags and values of a vendor says their type, their versions and what they are, as
  that of its attributes did.
- The text of an item or a message for a person is cut at 1 MiB, and its last line says
  how many items are not shown whole.
- `Client::serve`, `s2c::serve` and `s2c::respond` answer a server with at most the
  bytes its *Maximum Response Size* says, and at most those of a message they would read
  (never fewer than 64 KiB). The first request whose answer does not fit is refused with
  *Response Too Large*, and those after it are neither performed nor answered.
- On Linux and macOS the crate depends on `nix`, to open and rename files in a folder that is open
  ([supply chain](../../docs/evaluating/supply-chain.md#the-dependency-tree)).
- `Listener::accept` makes the handshakes of several servers beside each other: one that
  connects and says nothing does not hold up the others. Closing the listener closes the
  ones under way instead of finishing one of them.
- `{:?}` of a `transport::Received` shows the lengths of what it has, and not the bytes.
- The adapter for OpenTelemetry measures a *Result Reason* that KMIP does not name as `_OTHER`, since
  the server chooses its number: a backend keeps a series for each value. The span still has the
  number ([docs/telemetry.md](../../docs/telemetry.md#names)).
- `{:?}` of an `Attribute::Vendor`, an `Attribute::Other`, a `ServerInformation` and a `CallOptions`
  shows the byte strings of a vendor's items as how many bytes they have, and hides their passwords, as
  that of a response does ([docs/rust/safety.md](../../docs/rust/safety.md#secrets)).
- The feature `tokio` needs version 1.47 of the crate `tokio`, or a later 1.x.
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- `Error::nothing_was_sent` is false for an `Error::Key`, an `Error::Envelope` and an
  `Error::Transfer`: they may come after the server was asked, as when a signature cannot be checked
  here. An error that comes before any request does not say it either.
- `UnreadAnswer::text` writes a zero as U+FFFD: in the other languages, whose texts are of C, the
  text ended there.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `VendorAttribute::find` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- `ttlv::encode`, and the encoders of JSON and XML, refuse an item whose tag is none of KMIP, with the
  new `EncodeError::InvalidTag`: one could be made, of a constant that is not in the documentation, and
  what was written could not be read.
- The README names every crate it depends on: `openssl-sys` and `foreign-types`, which `openssl` already
  brought, were not in it. The example `async_pool` says when the first connection is opened.
- A transfer does not copy an *Alternative Name* of the source that is the mark of another
  transfer (`kmipkit-transfer:`): it is reported under `lost`.
- A transfer without its journal looks for what is archived or destroyed in the target too, so
  that what somebody destroyed there is not made again. If the target refuses to, has too many
  to read each, or gives a list that may not be whole, a note of the report says so.
- In the table of a transfer, what a spreadsheet would run as a formula has a `'` before it also
  after blanks, a `;`, a tab or the end of a line inside a cell; and an object with a zero byte in
  one of its identifiers has no line, since it would be read as another: it is in the JSON.
- A transfer of an object with thousands of attributes no longer takes long to compare them,
  and a server that lists more than 64 MiB of identifiers is reported as one whose list does
  not end.
- The error of a request that was sent, and could not be sent again after the connection was lost,
  is that of the attempt that may have reached the server: `Error::nothing_was_sent` is false for
  it.
- `Listener::accept` passes over a connection that its other end gave up before it was accepted,
  which some systems report as an error, and while the system has no descriptor for another
  connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- The loop in the documentation of the module `transport::listener` goes on after a server that
  is not accepted, and after a connection that fails.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `requested` and
  `answered` of `Error::IdentifierMismatch` are
  whole, as before ([docs/rust/errors.md](../../docs/rust/errors.md)).
- Each problem in the error of a profile or a vendor table that is refused is on one line, whatever
  the keys of the file have in them.
- To check a signature here, the message is read where it is, and not copied.
- `logging::env_level()` is `None` in a program with more rights than who started it: one that is setuid or setgid,
  or whose file has capabilities.
- A line of the log about a failure has 8,192 characters of its message at most, and says how many
  there are: the error has it whole.
- The errors of wrapping a key for a cloud (BYOK) have the first 128 characters of an identifier
  that the KMS says.
- The name of the server is looked for in the same places of its certificate with every version of OpenSSL.
  With OpenSSL 4.1 or later, a certificate that has it only in the *Common Name* was refused, and with an older
  one it was not.
- `Error::nothing_was_sent` is false for an `io::Error` of a transport of the program, whatever its kind. Of
  *connection refused* and *not found* it was true, and a batch could be sent again after an answer that was
  not found. It is still true for a connection that the library could not open.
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

- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list. A list that
  OpenSSL refuses though it has every group of it (more key shares than it
  sends, say) is refused as a list, and the error names no group.

### Fixed

- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at.

## [1.5.0] - 2026-12-27

### Added

- *Message Extensions*: `Call::message_extension` and `CallOptions::message_extensions`
  send them with a request, `Batch::message_extensions` with one request of a batch, and
  `message_extensions` of the response has those of the answer that are not critical
  ([docs/rust/vendors.md](../../docs/rust/vendors.md#message-extensions)). Breaking: a
  program that writes a response itself, with all its fields, adds
  `message_extensions: Vec::new()`, and one that implements `Response` for a type of its own
  adds `set_message_extensions`.
- `vendors::load_file` and `vendors::load_str` (feature `profile-files`): a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/rust/vendors.md](../../docs/rust/vendors.md#defining-your-own-vendor)).
- The bits a vendor adds to a mask have names, as its tags and the values it adds
  to an enumeration have ([docs/vendors.md](../../docs/vendors.md)).
- `vendors::all` and `vendors::find`: the products the library has the tables of,
  and one by its name.
- A vendor attribute by its name, the pair of its vendor and its name: `VendorAttribute::new` and
  `WithAttributes::vendor_attribute` set one,
  `("example", "tier")` in `get_attributes(..).attribute(..)` and `delete_attribute`
  ask for it and delete it, and
  `VendorAttribute::find` reads its value. A text, a
  number, a `bool`, a `SystemTime` and bytes convert into a `ttlv::Value`
  ([docs/rust/vendors.md](../../docs/rust/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `vendors::cosmian::Attribute::RequestedValidityDays`.
- `values_as_given` of a call, of `CallOptions` and of a `Batch`: the values
  of enumerations go as the numbers given, without checking that the KMIP
  version in use defines them. Only `protocol::as_received` did it before, and
  not for the asynchronous client.
- `PollResponse::response`: the answer of a *Poll* as the response of the
  operation polled, with the fields of a vendor, the message as it arrived and
  the attributes that were not read. `payload` reads only the fields of the
  operation.
- `Ttlv::find`: the first item with a tag in an item, itself or at any depth, as the
  other languages have it ([items](../../docs/rust/requests.md)).
- `listener::Connection::encoding`: the encoding of the request that was received, which over
  HTTPS each request chooses.
- `ListenerConfig::hand_over_unreadable`: `receive` gives a request over HTTPS whose JSON or XML
  cannot be read as `Error::DecodeText`, as it does without HTTPS, for the program to answer it
  with `reply` in its encoding. Without it, as before, it is answered `400 Bad Request` and the
  program does not hear of it.
- `listener::Incoming::read_exact`: reads what comes before the TLS handshake, the header of
  a balancer that says who connected, within the time of the handshake. `Incoming::stream`
  is the connection itself, for a program that needs more
  ([docs/rust/server-requests.md](../../docs/rust/server-requests.md#behind-a-balancer)).
- The example `config_secret`: a function to copy that reads a password of the program's
  settings from the KMS when it starts
  ([docs/rust/keys.md](../../docs/rust/keys.md#a-secret-for-the-programs-settings)).
- `TlsConfig::crl_pem`: the revocation lists in memory, beside `crl_file`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `TlsConfig::check`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `transport::Error::Setting` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- `Client::exchange_message` and `aio::Client::exchange_message`: send a message that the
  program encoded itself, in TTLV, with the time limit, the size limits, the trace and the
  request hook of the client, and give the answer as it is. The credentials of the client
  are not added
  ([docs/rust/requests.md](../../docs/rust/requests.md#a-message-already-encoded)).
- `send_operation` of both clients and `Batch::add_operation` take the number of an
  operation of KMIP too, for a payload the program writes itself: it is sent again, and
  the identifier of its answer checked, as for its own request
  ([docs/rust/requests.md](../../docs/rust/requests.md#a-payload-you-write-yourself)). It
  was refused before.
- `client::Pool::close` and `aio::Pool::close` close a pool and the clients it lent, each after
  the call it is in: `get` and every later call of theirs fail with the new
  `Error::PoolClosed`, of the kind `Configuration`, and nothing is sent. `is_closed` says
  whether it was. Dropping the pool leaves the clients it lent working, as before.
- `fips_state()`: whether OpenSSL's FIPS module is in use, and which: the version of OpenSSL,
  whether `fips=yes` is asked for by default, and the name and version that the provider gives
  itself ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `Envelope::suite(2)`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `TlsConfig::signature_algorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)).
- `TlsConfig::crl_file`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)).
- `Pool::send` and `Pool::send_with`, and those of `aio::Pool`: one request without
  taking a client. The pool takes one for it and has it back at the end.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- A transfer that goes on says that an object it had moved is destroyed in the target, and
  does not make it again, also if the target keeps the record of what is destroyed, as KMIP
  2.1 §6.1.15 says. It read that record as an object that is there.
- Envelope encryption and the blind index, and the check of use of a transfer, tell the
  server the *Tag Length* and the *IV Length* of AES-GCM, as KMIP 2.1 §4.16 says. A server
  that held to it refused the request. What was sealed before opens as before.
- Breaking: `.name(...)` of `create_key_pair` takes a name for each key:
  `.name("signing", "verifying")`. Before, with the trait `WithAttributes`, it took one for both.
  In KMIP a name is of one object only (2.1 §4.32), and a server that holds to it refused the
  one name that both keys got.
- Breaking: `Batch::send`, of the client and of the asynchronous one, takes `&mut self`:
  write `let mut batch`. The batch is still sent once, and a second `send` is
  `Error::InvalidRequest`. If nothing was sent (`Error::nothing_was_sent`), it stays as
  it was and can be sent again: it was lost before.
- Breaking: `PollResponse::payload` gives the fields of a vendor too, as the other
  languages do: a program that compares it with a payload it expects has to expect them.
- Breaking: every response (`CreateResponse`...) has one more field, `message_extensions`.
  A program that makes one itself, in a test, gives it too:
  `message_extensions: Vec::new()`.
- Breaking: a receipt of another batch is `Error::InvalidRequest`, in `BatchResults` too. It
  was `Error::UnexpectedResponse` there: a `match` that expects it names the other.
- Breaking: `ClientBuilder::pool` and `client::Pool::new` give a `Result`: write
  `.pool(8)?` and `Pool::new(builder, 8)?`. A pool of size
  zero is refused (`Error::Configuration`); it had one connection.
- Breaking: `ClientBuilder::pool_async` is `async`, gives a `Result` and opens the first
  connection: write `.pool_async(8).await?`. A server that cannot be reached fails
  there, as in the other languages, and not in the first request.
- Breaking: connecting refuses (`Error::Configuration`) a port 0, a `Retry` with
  `backoff(0)`, and a `Retry::times(0)` with anything else said, which mean nothing.
  Write `Retry::never()` for no retry.
- Breaking: `aio::Pool::in_flight` counts the calls running through the clients taken
  from the pool, and those waiting for a connection, as in the other languages.
- Breaking: `aio::Pool::tls_details` gives what TLS agreed on for the last connection
  opened, also when none is free: it was `None` then.
- Breaking: `AsyncTransport::limit_next_exchange` returns nothing. `aio::Client` ends by
  itself an exchange over a transport of the program: after the `timeout` of the call,
  or else after what the new `AsyncTransport::exchange_timeout` says, 120 seconds by
  default. An implementation of `limit_next_exchange` no longer returns a `bool`; one
  whose exchanges may take longer implements `exchange_timeout`, with `None` for no
  limit.
- A request hook that panics refuses the request, with `Error::Refused`, as one that throws
  does in the other languages: the panic went through the call before. In a task of
  crypto-agility it lost what the task had done, such as the identifier of a new key
  ([docs/request-hook.md](../../docs/request-hook.md)).
- Breaking: `Envelope::key` and `SigningKey::private_key` give an `&Identifier`, not a
  text: a server of KMIP 3.0 may name its objects by a *Reference* and take nothing else
  back. Write `envelope.key().to_string()` where a text is needed.
- `Envelope::new`, `accept`, `rewrap` and `rewrap_file`, `JwsKey::read` and `sign`,
  `SigningKey::read` and `byok::wrap` take any `Into<Identifier>`: a text as before, or the
  identifier the server gave, a *Reference* too.
- `Client::retire` takes the *Reference* that a server answers a *Name* with, and refuses
  the *ID Placeholder* and a place in a batch before it sends anything.
- Breaking: a setting of TLS that cannot be used (a file, a key, a cipher) is
  `transport::Error::Setting { setting, reason }`. It was `transport::Error::Configuration`,
  which is now for the other settings: a `match` on it has to name both. The kind of the
  client's error is the same, `ErrorKind::Configuration`.
- The library has `unsafe` code, which it did not have: the calls to OpenSSL that `fips_state()` and
  suite 2 need, in one file, `src/module.rs`. The compiler refuses it in the rest
  ([why](../../docs/evaluating/security.md#unsafe-and-the-boundary-with-other-languages)).
  The crates `openssl-sys` and `foreign-types`, which `openssl` already brought, are
  dependencies of its own now.
- Breaking: `Event::Cancelled` has `sent`, whether the call that was dropped may have
  been sent: `false` if the server received nothing. A `match` that names its fields
  takes it or ends in `..`.

### Fixed

- A JSON item with two members `tag` cannot be read. The last one was taken.
- `aio::Pool::tls_details` is that of the connection opened last also while all are in use. It
  was that of the first. A pool of more connections than it can have is an error of its settings,
  and no longer a panic.
- `validate_request` and `preview_request` refuse a `timeout` of zero, as
  sending does.
- In JSON and XML, `TextReading::Lenient`, the default, also reads the name of a tag that differs from
  KMIP's only in underscores or in upper and lower case, and the name of a value in any case.
  Cosmian KMS writes `CertificateSubjectCn` for `CertificateSubjectCN`, and the whole answer
  about a certificate was refused. `Strict` still refuses it, and what is written does not
  change ([docs/profiles.md](../../docs/profiles.md#how-a-response-is-read)).
- A transfer of keys to a server that does not find by *Alternative Name* asks each object
  of the target only for that attribute, and asks for all of them only if no object gives one.
  An object whose answer cannot be read no longer stops the transfer of the others: a note of
  the report says how many there are
  ([docs/transfer.md](../../docs/transfer.md#stopping-and-going-on)).
- The verification of a server (`verifications/`, not in the crate) no longer leans on what
  some servers let pass. It asks for a public key in X.509, or raw, and not in PKCS#8, which
  KMIP has for private keys: a server that refuses that has no failure. AES-GCM has its *Tag
  Length*, and RSA-OAEP and RSASSA-PSS the hash of their mask; one check of each leaves it
  out. What a *Query* has nothing to tell of is "not run". `--https-port` is 5696 by default,
  and not 9998, the port of one server.
- A listener over HTTPS answers `400 Bad Request` to a head it cannot read, and `413 Content
  Too Large` to a body over the limit, before it closes the connection: it was closed with no
  answer. What it refuses is in the log at `debug`.
- JSON is read straight into the items of the message, with no tree of the JSON in between:
  reading takes the memory of the message, a few times that of the text at most.
- A listener over HTTPS answers `100 Continue` to a client that asks for it before it sends
  the body (`Expect: 100-continue`), or the status that refuses the request, without
  reading the body.
- A listener over HTTPS can answer a request again when its first answer could not be written
  in the encoding (`Error::Encoding`): the second was refused.
- If OpenSSL fails to make the SHA-256 of the context of an envelope, or of a key for the `kid` of a
  `JwsKey`, the call fails. The failure was ignored, and the hash was whatever was in memory.
- Streams sealed at the same moment could pass the limit of `reuse_data_key_bytes` together. Nothing
  shares the data key of a stream until it ends now: of several at once, each asks the KMS for its
  own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is an error of kind `Configuration`. It was `Integrity`, as if the data had been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `seal_file`, `open_file` or `rewrap_file` replaced the target and only writing the rename to
  the disk fails (Unix), the error says that the target was replaced. It said that it cannot be
  written. `RewrapReport::failed` can have one.

## [1.4.0] - 2026-12-27

### Added

- `Event::Cancelled`: the trace is told of an asynchronous call whose future was dropped
  before the call ended (`tokio::time::timeout`, `select!`, a task that was aborted), with
  its operation and how long it had taken. Such a call left no event before, and so no
  measure and no span: `telemetry::Telemetry` now records it as a call with `error.type`
  `CANCELLED` ([docs/rust/telemetry.md](../../docs/rust/telemetry.md)).
- `Client::send_operation`, that of `aio::Client`, and `Batch::add_operation`:
  an operation of a vendor (`0x80000000` to `0x8FFFFFFF`) by its number and the
  fields of its payload
  ([vendors](../../docs/rust/vendors.md#operations-of-a-vendor)).
  `BatchResults::payload` gives the payload of any request of a batch as the
  server sent it.
- `HeaderFields`, in `ClientBuilder::header_fields`, `Call::header_fields` and
  `Batch::header_fields`: the fields of the request header only the program
  knows, such as the *Maximum Response Size*
  ([settings](../../docs/rust/settings.md#the-fields-of-the-request-header)).
- `Batch::any_order`: lets the server perform the requests of a batch in any
  order (KMIP 2.0 and 2.1).
- `Batch::extensions(&receipt, fields)`: fields of a vendor for one request of a
  batch, as `extension_field` gives them to one sent alone.
- `aio::Pool::tls_details`: what TLS agreed on for the connection of the pool used last.
- `Credential::Password` and `Credential::Certificate`: the two types of credential of
  KMIP 3.0 that were read as `Credential::Other`. The standard gives them no layout: they
  have the fields of the *Password Credential* and *Certificate* objects, and one with
  others is still a `Credential::Other`. A program that matched `Credential::Other` for
  those two types gets the new variants.
- `Nonce` and `MessageExtension` implement `protocol::Item`, as every other structure.
- `Client::put` and `Client::notify`, and those of `aio::Client`: *Put* and *Notify*, for a
  program that acts as the server.
- `SigningKey::decrypt`: what an RSA key of the KMS decrypts, with OAEP
  ([docs/platform-keys.md](../../docs/platform-keys.md#decrypting)).
- `TlsDetails::new`: a transport of the program can say what TLS agreed on
  (`Transport::tls_details`), with the fields it knows set after.
- `telemetry::Telemetry::stop_observing_pool` and `stop_observing_async_pool`: one pool is
  reported no more, while it lives and the others go on, as in the other languages.
- `aio::Pool::version`: the KMIP version the pool speaks, without taking a client, as in the
  other languages.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- An asynchronous call lets other tasks run before each of its requests, and after its
  request hook: one that is dropped there (a hook that cancels it, a `retire` between two
  requests) sends nothing more, even when every answer is ready at once.
- A `timeout` or a `connect_timeout` of zero is refused when connecting, with a
  `Configuration` error that names it. It failed as the system said, or as a
  connection refused.
- A request whose *Credential* is of a type for which KMIP gives no structure (any
  but Username and Password, Device, Attestation, One Time Password, Hashed Password
  and Ticket) is read whatever its *Credential Value* is: one that is not a structure is
  kept as it came, in `Credential::Other`. It was refused, and the whole request with it.
- `Listener::incoming` and `Listener::accept` do not fail with `Error::Io` when the
  system refuses to set the timeouts of a connection whose other end is already gone
  (macOS does): the handshake of that connection fails, `Error::Handshake`, as on the
  other systems, and a loop that goes on after it keeps serving.
- `Client::tls_details` and `aio::Client::tls_details`, with a connection for each
  request (`Connection::PerRequest`), give what TLS agreed on for the last one, closed
  after its request: they gave `None`, because no connection is open between requests.
- `transfer::transfer` refuses a wrapping key whose *State* a server gives and cannot
  be read: it took the key for an *Active* one. The report says it of an object that
  was not moved too, and of the *State* in the target.
- The hint of a connection that is refused said that HTTPS usually has another
  port than 5696. The KMIP Profiles ask for 5696 for HTTPS too, so it says that
  HTTPS may be on another.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- A `ttlv::Value` with thousands of structures one inside another, which a program can
  build, is freed without using up the stack: the program ended.
- When OpenSSL cannot check here a signature that the server made, the error says so
  (`Error::Key`), and not that the server's signature is wrong. The signature is not
  given, as before.
- An ECDSA signature is checked by the provider of OpenSSL in use, as the others are: with
  its FIPS provider on, the check went round it. What it answers is the same.
- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md).
- A time limit of zero for the exchange, of the connection, a batch or one call, is refused
  before anything is sent, as the other times are, and as Java, C# and C++ do.
- A header whose KMS key identifier has a zero byte is not sealed data
  (`Error::Integrity`), and no envelope seals with such a key: C text cannot hold it, so
  what named the key was another text there.
- `Envelope::rewrap_files`: a path given twice is done, and counted, once. It was in two
  counts of the report, or its failure was in its list twice.
- `ttlv::decode` reads an item of any size, as the other languages do: its bytes are in memory
  already. One of more than 16 MiB was refused. `ttlv::decode_with` is for bytes the program
  does not trust, and JSON and XML keep their 16 MiB.
- A field of `ttlv::Limits` that is 0 is its default, 16 MiB or 64 levels, as in the other
  languages. Nothing at all was read with it.
- `Listener::bind` refuses a `timeout`, a `handshake_timeout` or a `message_timeout` of zero,
  with an `Error::Configuration` that names it: no server could be served with one, and nothing
  said why. No limit is `None`. An `accept_timeout` of zero goes on accepting who has already
  connected.
- A function given to `ClientBuilder::trace` or `set_trace` that panics does not end the call.
  The panic went up through it once the server had answered, and the answer was lost: the
  identifier of a key just created, for one. It is logged at `error`, and the call goes on,
  as in the other languages.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. It is so in what a client
  reads and in the requests a listener reads.
- The depth and the number of attributes of an XML are looked at before it is parsed.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `reuse_data_key`, a data key seals 1 GiB of data at most
  (`Envelope::reuse_data_key_bytes` changes it): at most one more
  *Encrypt* for each GiB. And more than 2^32 messages count as 2^32.

### Added

- `transfer::transfer`: moves the keys and other objects of a KMIP server to
  another, with their attributes, state and links. With *Export* and *Import*, or with
  *Get* and *Register*; wrapped on the way, or in clear only if
  `allow_clear_material` says so. It can be rehearsed (`dry_run`), stopped and run
  again, and its report has what was lost of each object and the table of old
  and new identifiers ([docs/transfer.md](../../docs/transfer.md)).
  `Error::Transfer`, for what cannot begin. Of the real servers, it has run on Cosmian KMS and Utimaco ESKM.
- `byok::wrap`: takes a key of the KMS to AWS KMS, Azure Key Vault or Google
  Cloud KMS. The KMS wraps it with the public key the cloud gives, and the
  result is the file its command line imports; the key is never in clear outside
  the KMS ([docs/byok.md](../../docs/byok.md)). `Error::Byok` says at which step
  it stopped, and `Error::cause` gives the error inside it.
- `signing::SigningKey`: a private key that stays in the KMS, for the libraries
  that sign with a key they are given. `sign` and `sign_digest` give the
  signature as TLS and certificates want it (RSA PKCS#1 v1.5 and PSS, ECDSA in
  DER, Ed25519), checked here before it is given. The example `tls_key` is a rustls
  server with it ([docs/rust/platform-keys.md](../../docs/rust/platform-keys.md)).
- `jws::JwsKey` and `jws::jwk_set`: signing JSON Web Tokens with a private key
  that never leaves the KMS, and publishing its public key as a JWK Set.
  `sign` gives the signature as JWS writes it and checked here (ES256, ES384,
  ES512, RS and PS 256 to 512, EdDSA, ML-DSA), for the JWT library a program
  already has ([docs/rust/jwt.md](../../docs/rust/jwt.md)). `Error::Key`, for a
  key that cannot.
- `blind_index::BlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Its key is made once, kept sealed by the envelope, and used
  in memory: no call to the KMS for each value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- `Envelope::reuse_data_key_bytes`: how many bytes of data a data key reused by
  `reuse_data_key` seals, 1 GiB unless told otherwise. No setting makes a data key seal more than 2^32 messages or be shared
  for more than 1 TiB.
- `Envelope::clear_data_keys`: erases the data keys kept by `reuse_data_key`
  and `cache_data_keys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/rust/envelope.md](../../docs/rust/envelope.md)).
  The constants `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`.
- `telemetry::Telemetry::with_providers`: the metrics and spans made with the meter and
  tracer providers of the program instead of the global ones
  ([docs/rust/telemetry.md](../../docs/rust/telemetry.md)).
- `clear_trace` of `Client`, `aio::Client` and `aio::Pool`: stops the trace, as
  `clear_request_hook` stops the hook.

### Fixed

- `Envelope`: the refusal of data sealed with a KMS key it does not accept no longer names
  `Envelope::accept`, which other languages call otherwise.
- `Envelope::cache_data_keys`: a data key whose *Decrypt* took longer than the time it is
  kept for is erased at once, not at the next message.
- On Windows, sealing, opening or rewrapping a file does not fail at once if
  another program (a reader, a backup, an antivirus) has the file it replaces
  open: the replacing is tried for a second. After that it fails and leaves
  the file as it was.

## [1.2.0] - 2026-12-23

### Changed

A program that changes nothing sees this:

- A message on a connection of a listener that takes longer than 120 s from its
  first byte to its last ends the connection, or longer than the listener's
  `timeout` if that is more; without a `timeout`, or with `None` in
  `ListenerConfig::message_timeout`, there is no such limit, as before.
- The room for a message grows as its bytes arrive, up to the largest accepted:
  its header alone reserved the whole of it.
- A trace that prints every event prints one more line per call, the new
  `Event::Call`.

### Added

- Metrics and traces: the trace gets `Event::Call`, once per call when it
  ends (operation, duration, kind of error, the server's *Result Reason*),
  and `Event::PoolWaited` when a call waited for a connection of a pool;
  `Pool::in_use` and `aio::Pool::in_use`. The feature `opentelemetry` adds
  `kmipkit::telemetry::Telemetry`, which makes OpenTelemetry metrics and
  spans of them ([docs/telemetry.md](../../docs/telemetry.md)).
- `Envelope::rewrap_files`: moves sealed files to the envelope's KMS key in
  place, after a rotation of that key. The header of each file says whether it
  is done, so a stopped run goes on when it is run again; a file that fails is
  reported (`RewrapReport`) and the others go on.
- `ListenerConfig::minimum_version`, `cipher_list` and `cipher_suites`: the
  oldest TLS a listener accepts and the cipher suites of TLS 1.2 and of
  TLS 1.3 it accepts, as `TlsConfig` has them for a client. Unset, a
  listener behaves as before: TLS 1.2 or later with the cipher suites of
  Mozilla's "intermediate" configuration.
- `ListenerConfig::message_timeout`: the longest a whole message may take on
  a connection of a listener, from its first byte to its last, received or
  sent, over TLS and over HTTPS. `timeout` is between bytes, so a peer that
  sent one now and then held a connection for ever.
- `Connection::closer`: a `Closer` ends the connection from another thread;
  what it was doing returns at once with an error that
  `listener::is_closed_here` tells.
- `protocol::message::request_version`: the version of KMIP of a request
  that cannot be read otherwise, to answer in it.
- The *Client Correlation Value* of a request header:
  `Call::client_correlation_value`, `CallOptions::client_correlation_value`
  and `Batch::client_correlation_value`.

### Fixed

- `Envelope::rewrap_file` over a file that exists keeps its permissions, its
  owner and its group (on Unix): the file was its owner's alone afterwards, and
  of whoever ran the program. If the system does not let the program give it
  that owner, or a group with permissions on it, the call fails and the file is
  left as it was. A target that is a link is followed instead of replaced; a
  link to nothing is an error.
- `Envelope::seal_file`, `open_file` and `rewrap_file` write the directory to
  the disk after the rename (on Unix), so a power cut does not undo it.

## [1.1.0] - 2026-12-18

### Added

- `openssl_version()`: the OpenSSL the program runs with, as OpenSSL names
  itself, read at run time.
- Envelope encryption, `kmipkit::envelope`: `Envelope` seals bytes, streams
  and files here with a data key of their own (AES-256-GCM in segments of
  64 KiB), which the KMS encrypts with one of its keys (*Encrypt*, AES-GCM),
  bound to a context the caller gives; `open`, `rewrap` (another KMS key,
  the data copied as it is) and `info`. Settings: the keys accepted, the
  segment size, reusing a data key and caching opened ones, both off by
  default. A documented format with test vectors (docs/envelope/format.md).
- `ErrorKind::Integrity` (15): sealed data that does not open. `Error::Integrity`
  and `Error::Envelope` (kind `Configuration`).

## [1.0.1] - 2026-12-17

### Fixed

- The feature `tokio` alone did not compile in a program whose `tokio` had not the
  feature `rt`: the crate uses it and did not ask for it. Found by the build of
  docs.rs of `kmipkit-agility`.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program is a
MAJOR version. The breaking changes since 0.4.0 come first under *Changed*; how
to adapt a program, with code, is in
[stability](https://github.com/garaguv/KMIPKit/blob/rust-v1.0.0/docs/rust/stability.md#from-04-to-10).

### Added

- A request hook: `ClientBuilder::request_hook` takes a function asked about
  every request message before it leaves, which says to send it
  (`Verdict::Send`), refuse it (`Verdict::Refuse`: the call fails with
  `Error::Refused` and nothing is sent) or send it with fields added
  (`Verdict::Fill`). It sees the message without the credentials of its header,
  once per message (a batch is one), and also in `preview` and `validate`.
  `Client::set_request_hook` and `clear_request_hook` change it on a client,
  the asynchronous one too ([the request hook](https://github.com/garaguv/KMIPKit/blob/rust-v1.0.0/docs/request-hook.md)).
  The crate `kmipkit-agility` applies its policies with it.
- `TlsConfig::groups` sets the key exchange groups to offer, such as the hybrid
  post-quantum `X25519MLKEM768`. `Client::tls_details`,
  `aio::Client::tls_details` and `Transport::tls_details` say what TLS agreed
  on: the version, the cipher suite and the group, by its IANA name.
- `Batch::ephemeral(&receipt)` marks a request of a batch *Ephemeral*: the
  server keeps its *Data* output instead of returning it, for a later request
  of the batch to name (`Data::OutputOf`). So data moves to a new key without
  the plaintext reaching the program; the example `reencrypt.rs` does it.
- An asynchronous pool can be changed while it is used: `aio::Pool` has
  `add_credential`, `remove_credential`, `add_vendor`,
  `set_unreadable_attributes`, `set_settings`, `settings`, `set_trace`,
  `set_request_hook` and `clear_request_hook`, for the clients taken from then
  on ([decision
  0041](https://github.com/garaguv/KMIPKit/blob/rust-v1.0.0/docs/decisions/0041-the-asynchronous-pool-changes-and-takes-a-transport.md)).
- `aio::Pool::over` and `aio::Pool::negotiate`: an asynchronous pool of one
  connection over a transport of the program.
- `s2c::Handler::on_message_extensions`: what a server adds to a request in a
  *Message Extension*, asked before anything of the message is performed; it
  returns the extensions of the response, or a `Refusal` of the whole message.
  The default, also in `s2c::default_message_extensions`, understands none.
- `Listener::incoming` takes a server that connected before the TLS handshake
  (`Incoming`: `peer_addr`, then `handshake`), so a program can make each
  handshake on a thread of its own. `ListenerConfig::handshake_timeout` bounds
  the whole handshake, and `ListenerConfig::verifies_clients` says whether the
  listener asks for the clients' certificates.

### Changed

- **Breaking:** `CryptographicParameters::input_key_material` and `random`, and
  `ResponseHeader::server_hashed_password`, hold a `Secret<Vec<u8>>`, not a
  `Vec<u8>`: erased when dropped and not shown by `{:?}`. The methods that set
  the first two still take a `Vec<u8>` or an array; a program that assigns the
  fields adds `.into()`.
- **Breaking:** `KeyValue::Wrapped` holds a `Secret<Vec<u8>>`: with the
  *Wrapping Method* *MAC/sign* the key in it is not encrypted. Write
  `KeyValue::Wrapped(bytes.into())`.
- **Breaking:** `ErrorKind` has a new kind, `Refused` (14), so `ErrorKind::ALL`
  is an array of 14, not 13. A program that writes its length changes it.
- Answers the library took before and refuses now, as KMIP says. With a server
  that gives one of them, the call fails:
  - a KMIP 2.x answer to one of several requests, other than a failure, without
    *Unique Batch Item ID*. `IdentifierCheck::Off` takes the answers by their
    position, as before;
  - an answer that names its object by something other than one identifier as
    text, when the request named it by its identifier (`IdentifierMismatch`);
  - a response with a critical *Message Extension*: the library understands
    none;
  - a *Get* or an *Export* whose *Object Type* is not that of the object it
    carries. A *Register* or *Import* like that is not sent either, nor a
    *Create Credential* of what is not a credential;
  - *Key Material* that is bytes where its format is a structure, or the other
    way round, read or written.
- What a server sends (`Client::serve`, `Listener`): a batch stops at the first
  request that fails unless it says *Continue*, and *Undo* is refused (*Feature
  Not Supported*); before, the rest was always performed. A message with a
  critical *Message Extension* the handler does not understand is refused
  whole; before, the extension was ignored.
- A message of KMIP 2.x with several requests, two of them with the same
  *Unique Batch Item ID* or one without it, is neither written nor performed.
- The whole TLS handshake is bounded by the `timeout`, in a client and in a
  listener (`handshake_timeout` gives the listener another bound). Before, each
  read and write was, and a peer that sent a byte now and then held the
  connection.
- In KMIP 3.0 a link to another object (*Public Key Link*, *Replacement Object
  Link*, *Group Link*...) is sent as a Reference, as the specification says,
  and no longer as an Identifier, which a server may refuse.
  `Attribute::as_link` gives its identifier as an `Id` in every version.
- `Client::serve` is refused, before asking the server to change roles, on a
  client that opens a connection per request or uses HTTPS.
- A `Receipt` given to another batch, or to its results, is an error.
- A *Unique Identifier* enumeration of KMIP 3.0 is refused in 2.x.
- `{:?}` of a `Batch` and of `BatchResults` shows the operations and their
  results, not the payloads; that of a response shows the bytes of its
  `extensions` and `unread_attributes`, and of the `fields` of a
  `PollResponse`, as their sizes.

### Fixed

- **Security**: a trace, a preview, the logs and the `{:?}` of a message and of
  its parts hide the keys and the passwords, everything inside a *Credential
  Value* but who it is for, and the texts and numbers that stand where a secret
  goes (*Ticket Value*, *OTP Seed*, *Random*, *Data*...). The text of a
  credential of a vendor was shown, and a polled key was printed whole.
- **Security**: the error of a JSON or XML value that cannot be read does not
  repeat it where a secret goes; the logs and `{:?}` show an HTTP path without
  its query; a text that is not UTF-8, and an answer whose future is dropped
  while the connection closes, are erased.
- A request that is not repeated (*Create*, *Encrypt*, *Sign*...) failed when
  the server had closed the connection while it was idle. The client now looks
  at the connection before it writes, over TLS and HTTPS, also the asynchronous
  one and those of a pool, and opens another if it was closed or holds bytes
  nobody asked for. A connection that closes after that look is still an error
  for such a request.
- `retire` of an object named by its *Name* (KMIP 3.0) revokes and destroys the
  one whose state it read, also if the name passes to another meanwhile.
- A connection that closes or fails while `Client::serve` serves is not used
  for the next request, and the settings and vendors given since connecting
  apply to what it receives (`Responder::set_naming`).
- Two messages a server sends together in JSON or XML are both read by
  `Client::serve` and by a `Listener`, which lost the second.
- `s2c::respond` answers a request it cannot read in the KMIP version its
  header says: always in 3.0, a server of 2.x could not read why.
- An answer a `Handler` gives that cannot be written leaves the roles as they
  were.
- The `limits` are about the responses: a larger request over JSON or XML is
  sent. They hold for the answer that agrees on the version too, and a message
  over them is refused also when its end comes in the same read.
- What the server answers while the version is agreed on is read with the
  profile and the settings of the builder, and its error says how the request
  was written.
- HTTP: a `Transfer-Encoding` other than `chunked`, a length with a sign, and a
  status line or a request that is not HTTP/1.x are refused; `Connection:
  close` is seen in a list; an answer other than 200 is an error as soon as its
  headers are read, and a `204` or `304` at once instead of at the timeout.
- The answer of a server that closes an HTTPS connection without saying so
  (`close_notify`) is read if it is whole, and is an error if it is not.
- White space after the last JSON or XML document of a connection is its end,
  not a message cut short.
- XML: the name of a vendor's tag of seven letters that starts with `x` is
  read. A mask written as an empty text is an error, not 0.
- A connection that fails before the request leaves, as in the TLS handshake,
  says that nothing was sent.
- A request without its managed object is said to miss it in the *Request
  Payload*, not in the response.
- A pool does not lose a connection if the logger panics while lending it, a
  client put in the place of one it lent does not enter it, and the connections
  it opens at once all speak the version of the first.
- `keep_unread_answer` of 0 keeps nothing of an empty answer either.
- A batch whose answer does not match its requests is logged and traced as a
  failure, and an asynchronous call after one whose future was dropped has a
  number of its own in the logs.
- The documentation says *IV Length* in bits, as KMIP does (96 for GCM), not in
  bytes.

## [0.4.0] - 2026-12-12

### Added

- `profiles::utimaco_eskm`: the built-in profile of Utimaco ESKM 8.50.0 and 8.54.9, as
  `kmipkit-probe` measured it (`UnreadableAttributes::Keep`).
- `TlsConfig::maximum_version`: the newest TLS offered, to see whether a
  server accepts TLS 1.2. Older than the minimum is a `Configuration` error.
- `spec::Pkcs11Function`: the number of each function of PKCS#11 3.0 for
  *PKCS#11* (`C_Initialize` is 1), written from the PKCS#11 header. JSON and
  XML still write it in hexadecimal.
- Links in every version: `Link::new(..).to_attribute(version)` writes a *Link*
  in KMIP 2.x and the attribute of its kind in 3.0; `Link::tag` and
  `Link::reference` say what to ask *Get Attributes* for; `Attribute::as_link`
  reads either form.
- A time limit for one call or batch: `Call::timeout` and `Batch::timeout`,
  instead of the connection's `exchange_timeout`. A transport of a program's
  own says whether it can with `Transport::limit_next_exchange` (and
  `AsyncTransport::limit_next_exchange`); by default it cannot, and the call
  fails before it is sent.
- `Client::remove_credential` (and the asynchronous client's): stops sending a
  credential, such as a ticket after *Logout*.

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

### Fixed

- Retiring an Active object over KMIP 3.0 marked it Compromised whatever the
  reason was, because *Revoke* always does there. Now it is deactivated
  (*Deactivate*), and revoked only if the reason is a compromise. KMIP 2.0 and
  2.1 are as they were ([retiring an object](../../docs/shortcuts.md#retiring-an-object)).
- *Check*: the library refused the answer that denies the use, because KMIP
  leaves the *Unique Identifier* out of it. `CheckResponse::unique_identifier` is now an `Option`: a program that reads
  it has to change.


## [0.3.0] - 2026-12-11

### Added

- Where an error comes from: `Error::origin()`, `ErrorKind::origin()`,
  `Error::is_server()` and `Error::is_library()`, with `kmipkit::Origin`
  (`Server`: the server answered in KMIP, and its answer is not a success;
  `Library`: there is no KMIP answer to act on). Every kind has one origin,
  which is part of the interface
  ([decision 0032](../../docs/decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).
- `Error::detail()`: what is technical of an error, apart from its message:
  what OpenSSL or the operating system said, where in the server's answer
  the problem is.
- The library's logs, written to the `log` facade with the targets
  `kmipkit::client`, `transport`, `pool`, `profiles` and `listener`, from
  `error` to `trace`; every line starts with `conn=N call=M`. The
  asynchronous client logs its TLS and HTTPS as the blocking one does. They
  never carry a key, a password or data. The crate installs no logger. The module
  `kmipkit::logging` has the names of the targets and `env_level()`, which
  reads `KMIPKIT_LOG` for a program that wants to honour it
  ([diagnostics](../../docs/rust/diagnostics.md#the-librarys-logs)). It
  brings the crate `log`, which has no dependency of its own.
- `TlsConfig::expected_server_name()`: the name
  `TlsConfig::with_server_name` set.
- `client::Sent` has the `operation` of the refused request, which
  `Sent::with_operation` sets: the one the message of the error names.

### Changed

- The text of every error (`Display`), which starts with where it comes
  from, `KMIP server: ` or `KMIPKit: `, and is a sentence for a person. A
  program that looks for words in it has to change: decide by the kind and
  the result reason. Before and after:
  - `the server answered Operation Failed (Item Not Found): no object 42` →
    `KMIP server: Get refused (Item Not Found): "no object 42"`;
  - `connection failed: Connection refused (os error 111)` →
    `KMIPKit: could not connect to kms.example.com:5696 (connection
    refused)`;
  - `invalid transport settings: cannot read ca.pem: No such file or
    directory (os error 2)` → `KMIPKit: a setting cannot be used: cannot
    read the file ca.pem (it does not exist)`;
  - `TLS handshake failed: error:0A000086:SSL routines:...` → `KMIPKit: the
    TLS handshake failed: the certificate of the other end was not accepted
    (self-signed certificate in certificate chain)`;
  - `the response is not valid KMIP JSON: ...` → `KMIPKit: the server's
    answer is not KMIP in JSON: ...`;
  - `HTTP request failed: ...` → `KMIPKit: the HTTPS exchange failed: ...`.

  OpenSSL's errors and the system's, with their numbers, are in
  `Error::detail()`. A `transport::Error` on its own says the same
  sentence, without the prefix, and its detail after `: error:`. The reasons
  in `transport::Error::Configuration`, `Handshake` and `Encoding` are, as
  before, one line with everything, OpenSSL's errors included.
- A message, a hint, a detail and the reason of a `transport::Error` are one
  line each, whatever the server, a file or the system said: a control
  character in it is written as an escape (`\n`).
- The library's own words are ASCII everywhere, so that any console shows
  them: a duration in a trace's text or a message is written `226.454us`,
  where it was `226.454µs`.
- A TLS handshake that takes longer than it may says so, in the blocking
  client and in the asynchronous one: `KMIPKit: could not connect to
  kms.example.com:5696 in time`, of kind `Timeout`, and
  `Error::nothing_was_sent()` is true. The blocking one gave an error of
  kind `Tls` (`transport::Error::Handshake`) with the words `a nonblocking
  read call would have blocked`. `nothing_was_sent()` is now true of every
  connection that could not be opened. A listener says the same of a server
  that connects and does not finish its handshake, which is still a
  `transport::Error::Handshake`.
- The port 0 is refused (`ErrorKind::Configuration`): nothing can listen
  there, and the error was a connection refused.
- The hints that said a profile can be written for a server the library has
  none for now name the program that writes it, `kmipkit-probe`
  ([docs/probe.md](../../docs/probe.md)).
- The format of a profile file is settled: a file with `format: 1` will be
  read the same way by every later version
  ([decision 0033](../../docs/decisions/0033-the-profile-probe.md)).

### Fixed

- A function of the program (a logger, a trace, a transport) is never called
  while the library holds a lock of its own: one that used the same pool
  could wait for itself.

## [0.2.0] - 2026-12-10

### Added

- Which profile a server needs: `Client::detect_profile` (and
  `aio::Client::detect_profile`) sends *Query Server Information* and gives
  a `profiles::Detected`: what the server said of itself, the product a
  profile recognises, the profiles prepared for that version and, when
  there is none, the nearest older one (of two for that version, the first
  in the order of the profiles: loaded before built in). Its `Display`
  writes a *Server Version* that is not `major.minor.patch` quoted and
  escaped. `profiles::identify` does the same
  with an answer to *Query*. Nothing is applied: the program decides
  ([decision 0031](../../docs/decisions/0031-discovering-and-loading-server-profiles.md)).
- A profile says how the server names itself: `Table::identifies`
  (`Identifies`, `VersionFrom`); Cosmian KMS 5.30.0 is recognised by the
  *Vendor Identification* `cosmian` and the *Server Name* `Cosmian KMS`.
  `Table::source` and `Table::built_in`, `Profile::name`,
  `Profile::table`, `Setting::value` and `Setting::from_names`.
- Profiles loaded from files at run time, with the new feature
  `profile-files` (off by default): `profiles::load_file`, `load_str`,
  `validate`, `Profile::from_file`, `Profile::from_str`, in the format of
  `docs/profiles/format.md` (provisional, `format: 1`), with the JSON
  Schema `docs/profiles/profile.schema.json`. A loaded profile belongs to
  the library and is never freed; `find`, `identify`, `tables` and the
  hints see it. The same profile loaded twice gives the first; one that
  contradicts a profile the library has is refused (`Error::Load`, a
  `LoadError` with the file, the line, the column and the key); at most
  `MAX_LOADED` (256) files. The feature brings the crate `saphyr-parser`.
- `profiles::tables()`: every profile, built in and loaded.
- The hints that name the profiles also say to call
  `client.detect_profile()`, and name loaded profiles; a request refused
  as malformed in JSON or XML on a connection without a profile has a
  hint that says so.
- `examples/profiles.rs` prints what each server says it is and, with
  `profile-files`, loads `KMIP_PROFILE_FILE` first if it is set.

### Fixed

- `IdentifierCheck` no longer fails a request of a batch that goes on with
  a multi-part operation (KMIP 2.x, a *Correlation Value* and no *Unique
  Identifier*) after a request that made another object: its key is the
  one of the operation it continues, so it is not taken for a request by
  the ID Placeholder, and not compared ([decision 0029](../../docs/decisions/0029-a-response-names-the-object-of-its-request.md)).
- A `transport::Error::Configuration` during an exchange is taken as
  raised before anything was written (as the `Transport` contract says),
  not as a request that may have been sent. No call behaved differently:
  only a lost connection (`Io`) is ever sent again.
- A host with a port (`kms.example.com:5696`), an IPv6 address in brackets
  (`[::1]`), an empty host, or one with `/`, `?`, `#`, `@`, `\`, `%`
  (outside the zone of an IPv6 address), a space or a control character,
  fails to connect with a `Configuration` error that says why, before any
  address is looked up, over TLS and HTTPS, blocking or asynchronous.
  Before, the name was looked up and not found, and the `Host` of an HTTPS
  request could be bracketed twice (`[kms.example.com:5696]:5696`). An
  IPv6 address with a zone (`fe80::1%eth0`) is written `[fe80::1%25eth0]`
  in the `Host`.
  An IPv6 address with a zone (`fe80::1%eth0`) is now verified over TLS
  as the address without its zone, which names an interface of this
  computer, and no server name is sent for it; before, `fe80::1%eth0` was
  sent as the server name and checked as a DNS name, so a certificate for
  the address `fe80::1` was refused.
- No `Limits` let a message nest deeper than `Limits::DEEPEST` (128
  levels), in TTLV, JSON and XML: a larger `max_depth` is taken as 128.
  The decoders recurse once per level, and with a very large `max_depth` a
  deep enough message (from a server, or a client of a listener) could
  overflow the stack of the thread reading it and abort the process. 128
  is twice the default; a thread of 512 KiB reads some 400 levels of JSON.
  `Limits::DEEPEST` is new.
- A JSON or XML message nested deeper than 64 levels was refused, even
  with a `max_depth` that allows it (up to 128): the TTLV made of it was
  written with the default limits. It is now written with those that read
  it.
- `profiles::find`, `cosmian_kms` and `identify` took a version with a sign (`+5.30.0`) as `5.30.0`: each part of
  a version is digits only, as in a profile file.
- `codec::describe` (and so a trace and `preview`) keeps each item on its
  line: a line break, a tab or another control character in a text is
  written escaped (`\n`, `\t`, `\u{1b}`), and so a backslash is `\\`.
  Before, a text with a line break went on to the next line, where it
  looked like another item.
- With an exchange timeout (now the default), a connection the server had
  closed failed on macOS with an `InvalidInput` error and no hint, instead
  of a lost connection: macOS refuses to change the timeout of such a
  socket (`EINVAL`). That refusal is now ignored, and the read or write
  that follows reports what happened to the connection; the bound on the
  exchange is checked before every read and write as before.
- The hint of a timeout names `ClientBuilder::exchange_timeout` too, the
  bound on a whole exchange, and not only `TlsConfig::timeout`. A host
  refused as not a host name has a hint of its own (the port is
  `ClientBuilder::port`), instead of the one about certificate files.

### Changed

- The built-in profiles are generated from one YAML file per product,
  `profiles/<product>/profile.yaml`, instead of `profile.csv` and
  `settings.csv`; what they set is the same.

- `exchange_timeout` (of `ClientBuilder` and `TlsConfig`, both clients) is
  120 seconds by default, four times `timeout`'s: the new
  `transport::tls::DEFAULT_EXCHANGE_TIMEOUT`. A server that answers a few
  bytes at a time, each within `timeout`, can no longer hold a call for
  ever unless told so. `exchange_timeout(None)` still sets no bound, and
  any other duration can be given.

## [0.1.0] - 2026-12-10

The first release of the crate `kmipkit`, a client of KMIP 2.0, 2.1 and
3.0 (3.0 as in the OASIS draft): every operation of the specification, in
TTLV, JSON or XML, over TLS or HTTPS, blocking or asynchronous. It is
published on crates.io (`cargo add kmipkit`) and needs Rust 1.94 or later
and OpenSSL. It is tested against the test cases OASIS publishes with KMIP
and against one real server, Cosmian KMS 5.30.0. While the version is 0.x,
a MINOR release may change the interface
([what is stable](https://github.com/garaguv/KMIPKit/blob/rust-v0.1.0/docs/rust/stability.md)).

### Added

**The client**

- A client of KMIP 2.0, 2.1 and 3.0 (3.0 as in the OASIS draft): it agrees
  with the server on the newest version both speak, or speaks the one it is
  given.
- Every operation of the specification: the 64 a client sends, each with a
  request and a response type and a fluent call (`client.create_aes_key(256, KeyPurpose::Encrypt)?
  .name("k").send()`), batches, and answering the 5 a server can send.
- TTLV, JSON and XML; over TLS (OpenSSL: TLS 1.2 and 1.3, mutual TLS, PEM
  and PKCS#12) or HTTPS.
- A blocking client, and an asynchronous one on tokio (feature `tokio`).
- Reconnection, retries of requests that only read, pools of connections.
- `ClientBuilder::connect_retry(Retry)`: how many more times connecting is
  tried when the first connection cannot be opened (nothing listens, the
  TLS handshake fails, the connection is lost while the version is
  agreed), with each attempt in the trace (`Event::Retrying`). Default
  `Retry::never()`: one attempt.
- `ClientBuilder::exchange_timeout` and `TlsConfig::exchange_timeout`: the
  longest a whole exchange may take, writing the request and reading the
  whole response; off by default. Without it, each read and write waits at
  most `timeout`, and a server that answers a few bytes at a time can make
  one call last much longer. Blocking and asynchronous, TLS and HTTPS.
- The asynchronous transports give `connect_timeout` to finding the
  addresses of the host and to each address in turn, as the blocking ones
  do.
- After an error that leaves the connection as it was (`Configuration`,
  `Encoding`, `DecodeText`), the client keeps it; after any other, it drops
  it. A client made with `Client::over` drops a broken transport too, and
  every later call fails at once with `transport::Error::Io` (kind
  `NotConnected`, nothing sent) and a hint to connect with
  `Client::builder`, instead of writing on a connection in an unknown state.
- A cancelled asynchronous call (a timeout, `select!`) drops its
  connection: the transport is taken out of the client for the exchange,
  so its answer is never read by the next call, which opens another
  connection.
- A pool gives a slot back when opening a connection panics (in a trace,
  for example).
- `Pool::validate_request` and `Pool::preview_request`, and the same on
  `aio::Pool` (not `async`): a request checked and described in the
  version the pool speaks, with no connection opened or waited for.
- `Client::send_raw`: sends a request built by hand and gives the payload of
  the response as the server sent it, a *Response Payload* `Ttlv`, unread.
  No setting takes anything out of it or rewrites it:
  `UnreadableAttributes::Keep` does not apply to it. It is what C, Java,
  Python and Go have as `kmip_send_raw`, `sendRaw`, `send_raw` and
  `SendRaw`.
- `aio::Client::send_raw`: the raw send of the asynchronous client, with the
  same guarantee as `Client::send_raw` (the payload as the server sent it;
  only the encoding is read; `UnreadableAttributes::Keep` never applies).
- `client.retire(id, reason)` (and on the asynchronous client): *Get
  Attributes* of the object's *State*, *Revoke* only if it is Active, then
  *Destroy*; `.state(..)` saves the first request. A convenience over
  standard operations, not an operation of KMIP.
- `docs/shortcuts.md`: every shortcut of the client, what each fills, and
  how it is written in C, Java, Python and Go
  ([docs/shortcuts.md](https://github.com/garaguv/KMIPKit/blob/rust-v0.1.0/docs/shortcuts.md),
  decision 0028).
- `IdentifierCheck` and `.identifier_check(..)` on the builder, a call, a
  batch, `CallOptions` and `Settings`; `Error::IdentifierMismatch
  { requested, answered }`, of kind `InvalidResponse`. The response to an
  operation on one object (*Get*, *Activate*, *Destroy*, *Encrypt*...) must
  name the object its request named, as KMIP says; in a batch, a request
  by the *ID Placeholder* must be answered about an object an earlier
  request was. On by default (`Match`): a response about another object
  fails instead of being read as the answer, which a server that follows
  KMIP never meets. `Off` does not compare. Nothing changes on the wire
  (decision 0029).

**Building requests and reading responses**

- Constructors for the structures programs build:
  `CryptographicParameters::new()` with a method per field,
  `RevocationReason::new(code).message(..)`,
  `CryptographicDomainParameters::curve(..)` and `::qlength(..)`,
  `KeyBlock::new(format, material)`, `KeyBlock::opaque(bytes)` with
  `.cryptographic_algorithm(..)` and `.cryptographic_length(..)`,
  `SecretData::new(type, key_block)`, `Certificate::new(type, value)`.
- `.attribute(..)` takes `impl Into<Attribute>`, so a vendor's attribute is
  given as any other (`.attribute(subject)`), with the name every binding
  has; so do `create_key_pair`'s `private_key_attribute` and
  `public_key_attribute`. `impl From<vendors::cosmian::CertificateAttributes>
  for Attribute`, and `impl From<Ttlv> for Attribute` (an attribute of a
  vendor).
- `ManagedObject::object_type_of(Tag)`: the *Object Type* of the object a
  tag names (`Tag::SymmetricKey` is `ObjectType::SymmetricKey`): what
  `ManagedObject::object_type` says, for an object that is still an item.
  The C ABI's `kmip_item_object_type` uses it, so that every binding's
  `register(object)` fills the type as Rust's does.
- `impl Display for ProtocolVersion`: `2.1`.
- `Enumerated` prints with `{:?}` as the value it holds: `PreActive`, not
  `Known(PreActive)`; a value the library does not know as
  `Unknown(0x80000001)`.
- `Item::decode` of a structure whose tag the version does not have fails
  with `Error::NotInVersion` naming that structure (`Constraints` in KMIP
  2.0, not its first field), as `Item::encode` does. The C ABI reads what C
  gives it this way, so C and the bindings say what Rust says.
- `#[non_exhaustive]` on the public enumerations and structs that will
  grow: `transport::Error`, `protocol::Error`,
  `ttlv::{EncodeError, DecodeError, DecodeErrorKind, Value}`,
  `ttlv::Limits`, `codec::{Naming, Error}`, `Version`, the generated
  enumerations of the specification and `Tag`, `s2c::{End, Refusal, Reply}`,
  `client::{Connection, EphemeralSetting}`, `transport::{TlsVersion,
  Encoding}`, the settings enums (`TagNames` ... `Negotiation`),
  `protocol::{Credential, Identifier, ManagedObject, KeyMaterial,
  Attribute, AdjustmentValue, Data, LeaseTime}` and `profiles::{Note,
  Entry, Table}`. A `match` outside the crate needs a `_` arm; `Limits` and
  `Naming` are built from `default()` and changed field by field;
  `codec::Error` is built with `codec::Error::new(path, message)`.
  Which types are left exhaustive and why is in
  [docs/rust/stability.md](https://github.com/garaguv/KMIPKit/blob/rust-v0.1.0/docs/rust/stability.md).

**Settings and server profiles**

- Every decision of the client is a setting with a default
  (`docs/configuration.md`).
- Server profiles (`kmipkit::profiles`, `ClientBuilder::profile`): the
  settings one product at one version needs, each with why, generated from
  `profiles/<product>/`; the first is `profiles::cosmian_kms("5.30.0")`. An
  unknown version is an error that names the known ones
  (`docs/profiles.md`, decision 0022).
- Settings of a call and of a batch, before those of the connection, before
  those of the profile: `Call` and `Batch` have `.mask_names(..)`,
  `.enumeration_names(..)`, `.settings(Settings)`..., and `CallOptions`
  carries them for `send_with`, `send_raw`, `validate_request` and
  `preview_request`, which take a `&CallOptions`.
- `Client::set_settings` and `Client::settings` (and the asynchronous
  ones): change or read the settings of a client already connected. What
  `set_settings` changes applies to every call after it, also one that
  says nothing of its own and the connections opened again; a call's own
  settings still come first, and a client lent by a pool gets the pool's
  settings back when it returns.
- A setting for every form the KMIP Profiles allow two of in JSON and XML:
  `TagNames`, `MaskNames`, `JsonNumbers`, `JsonDateTimes`, `StructureTypes`,
  `XmlNamespace` (with `EnumerationNames` and `ExtensionNames`); and
  `TextReading` (names that differ in underscores, short hexadecimal
  numbers) and `Negotiation` (an unreadable answer to *Discover
  Versions*). `Settings` holds them as values, and `Settings::naming` makes
  a `codec::Naming` of them. `codec::Naming` has a field for each form; it
  is made with `Naming::default()` and changed field by field.
- Masks are written by the names of their bits in JSON, as in XML and in
  every test case of KMIP (`"Encrypt|Decrypt"`). `MaskNames::Number`, or
  the profile of Cosmian KMS, writes numbers.
- `Transport::exchange_naming` and `AsyncTransport::exchange_naming`, which
  write and read one exchange in other forms; `ListenerConfig::naming`.
- `Transport::encoding` and `AsyncTransport::encoding` (default `None`):
  the encoding a transport carries, which `Client::over` keeps for the
  hints. The library's TLS and HTTPS transports say theirs.
- Vendor extensions as tables per vendor (Cosmian KMS).
  `Client::add_vendor` (and the asynchronous one), also after `connect`,
  gives the vendor's names to the transport for JSON and XML, as a vendor
  given to the builder does.
- `vendors::cosmian::CertificateAttributes`: the subject and issuer of
  *Certify* for Cosmian KMS, its 24 fields by name, written whole as the
  server requires (`to_ttlv()`, `From<CertificateAttributes> for Ttlv`).
  The example `certificate.rs` and the interop tests use it.

**Errors, hints and diagnostics**

- Errors with a numbered kind and a hint; validating and previewing a
  request before it is sent; traces without secrets.
- Errors do not quote values of more than 24 characters, nor any *Byte
  String* or *Big Integer* value, nor names of more than 64 characters:
  they say how long the text is and where it is wrong. A key in a
  malformed message never reaches an error, a log or a trace.
- `client::Sent`: how a refused request was written (the encoding, the
  settings in effect for the call, the profile), in the field `sent` of
  `Error::Server` (its fourth field: a pattern names its fields with
  `..`). The hint of a refusal fits it: on a TTLV connection, or
  with masks already numbers, a refusal is not blamed on the names of JSON
  and XML. A refusal with *Unknown Enumeration* says to check the values
  given (a value KMIP does not define is sent as it is).
- The hint of a refusal that sounds like a server that does not read a form
  names the setting and the profiles.
- The hint of an attribute that cannot be read (`UnreadableAttributes`)
  and of an answer that is not KMIP name the profiles too: a known server's
  profile sets what it needs.
- Hints for what an independent evaluation against Cosmian KMS 5.30.0 met:
  a mask of one bit refused by name in JSON or XML (`Encrypt`) has the
  hint a mask of several bits has;
  *Permission Denied* names the object's state besides the client's
  identity (Cosmian denies a *Get* of a Deactivated key, and gives it with
  *Export*); *Wrong Key Lifecycle State* says what each state allows and
  names revoke and retire; Cosmian's refusal of a *Certify* subject names
  its *Certificate Attributes* structure, and the profile when the
  connection has none.
- `Error::DecodeText { encoding, error, answer }`: a response that arrived
  whole in JSON or XML and is not KMIP in that encoding (kind
  `InvalidResponse`), with the other responses that cannot be read; its
  text reads `the response is not valid KMIP JSON: ...`.
  `transport::Error::DecodeText` is the same failure, as a transport used
  on its own reports it; `From<transport::Error> for Error` makes the one
  of the other, so `?` on a transport's error gives it.
- `Error::Decode { error, answer }`: an answer that is not TTLV that can be
  read. Its hint says to check the port and the encoding: a trace has no
  message for bytes that are not one.
- The hint of `Error::DecodeText` says what to do: the profile of a server
  that writes names of its own (`ClientBuilder::profile`, naming the
  profiles the library has), and `Client::send_raw` on a connection in
  TTLV to see what the server answered, since a raw send in the same
  encoding cannot read it either. A trace has only the failure for a
  message that does not give a tree.
- `keep_unread_answer(bytes)` on `ClientBuilder`, `Call`, `Batch` and
  `CallOptions`, and `Settings::keep_unread_answer`: keeps the start of an
  answer that arrived whole and cannot be read (TTLV that is not valid,
  JSON or XML that is not KMIP) in the error, up to the limit and never
  more than 1 MiB (`UnreadAnswer::MAX`). Off by default; no profile sets
  it; it holds for the agreement on the version and the raw send too
  (decision 0024). The `answer` of `Error::Decode`, `Error::DecodeText`
  and `transport::Error::DecodeText` is an `Option<UnreadAnswer>`, `None`
  unless kept. A `transport::Error::DecodeText` of the library's
  transports carries the start of the answer (up to 1 MiB), which a client
  erases unless told to keep it; one of a listener or of `Client::serve`
  carries none. The hints of `Error::Decode` and `Error::DecodeText` name
  `.keep_unread_answer(bytes)` and `Error::unread_answer`, and say that the
  answer can hold secrets.
- `Error::unread_answer()` and `client::UnreadAnswer` (also
  `transport::UnreadAnswer`): `bytes()`, `length()`, `is_truncated()`,
  `encoding()` and `text()`, a `Secret<String>` with TTLV in hexadecimal
  and a last line `[truncated: n of m bytes kept]`. It can hold secrets:
  erased when dropped, never in the error's `Display` or `Debug`, its hint
  or a trace. `UnreadAnswer::new` is for a transport of a program's own.
- `transport::Error::Encoding` is a message that cannot be written in JSON
  or XML (XML cannot hold control characters), of kind `InvalidRequest`:
  nothing was sent. Its text reads `cannot write the message: ...`.
- The text of an OpenSSL error (a TLS handshake, a read or a write on a
  TLS connection, a certificate, key or PKCS#12 archive that cannot be
  used) is written as OpenSSL's `ERR_error_string` writes it, with the data
  it carries, and without the file and line of OpenSSL's source each error
  was raised at. A failed handshake reads `TLS handshake failed:
  error:0A000086:...:certificate verify failed: self-signed certificate in
  certificate chain`; the blocking and the asynchronous transports both add
  why the certificate was not accepted. The `io::Error` inside
  `transport::Error::Io` of a failed read or write on a TLS connection
  holds that text, not an `openssl::ssl::Error`.

**Secrets**

- Secrets erased from memory when dropped (`zeroize`).
- `Secret<T>` is read through `Deref` and has no `DerefMut`: a secret is
  changed by making a new one. Through `&mut`, a `Vec` inside could grow
  and leave a copy of the secret behind that nothing erases.
  `Secret::from([u8; N])` erases the array it is given after copying it
  (the caller's own copies are still theirs).
- The bodies of HTTP responses and requests, and JSON and XML documents
  read from a stream, are erased when dropped, also when reading fails or
  is cancelled; growing them leaves no copy behind.

**Reading what the network sends**

- JSON and XML: a `name` beside a `tag` (JSON) or an element name beside
  its `tag` attribute (XML) must agree with it. A known tag must carry its
  own name; a name KMIP or a vendor's table knows must belong to the tag; an
  unknown tag may carry any name, as the KMIP Profiles' own example of an
  extension does (`{"tag":"0x54FFFF","name":"SomeExtension"}`).
- Date-times in JSON and XML follow XSD 1.0 for years before 1: there is no
  year `0000` (it is refused), and `-0001` is the year before `0001`. Time
  zone offsets above `+14:00` or below `-14:00` are refused.
- JSON is read without serde_json's limit of 128 levels: the nesting is
  measured first, outside strings, against `Limits::max_depth`, and a
  document within it is read whole however deep (`max_depth` above 64
  works). `Limits::max_depth` documents that the decoders recurse, so the
  stack bounds what it may be set to.
- A JSON or XML message larger than `Limits::max_message_size` on a TLS
  stream is `transport::Error::Framing` (`DecodeErrorKind::TooLarge`), as a
  TTLV one is.
- `TTLV` encoding checks every length against `u32::MAX` and adds without
  overflow before reserving memory.
- HTTP responses: trailers count against the limits; each chunk must end
  with an empty line; `Content-Length` headers that disagree, and a
  `Content-Length` with a `Transfer-Encoding`, are refused (RFC 9112
  §6.3); interim answers (`1xx` but `101`) are skipped, up to 10. Requests
  write an IPv6 host between brackets and refuse a host with control
  characters or white space.
- XML on a stream: a CDATA section is read up to its `]]>`, and a
  `<!DOCTYPE ...>`, with an internal subset, is read whole, so the end of
  the document is found where it is (the decoder refuses a DOCTYPE).
  White space before a document (the line break after the previous one) is
  not part of it.

**Being a server: the listener**

- `Listener::close` and `Listener::is_closed`: closing interrupts an
  `accept` that waits, in any thread, within a few milliseconds, and it and
  every later `accept` fail with `transport::Error::ListenerClosed`
  (kind `ErrorKind::ListenerClosed`, number 13, nothing sent; hint "stop
  accepting"). The listener looks every 10 ms, with no `unsafe`.
- `ListenerConfig::accept_timeout` is 5 minutes by default
  (`listener::DEFAULT_ACCEPT_TIMEOUT`); `.accept_timeout(None)` waits for
  as long as it takes. A loop that serves treats
  `listener::is_accept_timeout(&error)` as "accept again" (its hint says
  so); the examples, the guide and the tests do.
- The listener reads the media type of a `Content-Type` without regard to
  case and parameters (`Application/JSON; charset=utf-8`), as HTTP says.
- `s2c::respond_with(handler, request, now, &Limits)` and
  `Responder::limits()` (default `Limits::default()`): `s2c::serve`, and so
  `Client::serve` and the connections of a `Listener`, read each request of
  the server within the limits the connection was made with.
- `s2c::Handler::on_message(version)`, with a default that does nothing:
  told the version of each request message before its requests are
  answered.

**Examples and tests**

- The examples take the server's profile from `KMIP_PROFILE` ("Cosmian
  KMS 5.30.0"); the quickstart connects with it, and the first pages of the
  guide show a known server's profile. `certificate.rs` sends Cosmian's
  subject structure when it names Cosmian KMS; `common::retire` and
  `key_lifecycle.rs` use `client.retire`.
- The example `profiles.rs`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and a call with a setting of its own.
- `kmipkit-test-server`, the fake server the tests of every language run
  against (test code, not part of the crate), carries out *Create*, *Get*,
  *Get Attributes*, *Destroy*, *Register*, *Locate*, *Activate*, *Revoke*,
  *Add*, *Set*, *Modify* and *Delete Attribute*, *Encrypt* and *Decrypt*:
  objects in memory with their attributes and state, and a XOR with the key
  for a cipher
  ([docs/testing.md](https://github.com/garaguv/KMIPKit/blob/rust-v0.1.0/docs/testing.md#the-fake-server)).
  *Get Attributes* and *Delete Attribute* find an attribute by a tag, or a
  *Vendor Attribute* by the vendor and name of an
  `AttributeReference::Vendor`.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/rust-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v1.1.0
[1.0.1]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v1.0.1
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v1.0.0
[0.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v0.4.0
[0.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v0.3.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-v0.1.0
