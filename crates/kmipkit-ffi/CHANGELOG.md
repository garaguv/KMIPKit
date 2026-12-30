# Changelog: the C library `kmipkit_c`

All notable changes to the C library `kmipkit_c`: the crate `kmipkit-ffi`, its headers and the prebuilt libraries of a release are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

The binary interface has a number of its own, `KMIP_ABI_VERSION`
(`kmip_abi_version()`), which changes only when a program built against an
older header can no longer use the library. Every entry that changes it
says so, and the heading of the release gives the new number.

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, for
  `kmip_profile_find` and `kmip_options`. They set nothing: those servers were measured and need nothing beyond KMIP,
  and a connection with one is the same as without it.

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

- `kmip_item_equal`: whether two items are the same, their tags, types and values and those of all
  that is inside. A *Big Integer* is its bytes.
- `kmip_batch_clear_settings` takes back how a batch is to be sent, for one that is sent again
  after an attempt that sent nothing: `kmip_batch_set_call` only adds.
- `kmip_client_copy_tls_details`: the version, the cipher suite and the group that TLS agreed on,
  the three of one connection, as `kmip_async_pool_copy_tls_details` gives those of a pool.
- `kmip_error_set_later_request`: for a function that sends several requests, says of the error of one that
  others were sent before it. `kmipkit_agility.h` uses it.
- `KMIP_PKCS_11_RETURN_CODE_*`: the return codes of PKCS#11
  (`KMIP_PKCS_11_RETURN_CODE_OK` is 0), for the return code of a *PKCS#11* answer.
- A function and a return code of PKCS#11 are read by their names too in JSON and XML
  (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them. They are still
  written as their number, in hexadecimal.
- `kmip_tape_attributes_to_create`, `kmip_tape_attributes_to_locate` and
  `kmip_tape_key_identifier`, with `KMIP_TAPE_FORMAT_*`: the attributes of the key of a
  tape, as the *Tape Library Client* profile of KMIP asks. The barcode goes in an
  *Alternative Name*, and the KAD of the tape, as a text, in the
  *Application Specific Information* by which the key is found
  ([docs/c/tape.md](../../docs/c/tape.md)).
- The profile probe: a server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).
- The file with what a vendor's product adds to KMIP has a format with a number, `format: 1`
  ([the format](../../vendors/README.md)), which `kmip_vendor_load_file` and `kmip_vendor_load_text` read. Only the
  name of the product is asked for beside the rows; `source` is `evidence`, `note` is `description`, and they and the
  versions are optional. A file of 1.5.0, without `format`, is still loaded.
- An enumeration of a vendor's own: its values, under the name of its tag, are read and written by name in
  JSON and XML, and `kmip_vendor_value` takes the tag of the vendor.
- `kmip_request_hook_answered` and `kmip_verdict_send`: a request hook that has to answer. A request it
  says nothing of is refused, and not sent
  ([docs/c/request-hook.md](../../docs/c/request-hook.md#the-rules-in-c)).
- `kmip_item_memory`: about how much memory an item takes, for a binding that tells its garbage
  collector ([docs/c/bindings.md](../../docs/c/bindings.md#memory-across-the-boundary)).
- `max_message_items` of `kmip_options`, of `kmip_transport` and of `kmip_listener_options`: the largest
  number of items a message may have, counting each structure and each field, in TTLV, JSON and XML. 0 is the
  default: 262,144, or one for each 64 bytes of `max_message_size` if that is more. `kmip_item_decode_within`
  reads an item with it. ([docs/c/options.md](../../docs/c/options.md#what-is-accepted))
- `server_names` of `kmip_listener_options`: the names of the servers that a listener accepts,
  host names or IP addresses. Without them every certificate of the authorities given is
  accepted
  ([docs/c/server-requests.md](../../docs/c/server-requests.md#what-the-listener-accepts)).
- `crl_file` and `crl_pem` of `kmip_listener_options`: the revocation lists that the certificate
  of whoever connects to a listener, and its chain, is looked for in. The file is read again for
  each connection, and while it cannot be used nobody is accepted.
- `max_handshakes` and `max_handshakes_per_address` of `kmip_listener_options`: how many servers
  may be between connecting to a listener and the end of their TLS handshake at once, 64 in all
  and 16 from one address unless told otherwise. A connection past either limit is closed, and
  the listener goes on.
- `confirms` of `kmip_handler`, and `kmip_refusal_accept`: what a function of the handler returns, 0
  or a reason, counts only if it said so. It is for a language whose runtime can end a function
  before its first line, and leave any number for it.
- The sealed key of a blind index can be of one column: `kmip_blind_index_new_key_for` makes it
  with the name of the column, and it opens for no other. One that opens for any, as every one of
  1.5, is still read by `kmip_blind_index_open`, which says so in the logs;
  `kmip_blind_index_bind_key` seals it again for its column, with the same fingerprints, and
  `kmip_blind_index_open_bound` takes no other
  ([docs/blind-index.md](../../docs/blind-index.md#of-one-column-or-of-any)).
- The connections of a client or a pool after the first offer the server the TLS session of an
  earlier one, and the handshake is shorter: for five minutes at most, only with the same settings, and
  never with `crl_file` or `crl_pem`. `kmip_options.disable_tls_session_reuse` makes a whole handshake for every
  connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `kmip_options.require_subject_alt_name`: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there is an
  error of `KMIP_STATUS_TLS` that says so. Without it, as before, the *Common Name* of such a certificate
  counts ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- `kmip_error_has_unread_answer` and `kmip_error_unread_encoding`: whether an answer arrived whole
  and could not be read, and the encoding it arrived in, kept or not.
- `kmip_client_relay` and `kmip_relay`: what the library of crypto-agility needs to use a client of this
  one. A program uses them by `kmip_agility_connecting_client`
  ([a client of the program](../../docs/c/agility.md#a-client-of-the-program)).
- The file of a vendor or of a server profile that a program loads serves crypto-agility too, in the
  connection of a store ([your own vendor](../../docs/vendors.md#defining-your-own-vendor)) and where a policy is
  compared with what a server says it is, whichever of the two is used first. The library of
  crypto-agility did not know what was loaded into the other. In C the program says it once,
  `kmip_loaded_also(kmip_agility_loaded)`; and `kmip_agility_vendor_load_file` and `_text` load a vendor
  into that library alone.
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
- `kmip_pool_close_and_wait`, `kmip_pool_is_closed`, `kmip_async_pool_close` and
  `kmip_async_pool_is_closed`: a pool is closed waiting for the calls under way or
  without waiting, and says whether it was closed ([pools](../../docs/c/pools.md)).
- `kmip_async_pool_open` and `kmip_async_opening_cancel`: another thread can end the
  opening of an asynchronous pool ([pools](../../docs/c/pools.md)).
- The options of the connection of a probe may ask for a connection for each request,
  for a server that closes it after its answer ([probe](../../docs/probe.md)).
- `respond` takes the largest number of items that the request may have, as a
  listener does. In C it is `kmip_respond_within`.
- The socket of a connection that came in to a listener, before its TLS handshake, for
  an option that the listener has no setting for
  ([what each language has](../../docs/languages.md#notes)).
- The trace says of a cancelled call whether it is certain that nothing of it was sent
  ([diagnostics](../../docs/diagnostics.md)).
- `kmip_reply_fail_with` and `kmip_async_reply_fail_with`: why a transport of the
  program has no answer, with the kind of error the call fails with
  ([custom transports](../../docs/c/connecting.md#custom-transports)).
- An asynchronous transport of the program can say how long an exchange may take
  when its call does not. It was always 120 seconds, which is still the default
  ([time limits](../../docs/configuration.md#timeouts)).
- Revocation lists from several files, each read again for each connection: `crl_files`, in the form of each
  language, beside `crl_file`, in the options of a client, of a pool and of a listener. Rust had it
  ([revoked certificates](../../docs/tls-recipes.md#revoked-certificates)).
- A link of KMIP 3.0 to the *Name* of an object: it is made from an identifier of any kind, and read with
  its kind. Before, one to a name was read as if it were to an identifier
  ([what each language has](../../docs/languages.md)).

### Changed

- Breaking: the probe refuses fields for the header (`header_fields`, in the form of each language)
  in its connection, as it does every other setting that is not for it. They were ignored.
- Breaking: a message with more than 262,144 items is refused, unless `max_message_size`
  was raised (one more for each 64 bytes) or the program sets the new limit.
  `KMIP_TTLV_PROBLEM_TOO_MANY_ITEMS` reports it for TTLV.
- Breaking: `kmip_item_describe`, a trace and a preview hide a text or a number whose
  meaning KMIP does not define, as `(hidden)`: the value of a vendor's attribute, and
  what is under a tag that is not KMIP's. The message as it arrived has them
  ([docs/diagnostics.md](../../docs/diagnostics.md#what-a-trace-never-shows)).
- Breaking: an XML message is refused if an element has more than four attributes, those
  KMIP writes, or is in more than 32 declarations of namespaces, its own and those of
  the elements around it.
- Breaking: a target of `kmip_envelope_rewrap_file` that is a link to another file than the source
  is an error: give that file. In place, the path is followed once: the file that is read is the
  one that is replaced, whatever the path leads to by then. On Unix, if another file has taken its
  place when it ends, that file is left as it is and the call fails
  ([Files](../../docs/envelope.md#files)).
- Breaking: `kmip_envelope_open_file`, `kmip_envelope_rewrap_file`, `kmip_envelope_rewrap_files`
  and `kmip_envelope_info_file` take regular files. A pipe or a device is an error
  (`KMIP_STATUS_CONFIGURATION`), and is not waited for: `kmip_envelope_open_stream` opens what one
  gives.
- Breaking: the journal of a transfer is not read if somebody else may have written it:
  `KMIP_STATUS_CONFIGURATION` for a link and, on Unix, for a file of another user or that others
  can write ([Stopping and going on](../../docs/transfer.md#stopping-and-going-on)).
- Breaking: a transfer without its journal says that an object `differs`, and not that it is
  `already_there`, when it knows it only by its *Alternative Name* and neither the *Digest* nor
  its use (`check_use`) shows that it is the same key.
- Breaking: a file or a text of authorities with a revocation list in it is refused, for a
  client and for a listener, with a configuration error that says where the list goes
  (`crl_file` or `crl_pem`). A revocation list is read only where
  it is given as one.
- Breaking: the whole TLS handshake with a listener has 30 seconds at most unless `handshake_timeout_ms`
  says otherwise. It was the `timeout` of the listener, also when that is longer, or none.
- Breaking: bytes with a length and a null pointer are refused with `KMIP_STATUS_INVALID_ARGUMENT`,
  as a list was already: a certificate, a revocation list, a key or a field of a request that the
  program meant to give was left out without a word. Of bytes that are not given, the length is 0.
- Breaking: a message that the program encoded itself is refused, and not sent, if the call has an option for an
  answer that the library reads: `Match`, which compares its identifier, or `Keep`, which keeps the attributes that
  cannot be read. They were ignored. `Off` and `Fail` are taken, since that is what happens anyway.
- A file of a vendor that is refused says all that is wrong, and not only the first thing, each with its
  line, what it must be and an example.
- The documentation of the tags and values of a vendor says their type, their versions and what they are, as
  that of its attributes did.
- The text of an item or a message for a person is cut at 1 MiB, and its last line says
  how many items are not shown whole.
- `kmip_client_serve`, `kmip_connection_serve` and `kmip_respond` answer a server with
  at most the bytes its *Maximum Response Size* says, and at most those of a message
  they would read (never fewer than 64 KiB). The first request whose answer does not fit
  is refused with *Response Too Large*, and those after it are neither performed nor
  answered.
- `kmip_listener_accept` makes the handshakes of several servers beside each other: one that
  connects and says nothing does not hold up the others. Closing the listener closes the
  ones under way instead of finishing one of them.
- `kmip_listener_free` does not wait for a handshake that `kmip_listener_accept` was making.
- The adapter for OpenTelemetry measures a *Result Reason* that KMIP does not name as `_OTHER`, since
  the server chooses its number: a backend keeps a series for each value. The span still has the
  number ([docs/telemetry.md](../../docs/telemetry.md#names)).
- `kmip_string_free` erases the text before it frees it, and no other copy of it is made: that of
  `kmip_item_copy_text` may be a password ([docs/c/memory.md](../../docs/c/memory.md#buffers-and-text)).
- The name of a value of *PKCS#11 Function* and of *PKCS#11 Return Code*, asked for by its tag, is that of
  PKCS#11 (`"C_Initialize"`, `"OK"`), and its number is found from it; until now they had none. A message
  has their number as before ([the values of PKCS#11](../../docs/codegen.md#the-values-of-pkcs11)).
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- `kmip_error_nothing_was_sent` is false for a `KMIP_STATUS_CONFIGURATION` of a signing key, an envelope, a
  wrapping for a cloud or a transfer: it may come after the server was asked, as when a signature cannot be
  checked here. It was true. An error that comes before any request does not say it either.
- `kmip_error_unread_answer_text` does not end at a zero byte of the answer, which is
  written U+FFFD.
- In a JSON message, an object is never read as a number: one was, if its member had the name that the
  parser of JSON gives to numbers of its own.
- The documentation of `kmip_attributes_get_vendor_attribute` says what it does: it gives the value of the first
  attribute with that name that has one, and not that of the first.
- An item that refused what was added to it can never be written as part of a message: the
  encoders refuse its mark too, which the functions that take an item already did.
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
  is that of the attempt that may have reached the server: `kmip_error_nothing_was_sent` is false
  for it.
- `kmip_listener_accept` passes over a connection that its other end gave up before it was
  accepted, which some systems report as an error, and while the system has no descriptor for
  another connection it waits and writes a line in the log.
- The error of an HTTP message that cannot be read says how long the wrong line is, and quotes
  it only if it has at most 24 characters: it can be a piece of a message.
- Checking whether an open connection can be used again takes a second at most, whatever
  the server sends.
- The message of an error about an answer for another object has the first 128
  characters of each identifier and, if it has more, how many. `requested_identifier`
  and `answered_identifier` of `kmip_error_values` are
  whole, as before ([docs/c/errors.md](../../docs/c/errors.md)).
- `kmip_client_remove_credential` and `kmip_async_pool_remove_credential` remove a credential of
  `kmip_options` whatever the version of KMIP that was agreed on, also a *Password* credential with a
  salted password.
- `kmip_item_at` and `kmip_item_at_mut` find an item by its place at once, however many there are.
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
- `kmip_error_nothing_was_sent` is false for a request that is refused before it
  is sent if the call had sent others: `kmip_retire`, `kmip_envelope_rewrap` or `kmip_transfer`, stopped by the request hook
  at its second request; and also for wrapping a key for a cloud (BYOK), sealing a file that grew
  meanwhile, and agreeing on a version of KMIP. It was true.
- A program may unload the library (`dlclose`) while a thread that called it is alive: the library stays in
  memory once it was used. With OpenSSL inside, the program ended when that thread did.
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

- The OpenSSL inside the archives for macOS and Windows is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- The archives for macOS and Windows have the licence of the OpenSSL inside,
  `LICENSE-OpenSSL.txt`. Those of the versions before, from 0.1.0 on, did not.
- A listener lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at.

## [1.5.0] - 2026-12-27

### Added

- *Message Extensions*: `message_extensions` of `kmip_call`
  send them with a request, `kmip_batch_set_message_extensions` with one request of a batch, and
  `message_extensions` of the response has those of the answer that are not critical
  ([docs/c/vendors.md](../../docs/c/vendors.md#message-extensions)).
- `kmip_vendor_load_file` and `kmip_vendor_load_text`: a product the
  library does not have is described in a `vendor.yaml`, read when the program
  runs. Its names are then known in JSON and XML, in the text for a person and
  in the check of the product's version
  ([docs/c/vendors.md](../../docs/c/vendors.md#defining-your-own-vendor)).
- The bits a vendor adds to a mask have names, as its tags and the values it adds
  to an enumeration have ([docs/vendors.md](../../docs/vendors.md)).
- A vendor attribute by its name, the pair of its vendor and its name: `kmip_item_vendor_attribute`
  and `kmip_attributes_add_vendor_attribute` set one,
  `kmip_item_vendor_attribute_reference` serves to
  ask for it and delete it, and
  `kmip_attributes_get_vendor_attribute` reads its value. They are functions of the header
  ([docs/c/vendors.md](../../docs/c/vendors.md#vendor-attributes-by-vendor-and-name)).
- The names of the vendor attributes of Cosmian KMS, each with its vendor:
  `KMIP_COSMIAN_ATTRIBUTE_REQUESTED_VALIDITY_DAYS` and `KMIP_COSMIAN_VENDOR_IDENTIFICATION`.
- `ca_files`, in `kmip_options` and in `kmip_listener_options`: more files of authorities, beside
  `ca_file` ([settings](../../docs/c/options.md#server-address-and-client-identity)).
- `kmip_batch_set_call` takes `values_as_given`, for the requests added after. It was
  refused before.
- `kmip_options.version`: the version of KMIP to speak, without asking the server.
  `versions` does nothing then. A program built with an older header does not have the
  field, and goes on as before but for a list of one version.
- `kmip_reply_fail_unsent` and `kmip_async_reply_fail_unsent`: a transport of the
  program says that nothing was sent and that its connection is good. The call fails
  with `KMIP_STATUS_CONFIGURATION` and the transport stays.
- `tls_details` in `kmip_transport` and `kmip_async_transport`, with
  `kmip_tls_details_set`: what TLS agreed on, asked each time. `limit_next_exchange` in
  `kmip_async_transport`: told the limit of a call. `max_message_size` and `max_depth`
  in `kmip_transport`: the limits of what `receive` gives.
- `kmip_connection_receive` and `kmip_connection_reply`: answering the requests of a
  server one by one. `kmip_respond_with`: the time of the response and the limits of the
  request.
- `on_message_extensions` in `kmip_handler`: the *Message Extensions* of a request, all
  at once.
- `kmip_error_closed_here`: whether the connection of a listener ended because the
  program closed it.
- `KMIP_NO_WAIT` in `accept_timeout_ms`: `kmip_listener_accept` does not wait.
- The probe takes `max_message_size` and `max_depth` of its `connection`.
- `kmip_otel_new_with` in `kmipkit_otel.h`: the providers of OpenTelemetry of the
  program.
- `kmip_connection_encoding`: the encoding of the last request of a connection, which
  over HTTPS each request chooses.
- `kmip_incoming_read_exactly`: reads what comes before the TLS handshake of a server that
  connected, the header of a balancer that says who it is, within the time of the handshake
  ([docs/c/server-requests.md](../../docs/c/server-requests.md#behind-a-balancer)).
- `hand_over_unreadable` in `kmip_listener_options`: the program is told of a request
  over HTTPS whose JSON or XML cannot be read, and answers it with
  `kmip_connection_reply`.
- `crl_pem`: the revocation lists in memory, beside `crl_file`, which takes them from a file. A
  text or a file with no list, or with something in PEM that is not one, is refused.
- `kmip_options_check_tls`: checks the settings of TLS without connecting. It reads the files and
  gives everything to OpenSSL, as connecting does, sends nothing and keeps nothing.
- `setting` of `kmip_error_values` says which setting of TLS cannot be used, when checking and when
  connecting, by a word that is the same in every language, as `key_passphrase`.
- The probe takes several credentials, as a client does: it refused more than one.
- `kmip_async_pool_get`, `kmip_async_client_pool` and `kmip_async_client_free`: one
  connection of an asynchronous pool, for several requests that go over the same one. Its
  pool, of that connection alone, goes in every function that takes one
  ([docs/c/pools.md](../../docs/c/pools.md#keeping-one-connection)).
- `kmip_client_exchange` and `kmip_async_exchange`: send a message that the program
  encoded itself, in TTLV, through the connection of the library, and give the answer as
  it is. The credentials of the client are not added
  ([docs/c/messages.md](../../docs/c/messages.md#a-message-already-encoded)).
- `kmip_send_operation`, `kmip_async_send_operation` and `kmip_batch_add_operation` take
  the number of an operation of KMIP too, for a payload the program writes itself
  ([docs/c/messages.md](../../docs/c/messages.md#a-payload-you-write-yourself)). It was
  refused before.
- `kmip_pool_close` closes a pool and the clients it lent, each after the call it is in: `kmip_pool_get`
  and every later call of theirs fail with `KMIP_STATUS_CONFIGURATION`, and nothing is sent. Each
  client is still freed with `kmip_client_free`, and the pool with `kmip_pool_free`.
- `kmip_copy_fips_state()`: whether OpenSSL's FIPS module is in use by the library, whether
  `fips=yes` is asked for by default, and the name and version that the provider gives itself
  ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `kmip_envelope_set_suite`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).
- `kmip_options.signature_algorithms`: the signature algorithms of the TLS handshake, of the server and of the
  client, by OpenSSL's names. The default is OpenSSL's list, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#the-signature)).
- `kmip_options.crl_file`: a file with revocation lists (CRL). A server whose certificate, or one of its
  chain, was revoked or cannot be checked does not connect. By default nothing is checked, as before
  ([docs/tls-recipes.md](../../docs/tls-recipes.md#revoked-certificates)).
- `kmip_pool_send_with`: one request without taking a client of the pool. The pool takes
  one for it and has it back at the end.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: a batch of an asynchronous pool is sent only through that pool, or a client taken
  from it: through another it fails with `KMIP_STATUS_INVALID_ARGUMENT`, and nothing is sent.
  Another pool of the same version took it, and its server may be another. Make the batch
  with the pool that sends it.
- Breaking: `https_port` of `kmip_probe_options` is 5696 if it is not said. It was 9998: give
  9998 for Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: the ABI is 2 (`KMIP_ABI_VERSION`): the installed library is
  `libkmipkit_c.so.2` (macOS `libkmipkit_c.2.dylib`), and a program built with an
  earlier header does not start with it. Compile it again with the headers of this
  version.
- Breaking: a batch is sent once. After it was sent, adding to it, changing it and
  sending it again are `KMIP_STATUS_INVALID_REQUEST`: make another with
  `kmip_batch_new`, and set its options again. It was left empty, to be filled again. If
  the error says that nothing was sent (`kmip_error_nothing_was_sent`), the batch keeps
  its requests and can be sent again: do not add them again.
- Breaking: a request that the KMIP version of the connection does not have, or that
  cannot be written, is refused by `kmip_batch_add` and `kmip_batch_add_operation`, and
  the batch keeps the others. It was refused by `kmip_batch_send`, and the others were
  lost. Look at the answer of adding it.
- Breaking: a receipt says which batch it is of, and any other batch and its results
  refuse it with `KMIP_STATUS_INVALID_ARGUMENT`. It was the place of the request (0, 1,
  2...), and gave the result in the same place of another batch. Keep what
  `kmip_batch_add` wrote, and do not count.
- Breaking: a list of one version in `kmip_options.versions` asks the server whether it
  has it, as a longer one does. To speak a version without asking, set the new
  `kmip_options.version` and leave `versions` empty.
- Breaking: `kmip_pool_free` and `kmip_async_pool_free` close the clients the pool lent:
  from then on their calls fail with `KMIP_STATUS_CONFIGURATION`, and nothing is sent.
  Those of an asynchronous pool went on working: free the pool when you have finished
  with them. A client may be freed before or after its pool.
- Breaking: a `kmip_retry` of no `attempts` with another field given is refused when
  connecting (`KMIP_STATUS_INVALID_ARGUMENT`): it was no retry, with a warning in the
  logs. Leave the others at 0 for no retry.
- Breaking: `kmip_<operation>_from_poll` takes the KMIP version of the connection after
  the answer (`kmip_create_from_poll(&polled, kmip_client_version(client), &created,
  &error)`), and reads the answer in that version and in no other. `kmip_from_poll`
  takes the version too, before the answer.
- Breaking: a call that is given a list of attributes, or a structure, that refused
  something fails with `KMIP_STATUS_INVALID_ARGUMENT`, and says what was refused and
  why: it was sent without it. A program that goes on after a `kmip_attributes_add_*`
  or `kmip_item_add` that returned `false` makes another list or structure.
- Breaking: `https_path` turns HTTPS on by itself, as in Rust, in a client and in a listener.
  A path without `https` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- `kmipkit.h` and the guide say that the function a stream is written with takes the whole
  piece or fails: it has no way of saying that it took a part
  ([docs/c/envelope.md](../../docs/c/envelope.md)). Nothing else changed in it.
- Breaking: a function that reads an attribute as a structure (`kmip_attributes_get_*`
  with `found`) refuses a null `found` with `KMIP_STATUS_INVALID_ARGUMENT`. It wrote
  through the null pointer. Give a place for it.
- Breaking, in `kmipkit_otel.h`: a pool observed twice is reported once, under its last
  name. For two names, use two pools. One that was closed (`kmip_pool_close`) is reported
  until its observation is freed. The meter
  and the tracer have the version of the library.
- Breaking: `on_message_extension` of `kmip_handler`, called for each *Message Extension*
  by itself, is no more. Set `on_message_extensions`, called once with all those of a
  request, and add the answers to its last structure with `kmip_item_add`.
- Breaking: `kmip_retire`, `kmip_async_retire`, `kmip_envelope_new`, `kmip_envelope_accept`,
  `kmip_envelope_rewrap`, `kmip_envelope_rewrap_file`, `kmip_jws_key_read`,
  `kmip_jws_key_sign`, `kmip_signing_key_read` and `kmip_byok_wrap` take each identifier as
  a `const kmip_id *`, as every request does, and not as a text: a server of KMIP 3.0 may
  name its objects by a *Reference* and take nothing else back. Give the one of the
  response, `&created.unique_identifier`; for a text, write `&(kmip_id){.text = id}`.
  Before GCC 14, and in other compilers, to give a text there is only a warning, and the
  program reads memory that is not of it: build once with
  `-Werror=incompatible-pointer-types` (MSVC: `/we4133`).
- Breaking: `kmip_envelope_key` and `kmip_signing_key_private_key` give a `const kmip_id *`:
  its text is `->text`. To give one to the `%s` of a `printf` compiles, with a warning
  (`-Wformat`), and does not print the text.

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
- In JSON and XML, `KMIP_TEXT_READING_LENIENT`, the default, also reads the name of a tag that differs from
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
- Streams sealed at the same moment could pass the limit of `kmip_envelope_set_reuse_data_key_bytes`
  together. Nothing shares the data key of a stream until it ends now: of several at once, each asks
  the KMS for its own (one *Encrypt*).
- Opening an envelope with an OpenSSL that cannot decrypt (one configured without AES-256-GCM, for
  example) is an error of kind `KMIP_STATUS_CONFIGURATION`. It was `KMIP_STATUS_INTEGRITY`, as if
  the data had been changed.
- What was decrypted of a segment whose tag is wrong is erased from memory. It was only freed; it
  was never handed out.
- When `kmip_envelope_seal_file`, `_open_file` or `_rewrap_file` replaced the target and only
  writing the rename to the disk fails (Unix), the error says that the target was replaced. It said
  that it cannot be written. A `kmip_rewrap_report` can have one.

## [1.4.0] - 2026-12-27

### Added

- `kmip_create_from_poll` and its like for each operation: the answer of *Poll*,
  read as the response structure of the operation polled. They call
  `kmip_from_poll`, by number
  ([docs/c/operations/poll.md](../../docs/c/operations/poll.md#basic-example)).
- `kmip_send_operation`, `kmip_async_send_operation` and
  `kmip_batch_add_operation`: an operation of a vendor (`0x80000000` to
  `0x8FFFFFFF`) by its number and the fields of its payload
  ([vendors](../../docs/c/vendors.md#operations-of-a-vendor)).
  `kmip_batch_get_payload` gives the payload of any request of a batch as the
  server sent it.
- `kmip_header_fields`, in `kmip_options` and in `kmip_call`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/c/options.md#the-fields-of-the-request-header)).
- `kmip_batch_set_any_order`: lets the server perform the requests of a batch
  in any order (KMIP 2.0 and 2.1).
- `kmip_batch_set_extensions`: fields of a vendor for one request of a batch, as
  `kmip_call.extensions` gives them to one sent alone.
- A `kmip_retry` whose `attempts` is 0, and which gives another field, writes a
  warning in the logs: the other fields do nothing.
- A function for each of the 122 attributes of KMIP, to add it to a list
  (`kmip_attributes_add_activation_date`...) and to read it
  (`kmip_attributes_get_activation_date`, `kmip_attributes_copy_comment`...), over those
  that take a tag. They are in the headers alone
  ([docs/c/messages.md](../../docs/c/messages.md#every-attribute-by-its-name)).
- `credentials` of `kmip_options`: credentials of any type (device, attestation, one-time
  password, ticket...) sent by every connection made with the options, those of a pool,
  synchronous or asynchronous, included. A probe takes one, of any type
  ([docs/c/connecting.md](../../docs/c/connecting.md#user-names-passwords-and-other-credentials)).
- `kmip_async_pool_copy_tls_details`: what TLS agreed on (version, cipher suite, key
  exchange group) for the connections of an asynchronous pool.
- `kmip_vendor_tag_count`, `kmip_vendor_tag_at`, `kmip_vendor_value_count` and
  `kmip_vendor_value_at`: every tag and enumeration value that a vendor's
  product adds to KMIP, each a `kmip_vendor_entry`.
- `kmip_error_get_values`: what an error knows as values (a
  `kmip_error_values`): the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- A structure of C for every structure of KMIP the Rust library has as a type
  (`kmip_usage_limits`, `kmip_key_wrapping_specification`, `kmip_split_key`,
  `kmip_key_block` with a wrapped or a transparent key, the credentials...), each with
  `_to_item`, `_from_item` and `_free`
  ([docs/c/messages.md](../../docs/c/messages.md#every-structure-as-a-structure-of-c));
  `kmip_type_to_item`, `kmip_type_from_item` and `kmip_type_free`, by number.
  `kmip_cryptographic_parameters` has an `owner` at its end.
- A request accepts an item in the form an earlier version of KMIP writes, and
  sends it in the form of its connection's version.
- `kmip_listener_incoming`, `kmip_incoming_peer`, `kmip_incoming_handshake` and
  `kmip_incoming_free`: accepting a connection apart from its TLS handshake, so that a slow
  server holds no other; and `kmip_listener_address`, the whole address a listener is at
  ([docs/c/server-requests.md](../../docs/c/server-requests.md)).
- `kmip_signing_key_decrypt`: what an RSA key of the KMS decrypts, with OAEP
  ([docs/platform-keys.md](../../docs/platform-keys.md#decrypting)).
- `kmip_item_decode_with`: an item read from TTLV, JSON or XML within limits of the
  program's own, the most bytes and the deepest nesting; and
  `kmip_item_describe_naming`, the text of an item with what is a vendor's by its name
  ([docs/c/messages.md](../../docs/c/messages.md)).
- `kmip_listener_is_closed`, whether a listener was closed, and
  `kmip_listener_options_verifies_clients`, whether its options ask whoever connects for
  a certificate ([docs/c/server-requests.md](../../docs/c/server-requests.md)).
- `kmip_async_pool_cancel`: cancels the requests in flight of an asynchronous pool that were
  given with a `user`. Their completion functions are called with the new status
  `KMIP_STATUS_CANCELLED`, which no time that ran out has. The trace is
  told before of one that was under way, with a `KMIP_EVENT_CALL` of that `error_kind`; one
  that still waited for a connection had made no call, and tells none.
- A transport of the program (`kmip_transport`) may carry JSON or XML (`encoding`),
  say its TLS details (`tls_version`, `tls_cipher_suite`, `tls_group`), limit one exchange
  (`limit_next_exchange`) and receive the requests of the server for `kmip_client_serve`
  (`receive`, `reply`). `kmip_async_transport` has the encoding and the TLS details too.
- `kmip_message_length`: the size of the TTLV message that starts with a header, for a
  transport of the program that reads from a stream.
- `on_message_extension` of `kmip_handler`: the program reads the *Message Extensions* a server
  puts in its requests, and may answer them.
- `call_user`, a new last field of `kmip_event`: the `user` given with the completion
  function of the request of an asynchronous pool the event is of; null in the events of a
  client. With it a trace function knows which request each event belongs to, and so
  where the request was made ([docs/c/telemetry.md](../../docs/c/telemetry.md)).
- `kmipkit_otel.h`, beside `kmipkit.h`: an optional adapter that makes metrics and spans of
  every call through opentelemetry-cpp, for a program in C. The library does not depend on it
  ([docs/c/telemetry.md](../../docs/c/telemetry.md#opentelemetry)).
- The limits of an envelope as constants (`KMIP_ENVELOPE_SEGMENT_SIZE`,
  `KMIP_ENVELOPE_MAX_REUSE_BYTES` and four more), and `kmip_envelope_key`, the
  identifier of the KMS key it seals with.
- `kmip_item_text_of`: an item whose text is given with its length, so that one with a zero byte,
  which was read, can be written again.
- `missing` and `unexpected` in `kmip_error_values`: whether the item `tag` is what the structure
  `parent_tag` lacks, or what does not belong in it.
- `kmip_pool_request_validate` and `kmip_pool_request_preview`: `kmip_request_validate` and
  `kmip_request_preview` with a pool, without a connection of it
  ([docs/c/pools.md](../../docs/c/pools.md)).

### Changed

- A list of the caller that counts items and has a null `items` is refused with
  `KMIP_STATUS_INVALID_ARGUMENT`: `versions`, `vendors` and `credentials` of
  `kmip_options`, `also` of a `kmip_retry`, `extensions` of a `kmip_call`, `vendors` of a
  `kmip_naming`, `transports` of the probe and the lists of a request. It was read as
  an empty list, so what the program meant to give was left out without a word: a
  connection pinned to no version, a request without its credentials. A null `items`
  with a count of 0 is still an empty list.

### Fixed

- The *Mask Generator* of an answer in JSON or XML is read when it says `MFG1`, the
  misspelt name of the specification's own table, and not only `MGF1`. The whole answer
  was refused before.
- An item nested deeper than 128 levels, the most an item is read with, is refused when
  it is added (`kmip_item_add` and `kmip_attributes_add_*` give `false`) and by every
  function that reads, copies, searches or describes one, and any item is freed: enough
  levels used up the stack, and the program ended. A request with an item that takes it
  over 64 levels fails before it is sent, as before.
- A *Rotate Name* given as an item is sent in the form of the connection's version,
  whichever form it was written in (the text of KMIP 3.0 or the structure of KMIP 2.1),
  as a *Name* is: it was refused when the two differed.
- What `kmip_attributes_add_*` and `kmip_item_add` do not add (a text that is not UTF-8,
  a tag that is not one, a null item) is said in the logs, as a warning, with why. They
  give `false`, as before, and the request goes without it
  ([docs/c/messages.md](../../docs/c/messages.md#attributes)).
- A request message whose *Credential* is of a type for which KMIP gives no structure
  (any but Username and Password, Device, Attestation, One Time Password, Hashed
  Password and Ticket) is read whatever its *Credential Value* is, and the value is kept
  as it came: one that was not a structure was refused, and the whole message with it.
- The answer that a transport of the program gives with `kmip_reply_set` or
  `kmip_async_reply_set` is refused by its size (over 16 MiB) before it is copied, not
  after; and `kmip_async_reply_set` copies nothing for a call that is over.
- `kmip_listener_accept` does not fail with `KMIP_STATUS_CONNECTION` when the system
  refuses to set the timeouts of a connection whose other end is already gone (macOS
  does): the handshake of that connection fails, `KMIP_STATUS_TLS`, as on the other
  systems.
- `kmip_client_set_trace` and `kmip_async_pool_set_trace` with no function remove the
  trace: they left an empty one, for which the text of every exchange was still made.
- `kmip_client_copy_tls_detail`, with `KMIP_CONNECTION_PER_REQUEST`, gives what TLS
  agreed on for the last connection, closed after its request: it gave null, because no
  connection is open between requests.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- Moving keys between servers refuses a wrapping key whose *State* cannot be read: it was
  taken for an *Active* one.
- The hint of a refused connection says that HTTPS may be on another port, not that it
  usually is: KMIP asks for 5696 for both.
- When OpenSSL cannot check here a signature that the server made, the error says so
  (`KMIP_STATUS_CONFIGURATION`), and not that the server's signature is wrong. The signature is not
  given, as before.
- An ECDSA signature is checked by the provider of OpenSSL in use, as the others are: with
  its FIPS provider on, the check went round it. What it answers is the same.
- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md).
- A header whose KMS key identifier has a zero byte is not sealed data
  (`KMIP_STATUS_INTEGRITY`), and no envelope seals with such a key: C text cannot hold
  it, so what named the key was another text there.
- `kmip_envelope_rewrap_files`: a path given twice is done, and counted, once. It was in
  two counts of the report, or its failure was in its list twice.
- The header says that a batch that was sent is empty and keeps its options for the next one.
- Over HTTPS, a head that two readers could understand in two ways is refused (RFC 9112): a
  header with a space or a tab before its colon (`Content-Length : 5`), which was not taken
  for that header, or with no name, a line that goes on with the one before, a carriage
  return within a line, and a `Transfer-Encoding` in HTTP/1.0. It is so in what a client
  reads and in the requests a listener reads.
- The depth and the number of attributes of an XML are looked at before it is parsed.

## [1.3.0] - 2026-12-24

### Changed

A program that changes nothing sees this:

- With `kmip_envelope_set_reuse_data_key`, a data key seals 1 GiB of data at most
  (`kmip_envelope_set_reuse_data_key_bytes` changes it): at most one more
  *Encrypt* for each GiB. And more than 2^32 messages count as 2^32.

### Added

- `kmip_transfer`, `kmip_transfer_options`, `kmip_transferred_object`, `kmip_transfer_report`
  and its functions `kmip_transfer_report_*`: moves the keys and other objects of a
  KMIP server to another, wrapped on the way, with a rehearsal, a run that can be
  stopped, a report and the table of old and new identifiers
  ([docs/c/transfer.md](../../docs/c/transfer.md)). Of the real servers, it has run on Cosmian KMS and Utimaco ESKM.
- `kmip_byok_wrap` and `KMIP_CLOUD_AWS`, `KMIP_CLOUD_AZURE`, `KMIP_CLOUD_GOOGLE`:
  takes a key of the KMS to a cloud, wrapped by the KMS in the file that the cloud
  imports ([docs/c/byok.md](../../docs/c/byok.md)).
- `kmip_signing_key_read`, `kmip_signing_key_private_key`,
  `kmip_signing_key_public_key`, `kmip_signing_key_sign` and
  `kmip_signing_key_free`: a private key that stays in the KMS, for the TLS
  libraries that sign with a callback
  ([docs/c/platform-keys.md](../../docs/c/platform-keys.md)).
- `kmip_jws_key_read`, `kmip_jws_key_algorithm`, `kmip_jws_key_kid`,
  `kmip_jws_key_jwk`, `kmip_jws_key_sign`, `kmip_jws_key_free` and
  `kmip_jws_jwk_set`: signing JSON Web Tokens with a private key that never
  leaves the KMS, and publishing its public key as a JWK Set
  ([docs/c/jwt.md](../../docs/c/jwt.md)).
- `kmip_blind_index_new_key`, `kmip_blind_index_open`,
  `kmip_blind_index_fingerprint` and `kmip_blind_index_free`: finding a row by
  the exact value of an encrypted column, through a second column with a keyed
  fingerprint of the value. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- `kmip_envelope_set_reuse_data_key_bytes`: how many bytes of data a data key reused by
  `kmip_envelope_set_reuse_data_key` seals, 1 GiB unless told otherwise. No setting makes a data key seal more than 2^32 messages or be shared
  for more than 1 TiB.
- `kmip_envelope_clear_data_keys`: erases the data keys kept by `kmip_envelope_set_reuse_data_key`
  and `kmip_envelope_set_cache_data_keys`, so that a KMS key revoked stops working at
  once instead of when their time passes. A process made with `fork` starts
  with none ([docs/c/envelope.md](../../docs/c/envelope.md)).

### Fixed

- `kmip_connection_peer` and `kmip_connection_peer_certificate` may be called while
  `kmip_connection_serve` runs, by any thread and by the handler. Before, that was
  undefined behaviour.
- The hint of `KMIP_STATUS_INTEGRITY` names `kmip_envelope_accept`, and not the
  method of Rust.
- With `KMIPKIT_LOG`, a line is written without a lock. A process made with `fork`
  while another thread wrote one waited for ever at its own first line.
- On Windows, sealing, opening or rewrapping a file does not fail at once if
  another program (a reader, a backup, an antivirus) has the file it replaces
  open: the replacing is tried for a second. After that it fails and leaves
  the file as it was.

## [1.2.0] - 2026-12-23

### Changed

A program that changes nothing sees this:

- A message on a connection of a listener that takes longer than 120 s from its
  first byte to its last ends the connection, or longer than the listener's
  `timeout_ms` if that is more; with a negative `timeout_ms` or
  `message_timeout_ms` there is no such limit, as before.
- A structure of options or of a request larger than this library's (from a
  program built with a newer header) is refused with
  `KMIP_STATUS_INVALID_ARGUMENT` if it sets a field this library does not know:
  it was ignored without a word. One that leaves it at zero works as before.
- The room for a message grows as its bytes arrive, up to the largest accepted:
  its header alone reserved the whole of it.
- A trace that prints every event prints one more line per call, the new
  `KMIP_EVENT_CALL`.

### Added

- Metrics and traces: the trace is told `KMIP_EVENT_CALL` once per call
  when it ends, and `KMIP_EVENT_POOL_WAITED` when a call waited for a
  connection of a pool; `kmip_event` gets `operation`, `duration_us`,
  `error_kind` and `result_reason` at its end. `kmip_pool_in_use` and
  `kmip_async_pool_in_use` ([docs/c/telemetry.md](../../docs/c/telemetry.md)).
- `kmip_envelope_rewrap_files`: moves sealed files to the envelope's KMS key
  in place; its report, `kmip_rewrap_report`, says how many were rewrapped or
  already done, and each file that failed with its error. A stopped run goes
  on when it is run again.
- `kmip_listener_options.cipher_list`, `cipher_suites` and
  `minimum_tls_version` (at the end of the structure): the cipher suites
  of TLS 1.2 and of TLS 1.3 a listener accepts and the oldest TLS it
  accepts, as `kmip_options` has them for a client. Left at 0 or null, a
  listener behaves as before: TLS 1.2 or later with the cipher suites of
  Mozilla's "intermediate" configuration. The ABI is still 1; an older
  library ignores the three fields.
- `kmip_listener_options.message_timeout_ms` (at the end of the structure):
  the longest a whole message may take on a connection of a listener, from
  its first byte to its last, received or sent. An older library ignores it.
- `kmip_connection_close`: ends a connection from another thread; what it was
  doing returns at once with `KMIP_STATUS_CONNECTION`.
- `kmip_call.client_correlation_value` (at the end of the structure): the
  *Client Correlation Value* of a request header, of a call and, with
  `kmip_batch_set_call`, of a batch. An older library ignores it.

### Fixed

- `kmip_envelope_rewrap_file` over a file that exists keeps its permissions,
  its owner and its group (on Unix), or fails and leaves it as it was if the
  system does not let the program: the file was its owner's alone afterwards,
  and of whoever ran the program. A target that is a link is followed instead
  of replaced.
- `kmip_envelope_seal`, `kmip_envelope_open` and `kmip_envelope_rewrap` look at
  the place for the result (null, or its `size` not set) before they use the
  server.
- Sealing, opening and rewrapping a file write its directory to the disk after
  the rename (on Unix), so a power cut does not undo it.

## [1.1.0] - 2026-12-18

### Added

- `kmip_openssl_version()`: the OpenSSL the library runs with (the system's
  or the one built in), read at run time, to know whether an advisory of
  OpenSSL concerns a program. An addition: the ABI stays 1.
- Envelope encryption, `kmip_envelope_*`: seal and open bytes
  (`kmip_envelope_seal`, `kmip_envelope_open`), streams through a
  `kmip_read_function` and a `kmip_write_function`, and files by path;
  `kmip_envelope_rewrap` and `kmip_envelope_rewrap_file` for another KMS
  key; `kmip_envelope_info` and `kmip_envelope_info_file`
  (`kmip_sealed_info`); the settings `kmip_envelope_accept`,
  `kmip_envelope_accept_any_key`, `kmip_envelope_set_segment_size`,
  `kmip_envelope_set_reuse_data_key` and `kmip_envelope_set_cache_data_keys`.
  The example `envelope.c`. A new status, `KMIP_STATUS_INTEGRITY` (15), for
  sealed data that does not open. Additions: the ABI stays 1.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program is a
MAJOR version. The ABI is still **1**: a program built against 0.4.0 runs with
this library without building it again. What behaves in another way is under
*Changed*, with what to do in
[stability](https://github.com/garaguv/KMIPKit/blob/c-v1.0.0/docs/c/stability.md#from-04-to-10).

### Added

- The request hook: `kmip_options.request_hook` and `request_hook_user` (at the
  end of the structure), `kmip_client_set_request_hook`, and
  `kmip_verdict_refuse` and `kmip_verdict_fill` for the hook to answer with. A
  refused request fails with `KMIP_STATUS_REFUSED` (14), and nothing is sent
  ([the request hook](https://github.com/garaguv/KMIPKit/blob/c-v1.0.0/docs/c/request-hook.md)). The library
  `kmipkit_agility_c` applies its policies with it.
- `kmip_options.groups` sets the key exchange groups to offer, such as the
  hybrid post-quantum `X25519MLKEM768`, and
  `kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_*)` says what TLS agreed
  on: the version, the cipher suite or the group.
- `kmip_batch_set_ephemeral(batch, receipt, &error)` marks a request of a batch
  *Ephemeral*: the server keeps its *Data* output instead of returning it, for
  a later request of the batch to name (`KMIP_DATA_OUTPUT_OF`); also for a
  batch of an asynchronous pool. The example `reencrypt.c` changes the key
  under encrypted data with it.
- An asynchronous pool can be changed while it is used, from any thread:
  `kmip_async_pool_add_credential`, `_remove_credential`, `_add_vendor`,
  `_set_unreadable_attributes`, `_set_settings`, `_settings`, `_set_trace` and
  `_set_request_hook` ([decision
  0041](https://github.com/garaguv/KMIPKit/blob/c-v1.0.0/docs/decisions/0041-the-asynchronous-pool-changes-and-takes-a-transport.md)).
- An asynchronous pool over a transport of the program that does not block:
  `kmip_async_pool_over` with a `kmip_async_transport`, which gives each answer
  with `kmip_async_reply_set` or `kmip_async_reply_fail`.
- `kmip_listener_options.handshake_timeout_ms` (at the end of the structure):
  how long a server's whole TLS handshake may take.
- `kmip_item_at_mut` and `kmip_item_find_mut`: an item of a tree the program
  owns, to change in place.

### Changed

- Answers the library took before and refuses now, as KMIP says
  (`KMIP_STATUS_INVALID_RESPONSE`): in KMIP 2.x, one to one of several
  requests, other than a failure, without *Unique Batch Item ID*
  (`KMIP_IDENTIFIER_CHECK_OFF` takes the answers by their position, as before);
  one with a critical *Message Extension*; and an object that is not of the
  *Object Type* it says. An answer that names its object by something other
  than its identifier fails as one of another object does. A *Create
  Credential* of what is not a credential is not sent.
- What a server sends: a batch stops at the first request that fails unless it
  says *Continue*, and *Undo* is refused (*Feature Not Supported*); before, the
  rest was always performed. A message with a critical *Message Extension* is
  refused, and no function of the `kmip_handler` that performs it is called;
  before, the extension was ignored.
- The whole TLS handshake is bounded by `timeout_ms`, in a client and in a
  listener, not only each read and write of it.
- In KMIP 3.0 a link to another object (*Public Key Link*, *Replacement Object
  Link*, *Group Link*...) is sent as a Reference, as the specification says,
  and no longer as an Identifier, which a server may refuse (`kmip_item_link`
  and the links of 3.0).
- `kmip_client_serve` is refused, before the server is asked to change roles,
  on a client that opens a connection per request or uses HTTPS.
- `kmip_async_batch_send` refuses a batch made for a client, or for a pool of
  another version of KMIP. It sent it.
- Errors with another status, for a program that looks at it:
  `kmip_async_pool_new` gives `KMIP_STATUS_INTERNAL`, not `_INVALID_ARGUMENT`,
  if the system gives no thread or the library panics; an answer that cannot be
  given to C in an asynchronous call is `KMIP_STATUS_INVALID_RESPONSE`, not
  `_INVALID_REQUEST`; and `kmip_error_result_status` of a `KMIP_STATUS_PENDING`
  is `KMIP_RESULT_STATUS_OPERATION_PENDING`, not 0 (*Success*).
- `kmip_object_key_bytes`, `kmip_client_add_credential`,
  `kmip_client_remove_credential` and `kmip_profile_identify` return
  `KMIP_STATUS_INVALID_ARGUMENT` for an item that is not what they ask for.
- A zero byte inside a text of a server is given as U+FFFD; the text was cut
  there. An identifier with one, which cut or changed could be that of another
  object, is `KMIP_STATUS_INVALID_RESPONSE`; `kmip_item_copy_text`,
  `kmip_attributes_copy_name` and `kmip_item_copy_linked_object` give null, and
  a `kmip_probe_object` an empty `unique_identifier`.

### Fixed

- **Security**: `kmip_item_describe`, traces, previews and logs hide what is
  inside a *Credential Value* and the texts and numbers that stand where a
  secret goes.
- **Security**: the library no longer leaves copies of secrets in freed memory:
  the bytes given to `kmip_item_decode` are read where they are, and those of
  `kmip_buffer`, `kmip_item_encode`, `kmip_item_key_block`, the data of a
  request and the password of `kmip_options` are not copied before a mistake is
  refused, nor moved without erasing.
- Pointers of a response, and an asynchronous pool used while it is freed, were
  undefined behaviour for Rust, which could have optimised by it.
- A request that is not repeated (*Create*, *Encrypt*, *Sign*...) no longer
  fails because the server closed the connection while it was idle: that is
  seen before it is written, and it goes on a new connection
  ([connections](https://github.com/garaguv/KMIPKit/blob/c-v1.0.0/docs/connections.md#a-lost-connection-is-opened-again)).
- `kmip_item_decode` and `kmip_item_decode_naming` read TTLV of any size: it is
  in memory already. They refused more than 16 MiB, such as the request of a
  large *Sign*. What a server sends keeps the limit of its connection
  (`max_message_size`).
- A request of the server that cannot be read is answered in the KMIP version
  its header says (`kmip_respond`, `kmip_client_serve`,
  `kmip_connection_serve`): always in 3.0, a server of 2.x could not read why.
  A connection that closes or fails while `kmip_client_serve` serves is not
  used again.
- What the server sends in a version other than the connection's is given as it
  was received, if any version of KMIP defines it.
- `kmip_reply_fail` fails the exchange also with a null message or one that is
  not UTF-8, which is kept as far as it can be read, and `kmip_reply_set`
  without bytes takes back the answer. An answer given before was used.
- `kmip_log_set` with a level that is none does not start the logs of the
  environment.
- `kmip_connection_peer_certificate` leaves a buffer too small as it was, an
  empty `kmip_buffer` has a null `data`, as the header says, and the functions
  of `kmip_buffer` take the `size` of an older header.
- The responses of a batch share one copy of the raw message. Each had its own.
- The error of a batch with `extensions` or `values_as_given` says how to send
  such a request.
- The header compiles after `<windows.h>`, whose macro `interface` broke the
  two structures of *PKCS#11*; with `KMIP_NO_ASYNC` or `KMIP_NO_PROBE` it does
  not declare the types of those modules either. It says *IV Length* in bits,
  as KMIP does (96 for GCM), not in bytes; that the logs and the profiles
  loaded are the whole program's; and which thread checks a request of an
  asynchronous pool.
- The other fixes of the core are in its [changelog](https://github.com/garaguv/KMIPKit/blob/c-v1.0.0/crates/kmipkit/CHANGELOG.md):
  the limits, HTTP, XML and the pools.

## [0.4.0] - 2026-12-12

### Fixed

- Retiring an Active object over KMIP 3.0 marked it Compromised whatever the
  reason was, because *Revoke* always does there. Now it is deactivated
  (*Deactivate*), and revoked only if the reason is a compromise. KMIP 2.0 and
  2.1 are as they were ([retiring an object](../../docs/shortcuts.md#retiring-an-object)).
- *Check*: the library refused the answer that denies the use, because KMIP
  leaves the *Unique Identifier* out of it. `unique_identifier.text` of `kmip_check_response` is null then.
- `kmip_item_attribute_reference(KMIP_TAG_LINK)` failed: *Link* is an attribute of
  KMIP 2.0 and 2.1 and no longer of 3.0.


### Added

- The built-in profile of Utimaco ESKM 8.50.0 and 8.54.9: `kmip_profile_find` with
  `"utimaco_eskm"`.
- `kmip_options.maximum_tls_version`: the newest TLS offered, to see whether
  a server accepts TLS 1.2. Older than `minimum_tls_version` is
  `KMIP_STATUS_CONFIGURATION`.
- `KMIP_PKCS_11_FUNCTION_*`: the number of each function of PKCS#11 3.0 for
  `kmip_pkcs11` (`KMIP_PKCS_11_FUNCTION_C_INITIALIZE` is 1).
- Links in every version: `kmip_item_link`, `kmip_link_tag`,
  `kmip_item_link_type` and `kmip_item_copy_linked_object`.
- `exchange_timeout_ms` of `kmip_call`: a time limit for one call, or a batch
  (`kmip_batch_set_call`), instead of the connection's.
- `kmip_client_remove_credential`: stops sending a credential, such as a
  ticket after *Logout*.
- `on_message` of `kmip_handler`: told the KMIP version of each message the
  server sends, before its requests are handled. A handler built with
  `KMIP_HANDLER_INIT` before this has it null.
- The probe also looks at what no setting changes, and says what departs
  from KMIP: `kmip_probe_observation`, `kmip_probe_result_observation_count` and `kmip_probe_result_observation_at`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `kmip_probe_options.product_vendor`: who makes the product, for a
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

- Where an error comes from: `kmip_error_origin` and `kmip_status_origin`
  give `KMIP_ORIGIN_SERVER` (the server answered in KMIP,
  and its answer is not a success) or `KMIP_ORIGIN_LIBRARY` (there is no
  KMIP answer to act on). Every status has one origin, which is part of the
  interface
  ([decision 0032](../../docs/decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).
- `kmip_error_detail`: what is technical of an error, apart from its
  message: what OpenSSL or the operating system said, where in the server's
  answer the problem is. Null if there is nothing to add.
- The library's logs, off by default: `kmip_log_set(level, function,
  context)` gives each line to a function of the program, or to the
  standard error with a null function; `kmip_log_level()` says the level in
  force. It never waits for the function it sets, and can be called from
  inside one. Without changing the program, `KMIPKIT_LOG=debug` writes them to
  the standard error, or to the file of `KMIPKIT_LOG_FILE`. The
  asynchronous pool logs its TLS and HTTPS as a client does. They never
  carry a key, a password or data
  ([diagnostics](../../docs/c/diagnostics.md#the-librarys-logs)).
- The [profile probe](../../docs/c/probe.md): `kmip_probe_run` measures what
  a server needs beyond the standard and gives its profile and a report as
  texts; `kmip_probe_cleanup` finishes a run that was killed;
  `kmip_probe_stop_now` stops one at any moment, from another thread or a
  signal handler, and `kmip_probe_result_stopped` says that it was;
  `kmip_probe_command` is the whole command `kmipkit-probe`. It leaves
  nothing of its own on the server that can be used, however the run ends.
  It works in a thread of the library's own, so the stack of the thread that
  calls does not matter. Examples: `probe.c` and `kmipkit_probe.c`.
- The feature `probe` of the crate, on by default, is what brings it: a
  library built without it (`make FEATURES=async`) has no `kmip_probe_*`
  function, and a program for it defines `KMIP_NO_PROBE`. The default of
  `FEATURES` in the `Makefile` is now `async probe`.

`KMIP_ABI_VERSION` stays 1: everything is added.

### Changed

- The text of every error (`kmip_error_message`), which starts with where
  it comes from, `KMIP server: ` or `KMIPKit: `, and is a sentence for a
  person: `KMIP server: Get refused (Item Not Found): "no object 42"`,
  `KMIPKit: could not connect to kms.example.com:5696 (connection
  refused)`. OpenSSL's errors and the system's are in `kmip_error_detail`.
  A program that looks for words in a message has to change: decide by the
  status and `kmip_error_result_reason`, which are the same as before. The
  [changelog of the crate](../kmipkit/CHANGELOG.md) has the messages before
  and after.
- The library's own words are ASCII everywhere: a duration in a trace's
  text or a message is written `226.454us`, where it was `226.454µs`.
- A message, a hint and a detail are one line each, whatever the server
  said: a control character in it is written as an escape (`\n`).
- In the events of a trace, only the hint is rewritten with the names of C:
  the server's words are as they came.
- A TLS handshake that takes longer than it may says so: `KMIPKit: could not
  connect to kms.example.com:5696 in time`, with `KMIP_STATUS_TIMEOUT`, and
  `kmip_error_nothing_was_sent` is true, as it is now of every connection
  that could not be opened. It was `KMIP_STATUS_TLS`, with the words `a
  nonblocking read call would have blocked`.
- The hints that said a profile can be written for a server the library has
  none for now name the program that writes it, `kmipkit-probe`.
- The format of a profile file is settled: a file with `format: 1` will be
  read the same way by every later version.

### Fixed

- On Windows, in a process of Java with a JDK that has the defect
  JDK-8394484 (measured with 22 and 25), an answer of the server nested
  deep, or any call in a thread the defect had reached, could end the
  process without a word (0xC0000005). Every function now makes the stack
  it needs ready before it uses it: 320 KB in each thread that calls, in any
  language. Nothing to set, and nothing changes on other systems
  ([decision 0034](../../docs/decisions/0034-the-stack-of-the-callers-thread.md);
  what each call uses is in
  [evaluating/stack.md](../../docs/evaluating/stack.md)).

## [0.2.0] - 2026-12-10

### Added

- Which profile a server needs: `kmip_profile_detect` asks it (*Query
  Server Information*) and `kmip_profile_identify` reads an answer of
  `kmip_query`; both give a `kmip_detected` (`kmip_detected_text`,
  `kmip_detected_profile_at`, `kmip_detected_nearest`...), freed with
  `kmip_detected_free`. `kmip_async_detect_profile` asks it through an
  asynchronous pool, and its completion is lent the `kmip_detected`.
  `kmip_profile_identify` reads only *Vendor Identification* and *Server
  Information*. Nothing is applied: the program decides
  ([decision 0031](../../docs/decisions/0031-discovering-and-loading-server-profiles.md)).
- Profiles loaded at run time from a file or a text, in the format of
  `docs/profiles/format.md` (provisional, `format: 1`):
  `kmip_profile_load_file`, `kmip_profile_load_text`,
  `kmip_profile_validate`. A loaded profile is the library's, never
  freed, and `kmip_profile_count`, `kmip_profile_at`, `kmip_profile_find`,
  `profile_product` and the hints know it; a file is refused with its line
  and key. A `version` with `profile` null, or not UTF-8, is refused
  before anything is loaded. The library now carries the YAML parser
  `saphyr-parser`.
- `kmip_profile_source`, `kmip_profile_built_in`, and
  `kmip_profile_identifies` with `kmip_profile_identity` and
  `KMIP_VERSION_FROM_SERVER_VERSION`.
- The hints that name the profiles also name `kmip_profile_detect`; a
  request refused as malformed in JSON or XML on a connection without a
  profile has a hint that says so.

- `examples/profiles.c` prints what each server says it is, and loads
  `KMIP_PROFILE_FILE` first if it is set.

`KMIP_ABI_VERSION` stays 1: everything is added.

### Fixed

- The identifier check (`identifier_check`) no longer fails a request of a
  batch that goes on with a multi-part operation (a *Correlation Value* and
  no *Unique Identifier*, KMIP 2.x) after a request that made another
  object: its key is the one of the operation it continues, and it is not
  compared.
- A host with a port (`kms.example.com:5696`), an IPv6 address in brackets
  (`[::1]`), an empty host, or one with `/`, `?`, `#`, `@`, `\`, `%`
  (outside the zone of an IPv6 address), a space or a control character,
  fails to connect with a configuration error that says why, before any
  address is looked up; the port is a setting of its own. Before, the name
  was looked up and not found.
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
- `kmip_profile_find`, `kmip_profile_check` and the detection took a version with a sign (`+5.30.0`) as `5.30.0`: each part of
  a version is digits only, as in a profile file.
- The texts of a profile's entries (`since`, `until` of
  `kmip_profile_entry`) pointed into strings that were moved after the
  pointers were taken, which Rust's rules of aliasing do not allow (Miri
  reports it), though the bytes stayed where they were. They, and the
  other texts that live as long as the program (`kmip_tag_name`,
  `kmip_profile_product`...), are now made once and never moved.
- `kmip_item_describe` (and a trace) keeps each item on its line: a line
  break, a tab or another control character in a text is written escaped
  (`\n`, `\t`, `\u{1b}`), and so a backslash is `\\`. Before, a text with
  a line break went on to the next line, where it looked like another
  item.
- With an exchange timeout (now the default), a connection the server had
  closed failed on macOS with a status other than a lost connection, and
  no hint: macOS refuses to change the timeout of such a socket. It is now
  reported as the lost connection it is.
- The hint of a timeout names `kmip_options.exchange_timeout_ms` too, the
  bound on a whole exchange, and not only `timeout_ms`. A host refused as
  not a host name has a hint of its own (the port is `kmip_options.port`),
  instead of the one about certificate files.

### Changed

- `kmip_profile_name` is the product in lower case with `_` between its
  words, for a loaded profile too; for a built-in profile it is what it
  was.

- `exchange_timeout_ms` of `kmip_options` is 120 seconds when 0 (the
  default), four times `timeout_ms`'s default: a server that answers a few
  bytes at a time can no longer hold a call for ever. A negative value
  still sets no bound beyond `timeout_ms`.

## [0.1.0] - 2026-12-10

The first release of the C library `kmipkit_c`, binary interface (ABI) 1:
the Rust crate `kmipkit` 0.1.0 behind a C header, with every operation of
KMIP 2.0, 2.1 and 3.0 (3.0 as in the OASIS draft), over TLS or HTTPS, in
TTLV, JSON or XML. The GitHub release `c-v0.1.0` has a prebuilt archive for
linux-x86_64, linux-aarch64, macos-arm64, macos-x86_64 and windows-x86_64
(headers, shared and static library, `kmipkit.pc`), with `SHA256SUMS`, SBOMs
and build provenance attestations; the Linux libraries use the system's
OpenSSL 3, those of macOS and Windows carry OpenSSL. The Java, Python and Go
bindings 0.1.0 call this library. The Rust library inside it is tested
against the test cases OASIS publishes with KMIP and against one real
server, Cosmian KMS 5.30.0.

### Added

**The library and its headers**

- The whole Rust library behind a C header: one function per operation,
  a structure in and a structure out; handles for a connection, a pool, a
  list of attributes, a batch and an item of a message.
- `kmipkit.h`, `kmipkit_operations.h` and `kmipkit_constants.h`, generated
  from the Rust source and the tables of the specification; valid C99 and
  C++11.
- An asynchronous pool (`kmip_async_*`, feature `async`, the default).
- Answering the requests a server sends (listener, `kmip_respond`).
- `KMIP_ABI_VERSION` and `kmip_abi_version()`: the number of the binary
  interface, 1, which the bindings check when they load the library.
- `make install` (headers, `libkmipkit_c.so.<abi>`, the static library,
  `kmipkit.pc`) and `make dist` (the same, relocatable).
- The feature `vendored-openssl`, which builds OpenSSL into the library.
- Every function of the header catches a panic of the library (a defect):
  one that returns a status returns `KMIP_STATUS_INTERNAL`; one that
  returns a pointer, a number or a `bool`, null, 0 or `false`; a `_free`
  stops. A completion function whose request the library lost (a panic) is
  called with `KMIP_STATUS_INTERNAL`.

**Structures and their sizes**

- Every structure the library writes into starts with `size_t size`, as
  the input structures do: every `kmip_*_response` (`size`, then `owner`),
  `kmip_buffer` (`size`, `data`, `len`), and the structures the library
  makes and lends, `kmip_event` and `kmip_profile_entry`, whose `size` the
  library sets. A response or a buffer starts from its `_INIT` macro; the
  library writes only the fields that fit in `size` and nothing past it; a
  `size` of 0 (as `{0}` leaves it), or one too small for what must be
  written (the owner of a response, the pointer and length of a buffer),
  is refused with `KMIP_STATUS_INVALID_ARGUMENT`. `kmip_response_free` and
  `kmip_buffer_free` accept such a structure and do nothing. A response
  given to a completion has its `size` set.
- `KMIP_BUFFER_INIT` and a `KMIP_<OPERATION>_RESPONSE_INIT` for every
  response structure.
- `kmip_retry`, `kmip_vendor`, `kmip_transport` and `kmip_handler` start
  with `size_t size` too, with `KMIP_RETRY_INIT`, `KMIP_VENDOR_INIT`,
  `KMIP_TRANSPORT_INIT` and `KMIP_HANDLER_INIT`: every structure a pointer
  is passed to has one, and the library reads no more of it than `size`
  says. A size of 0 is `KMIP_STATUS_INVALID_ARGUMENT` (`kmip_options`
  names the field: `retry`, `vendors`). Each element of
  `kmip_options.vendors` has the size too, the same in all: the library
  steps through the array by it. A designated initialiser without `.size`
  is refused; start from the macro and set the fields after.
- A list whose first element has no `size`, or whose `count` of elements
  cannot be in memory, is refused before anything is reserved for it.

**Arguments are checked before anything is sent**

- Every argument of a function that sends is checked before anything
  leaves: the response structure of `kmip_send`, `kmip_send_with` and every
  `kmip_<operation>` (null, a `size` of 0 as `{0}` leaves it, or too small
  for its `owner`), the `payload` of `kmip_send_raw`, the `results` of
  `kmip_batch_send`, the completion of the `kmip_async_*` functions (before
  anything is queued), and the place for the result of `kmip_connect`,
  `kmip_client_over`, `kmip_pool_get`, `kmip_pool_try_get` and
  `kmip_listener_bind` (before it connects, or takes the port).
  `KMIP_STATUS_INVALID_ARGUMENT` always means that nothing was sent, so a
  program that tries again cannot, for example, create a second key.
- A request of a structure the connection's KMIP version does not have
  fails naming that structure (`Constraints does not exist in KMIP 2.0`),
  as in Rust.
- A request that cannot be written in XML (a control character in a text)
  fails with `KMIP_STATUS_INVALID_REQUEST`, and
  `kmip_error_nothing_was_sent` says true.
- `kmip_listener_bind` refuses half an identity (`certificate_file` without
  `key_file`, `certificate_pem` without `key_pem`) with
  `KMIP_STATUS_INVALID_ARGUMENT`, as `kmip_connect` does.

**Connections, pools and the raw send**

- `kmip_options.connect_retry`, a `kmip_retry`: how `kmip_connect` (and a
  pool opening a connection) tries again to open the first connection.
  Null, the default: one attempt.
- `exchange_timeout_ms` at the end of `kmip_options`: the longest a whole
  exchange may take; 0 (the default) or negative, no bound.
- A client of `kmip_client_over` closes its transport (calls `close`) when
  an exchange fails, and every later call fails with
  `KMIP_STATUS_CONNECTION` without sending anything: a late answer is never
  read as the answer to the next request.
- `kmip_async_pool_new` stops and waits for the pool's thread when the
  first connection fails.
- `kmip_async_request_validate` and `kmip_async_request_preview` need no
  connection: they neither open one nor wait for one, and may be called
  from a completion function.
- `kmip_send_raw` is `Client::send_raw` of the Rust library: it gives the
  payload as the server sent it, every attribute included, also with
  `KMIP_UNREADABLE_ATTRIBUTES_KEEP` in the call, the connection or its
  profile. A JSON or XML response that cannot be read says `the response
  is not valid KMIP JSON: ...` in `kmip_error_message`, with
  `KMIP_STATUS_INVALID_RESPONSE`.
- `kmip_async_send_raw`: `kmip_send_raw` through an asynchronous pool, with
  the same guarantee; the completion's `response` is the payload, a
  `const kmip_item *` lent for the call.
- `identifier_check` at the end of `kmip_options`, `kmip_call` and
  `kmip_settings`, with `KMIP_IDENTIFIER_CHECK_MATCH` (the default) and
  `KMIP_IDENTIFIER_CHECK_OFF`: a response about another object than the
  request named fails with `KMIP_STATUS_INVALID_RESPONSE`.

**Settings and server profiles**

- Server profiles and the settings of a call: `kmip_options` has
  `tag_names`, `mask_names`, `json_numbers`, `json_date_times`,
  `structure_types`, `xml_namespace`, `text_reading`, `negotiation`,
  `profile_product` and `profile_version`; `kmip_call` has every setting
  that concerns one message; `kmip_naming` a field per form;
  `kmip_listener_options` a `naming`; with their `KMIP_*` constants,
  `kmip_profile_check` and `kmip_batch_set_call`. 0 says nothing.
- What Rust has of the profiles and the settings, so that every binding has
  it too: `kmip_profile_count`, `kmip_profile_at` and `kmip_profile_find`
  (every profile, and one by product and version, as a `kmip_profile` that
  lives as long as the program); `kmip_profile_product`,
  `kmip_profile_version`, `kmip_profile_name`, `kmip_profile_vendor`;
  `kmip_profile_entry_count` and `kmip_profile_entry_at` (each setting with
  its note: `kmip_profile_entry`); `kmip_profile_settings` and
  `kmip_profile_negotiation`; the settings as one structure, `kmip_settings`
  (`KMIP_SETTINGS_INIT`), which `kmip_client_set_settings` gives to a
  client already connected and `kmip_client_settings` reads back.
- Masks are written by the names of their bits in JSON
  (`"Encrypt|Decrypt"`). `KMIP_MASK_NAMES_NUMBER`, or the profile of
  Cosmian KMS, writes numbers.
- A *Name* given as an item (`kmip_item_name`, or a structure of *Name
  Value* and *Name Type*) in a field of a request, such as `new_attribute`
  of *Add Attribute*, is read in the form it was written in and sent in the
  form of the connection's version, as a *Name* of a `kmip_attributes` is:
  a structure on a KMIP 3.0 connection and a text on a 2.x one are both
  accepted, and sent as that version writes a *Name*.
- `kmip_client_add_vendor` gives the product's names in JSON and XML from
  then on, as a vendor of `kmip_options` does.

**Building requests and reading items**

- Structures from named fields, made by the Rust types:
  `kmip_item_cryptographic_parameters` (from a
  `kmip_cryptographic_parameters`, `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT`),
  `kmip_item_cryptographic_domain_parameters`,
  `kmip_item_revocation_reason`, `kmip_item_name` (written as the
  connection's version does), `kmip_item_key_block` and the objects of
  *Register* around it, `kmip_item_symmetric_key`, `kmip_item_private_key`,
  `kmip_item_public_key`, `kmip_item_secret_data` (which take the block),
  and `kmip_item_certificate`.
- The shortcuts of the Rust client that fill more than their arguments
  (docs/c/shortcuts.md, decision 0028): `kmip_create_request_set_aes_key`,
  `kmip_create_request_set_symmetric_key`,
  `kmip_create_key_pair_request_set_algorithm` (the algorithm and the
  length first in the list of attributes) and
  `kmip_register_request_set_object` (the object type read from the
  object); with `kmip_attributes_add_usage`,
  `kmip_item_attribute_reference` and `kmip_item_object_type`, which the
  bindings use for theirs. The guide shows the request written field by
  field too.
- `kmip_retire(client, id, reason, state, &response, &error)`: Rust's
  `client.retire`, *Get Attributes* of the *State* (unless `state` gives
  it), *Revoke* only if Active, then *Destroy*.
- `kmip_async_retire(pool, id, reason, state, completion, user, &error)`:
  `kmip_retire` through an asynchronous pool, without waiting; the
  completion receives a `const kmip_destroy_response *`.
- `kmip_item_get_protocol_version` reads a *Protocol Version* of *Discover
  Versions* as `KMIP_VERSION_*` numbers it; `kmip_version_name` writes a
  version as `"2.1"`.
- `kmip_item_cosmian_certificate_attributes` (from a
  `kmip_cosmian_certificate_attributes`): Cosmian KMS's *Certificate
  Attributes* for *Certify*, every field written as that server requires,
  added to a list with `kmip_attributes_add_item`. `certificate.c` uses it.
- `kmip_object_key_bytes` on an object with no key in bytes says which it
  is and what to read instead: its message names a Certificate, a
  Certificate Request or an Opaque Object (whose bytes are their
  *Certificate Value*, *Certificate Request Value* or *Opaque Data Value*,
  the hint says), a wrapped key, a key in a transparent format or a
  credential, and its hint says what to do. The status is
  `KMIP_STATUS_INVALID_ARGUMENT`, and `out` is left untouched.

**Errors and hints**

- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding: a trace has no message for bytes that are not
  one.
- The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) names the profile
  (`profile_product` and `profile_version`) and `kmip_send_raw` on a
  connection in TTLV, as the Rust library's does.
- The hint of a response with an attribute the library cannot read
  (`KMIP_UNREADABLE_ATTRIBUTES_KEEP`) names the profiles too: a known
  server's profile sets what it needs.
- The hints name the C functions where Rust's name its own:
  `kmip_encrypt`, `kmip_sign`, `kmip_retire`, `kmip_export`,
  `kmip_get_attributes`, `kmip_revoke`,
  `kmip_item_cosmian_certificate_attributes`, `kmip_attributes_add_item`.
- The hint of a refusal that sounds like a server that does not read a
  form of JSON or XML (a mask or an enumeration value written by name)
  names the setting (`mask_names = KMIP_MASK_NAMES_NUMBER`,
  `enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL`) and the
  profiles (`profile_product` and `profile_version`), and fits how the
  request was written: on TTLV, or with the setting already given, it says
  something else (a refusal with *Unknown Enumeration*: check the values
  given). A client over a transport of the caller (`kmip_client_over`)
  knows it carries TTLV.
- Hints for what an independent evaluation against Cosmian KMS 5.30.0 met:
  a mask of one bit refused by name in JSON or XML (`Encrypt`) has the
  hint a mask of several bits has; *Permission Denied* names the object's
  state besides the client's identity (Cosmian denies a *Get* of a
  Deactivated key, and gives it with *Export*); *Wrong Key Lifecycle State*
  says what each state allows and names `kmip_revoke` and `kmip_retire`;
  Cosmian's refusal of a *Certify* subject names its *Certificate
  Attributes* structure, and the profile when the connection has none.
- The messages of OpenSSL's errors leave out the file and line of
  OpenSSL's source (`../ssl/statem/statem_clnt.c:2124`), as the Rust
  library's do.
- `keep_unread_answer` (`int64_t`) at the end of `kmip_options`,
  `kmip_call` and `kmip_settings`: keeps the start of an answer that
  arrived whole and cannot be read in the error (0 says nothing, negative
  keeps nothing, positive up to that many bytes, never more than
  `KMIP_UNREAD_ANSWER_MAX`, 1 MiB). Off by default; no profile sets it.
  `kmip_error_unread_answer`, `kmip_error_unread_answer_length`,
  `kmip_error_unread_answer_encoding` and `kmip_error_unread_answer_text`
  read it from the error, which erases it when freed; the message, the
  hint and the trace never have it.
- The hint of an answer that cannot be read names `keep_unread_answer` in
  `kmip_options` or `kmip_call`, and `kmip_error_unread_answer`.
- `crates/kmipkit-ffi/tests/hints.txt`: every hint as C gives it, checked
  by the tests; the bindings' tests translate each line and fail on a name
  their API does not have.

**Secrets**

- Key material given in `key_pem` or `pkcs12` (of `kmip_options` and
  `kmip_listener_options`), the request given to `kmip_respond`, and an
  answer of a caller's transport that is replaced or left unread are
  erased when dropped.

**Being a server: the listener**

- `kmip_listener_close`: interrupts a `kmip_listener_accept` that waits, in
  any thread, within a few milliseconds; it and every later accept return
  `KMIP_STATUS_LISTENER_CLOSED` (13). `kmip_listener_free` from another
  thread interrupts it too and waits for it to return; a thread may be in
  `kmip_listener_accept` when it is called.
- `accept_timeout_ms` of `kmip_listener_options`: 0, the default, is 5
  minutes; a negative number waits for as long as it takes.
  `KMIP_STATUS_TIMEOUT` from `kmip_listener_accept` means "accept again",
  and its hint names `kmip_listener_options.accept_timeout_ms`.
- `kmip_listener_accept` gives back its place in the count
  `kmip_listener_free` waits for, even if accepting panics.
- `kmip_respond` reads the request once, and within the default limits;
  `kmip_connection_serve` reads each request within the limits of its
  listener (`max_message_size`, `max_depth`).

**Examples**

- The quickstart reads `KMIP_PROFILE` ("Cosmian KMS 5.30.0") for a known
  server; the guide shows it on its first pages. `common_options()`
  applies the profile `KMIP_PROFILE` names, for every example;
  `certificate.c` sends Cosmian's subject structure when it names Cosmian
  KMS; `common_retire` and `key_lifecycle.c` use `kmip_retire`; the
  quickstart, `batch.c` and `async_pool.c` build the key with
  `kmip_create_request_set_aes_key` and `kmip_attributes_add_usage`.
- The example `profiles.c`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and a request with a setting of its
  own.
- Installing from the archive of a release: its `kmipkit.pc` adds no
  rpath, so the program is linked with `-Wl,-rpath,<archive>/lib`
  (docs/c/building.md).

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/c-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v1.0.0
[0.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v0.4.0
[0.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v0.3.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-v0.1.0
