# Changelog: `kmipkit-agility-ffi`

All notable changes to the C library of crypto-agility, `kmipkit_agility_c`
(`crates/kmipkit-agility-ffi`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The check of a policy against a server ([what the server can do](../../docs/agility.md#can-the-kms-do-it)) knows
  which keys the server of PyKMIP 0.11.0 and keytend-kmip-server 0.10.0-rc.1 make, as their
  [pages](../../docs/interop/README.md) measure it. Those servers do not say their version, so the
  program loads a [profile](../../docs/agility.md#can-the-kms-do-it) that says which one it is.

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)). It
  also has the profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0 ([profiles](../../docs/profiles.md#profiles)).

### Fixed

- A store that follows a central server reads its list again when a policy is taken away while it reads it, also if
  the server says it with *Object Not Found* or *Object Destroyed*, which KMIP has since 2.0, and not only
  with *Item Not Found*.
  Before, that reading failed, and the policies were unavailable until the next.

## [1.6.0] - 2026-12-30

### Added

- `max_connections_per_client`, the last field of `kmip_agility_central_options`: how many
  connections of a central server may be open at once with one Common Name, 256 by default.
- `written` in the JSON of `kmip_agility_central_status`: when a central server wrote its status.
  It writes it every 10 seconds, also with nothing new to say.
- The connections of a store, of a check and of the reading of a server take
  `kmip_options.max_message_items` (`kmipkit_c` 1.6.0): the largest number of items
  a message may have. 0 is the default: 262,144, or one for each 64 bytes of
  `max_message_size` if that is more.
- `kmip_agility_inventory_options`, with `page_size` and `time_limit_ms`: how long an inventory, or
  the list of the certificates, may take in all (0: an hour; negative: for as long as it takes).
  `kmip_agility_inventory_with` and `kmip_agility_certificates_with` take it, and for a program
  that sends the requests itself, `kmip_agility_inventory_start_with` and
  `kmip_agility_certificates_start_with`.
- `kmip_agility_old_key`, `old_keys` and `old_keys_count` at the end of `kmip_agility_task`, and
  `kmip_agility_reencrypt_with_old_keys`: the old keys whose data is encrypted again, each with
  the *Cryptographic Parameters* of its data. The key and the parameters that the data says have
  to be those of one of them.
- The connection of a store takes `kmip_options.disable_tls_session_reuse` (`kmipkit_c` 1.6.0):
  a whole TLS handshake for every connection.
- `kmip_options.require_subject_alt_name`: the name of the server is looked for only in the
  *Subject Alternative Name* of its certificate, as RFC 9525 asks, and a certificate without a host name there
  is an error of TLS that says so. Without it, as before, the *Common Name* of such a certificate counts
  ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- The function that gives each connection of a store, or of a check, may give a client of the program,
  with its trace, its request hook, its credentials and its transport, as in Rust. In C it is
  `kmip_agility_connecting_client`. In the other languages the options of a store may also have a
  trace and a request hook, which were refused.
- The defaults of a store and of a central server as constants, as in Rust.
- `kmip_agility_log_set` and `kmip_agility_log_level`: where the logs of this library go, said by the
  program, as `kmip_log_set` does with those of the core ([the library's
  logs](../../docs/diagnostics.md#the-librarys-logs)). The first line that `KMIPKIT_LOG` turns on has
  the target `kmipkit::agility`, like the others.
- The file of a vendor or of a server profile that a program loads serves crypto-agility too, in the
  connection of a store ([your own vendor](../../docs/vendors.md#defining-your-own-vendor)) and where a policy is
  compared with what a server says it is, whichever of the two is used first. The library of
  crypto-agility did not know what was loaded into the other. In C the program says it once,
  `kmip_loaded_also(kmip_agility_loaded)`; and `kmip_agility_vendor_load_file` and `_text` load a vendor
  into that library alone.
- A central server inside a program looks for the certificates of its clients in revocation lists
  (`crl_file`, `crl_files`, `crl_pem`, in the form of each language), takes its authorities from several
  files (`ca_files`), lets in only those for the names it is given (`server_names`), and limits how many
  items a message of theirs may have (`max_message_items`). So do Rust and the program
  `kmipkit-agility-server`
  ([configuration](../../docs/configuration.md#crypto-agility-a-package-of-its-own)).
- The tasks over an asynchronous pool with one call, without a thread that waits:
  `kmip_agility_run_async`, `kmip_agility_inventory_async`, `kmip_agility_certificates_async` and
  `kmip_agility_renew_certificate_async`. The end of the task comes to a function of the program
  ([with an asynchronous pool](../../docs/c/agility.md#with-an-asynchronous-pool)).

### Changed

- Breaking: a list of `kmip_options` with a count and a null pointer (`ca_files`, `versions`...) is
  refused with `KMIP_STATUS_INVALID_ARGUMENT`, as the core does. It was taken for an empty one.
- Breaking: an array of trusted keys that is not null and has no key, in `kmip_agility_store_options`,
  in `kmip_agility_central_options` or in `kmip_agility_validate`, is
  `KMIP_STATUS_INVALID_ARGUMENT`. Give null to ask for no signature.
- Breaking: a central server reads messages of 64 KiB at most, and of 16,384 items. Only the
  answer to a check may be larger: `max_message_size` says how much, 2 MiB if it is not given or
  is 0. The largest that the library sends has 1 MiB.
- Breaking: a central server closes a new connection of a client that has 256 open. The copies of
  a program that share a certificate are one client: with more than some 200, raise that limit.
- Breaking: `kmip_agility_status_has_trouble` says true also for a status that was written over
  60 seconds ago: the server does not run, or cannot write its state folder.
- Breaking: a policy is not deprecated nor restored from a file older than the version published
  last, as the journal of the server says.
- Breaking: a key that the server says is not *Sensitive*, or is *Extractable*, where its recipe
  says `Sensitive: true` or `Extractable: false`, is not what the recipe says: a rotation
  refuses it and a migration makes another, since *Re-key* gives the new key what the old one
  has. A key whose server does not say it is rotated as before.
- Breaking: `kmip_agility_reencrypt` decrypts data only of the key in use, or of one it replaced as
  the links of the server say, up to 64 back, and with a tag of 12 bytes at least that the server
  checks. Other data is refused, `KMIP_STATUS_REFUSED`, and no *Decrypt* is sent: give its key, with
  the *Cryptographic Parameters* of its data, in `kmip_agility_reencrypt_with_old_keys`
  ([the page](../../docs/agility.md#re-encrypting-what-the-old-key-encrypted)).
- Breaking: re-encrypting in the modes OFB and CFB needs the IV in the server's answer, as in CTR: ask
  for *Random IV* in the parameters.
- Breaking: a rule on a field of bytes, or on a Big Integer, is applied: its value is compared in
  hexadecimal, and that of a Big Integer also as a whole number (`deny: 3`, on *Public Exponent*).
- Breaking: limits on what a program takes from outside. A source of policies gives 1,024 of them
  at most, of 16 MiB in all, and a server has ten minutes to give them; a policy has at most
  65,536 recipes times rules, and so do all those in force together, and its name has 1,024 bytes
  at most; an inventory, or a list of certificates, has 256 MiB of text at most; a certificate with
  more than 64 names is not renewed.
- Breaking: signing with two keys and re-encrypting apply two more rules to the key in use, as
  verifying two signatures does: one that `require`s a field of the *Cryptographic Parameters*,
  with its `object_types`, `names` and `when`, and one on the algorithm, the length or the curve
  that the recipe does not say. In a guard that enforces, what neither the parameters nor the key
  say, or a key that could not be made now, is refused
  ([two signatures](../../docs/agility.md#two-signatures)).
- Breaking: verifying two signatures looks at the *Cryptographic Parameters* of the private key too,
  if the signature says none: those of the public key do not stand for them.
- Breaking: a rule on *Attribute Reference* is applied also where a request of KMIP 3.0 names the
  attribute with a text, as in what to wrap with a key.
- Breaking: what a program writes where the mark of the policies goes, and is not a mark, is the
  program's: the rules see it, and the object is not marked, which the guard reports
  ([the mark](../../docs/agility.md#which-policies-each-object-was-made-under)).
- Breaking: a key is found by its name only if it is known that no other key in use has it. If the server gives one and
  does not say how many there are (*Located Items*), it is asked for the next ones, with one *Locate* more; if
  it says that there are more and does not give them, or gives the same ones again, that is an error, and nothing is
  rotated ([docs/agility.md](../../docs/agility.md#the-key-in-use-by-its-name)).
- Breaking: a policy with a recipe whose `rotate_every` is over 106,751 days, some 292 years, is not
  valid ([recipes](../../docs/agility/policy-format.md#recipes)). It is the longest that every language
  can hold: with a longer one, Go read the policy and then could not give the recipe.
- The file of serials of a store and the journal of a central server have the highest serial of
  each key that signed a policy, and only those of the keys trusted now count: once a key is not
  trusted, its serials do not decide which versions of the others are taken, and they count again
  if it is trusted again. A file that an earlier version wrote is read, and its serials count
  whatever the keys; what is written has also what the earlier versions read ([the
  format](../../docs/agility/policy-format.md#signed-policies)).
- The CSV of an inventory puts a `'` also before a formula that comes after blanks, after a `;`,
  a tab or the end of a line, or that begins with a sign in full width.
- A central server closes a connection when the certificate of its client ends, as it refuses a new
  one.
- A central server reads what a client without a line in `clients.yaml` sends only up to 4 KiB, and
  keeps 32 connections of them open, all together. A few large messages at a time are decoded, over
  all the connections.
- A central server reads 256 MiB of its journal at most, has 8 checks under way at once, and cuts a
  problem in its status at 4,096 characters. A store keeps 4,096 bytes of why a version was refused.
- With `signed_by`, a central server warns if its state folder is in the folder of the policies, or
  if its journal has nothing in it.
- An inventory, or the list of the certificates, takes an hour at most, unless the program gives it
  another time limit. If the server has not ended its list by then, it is an error; if it has, the
  objects that were not read yet are listed with their error.
- The policies of a KMIP server are read page after page, if it gives some at a time. If it does not give them
  all, or nobody can tell, the policies are unavailable. Before, they were only when the server said that it
  had more.
- If the server says how many objects there are, an inventory no longer asks for a page after the
  last one.

### Fixed

- The text of what the library refuses in the middle of a task (a rotation, a migration, a
  re-encryption, a renewal, a dual signature) ends in `(the call had sent others before)`: the
  requests before it were sent.
- `kmip_error_nothing_was_sent` is false for the `kmip_error` of a request that the hook of the program
  refuses in the middle of a task, when others were sent before. It was true.
- The certificate of a renewal for a new public key is compared, by the key inside it, with that
  public key as the server gives it. If the server does not give the public key, its own
  *Certificate Link* says which certificate it is.
- A certificate is not renewed for a key pair whose public or private key is *Compromised* in the
  server.
- The messages about a key, a policy or a certificate (errors, problems, findings, the changes of a
  store and the lines of the log) are one line each, whatever a server, a policy or a request
  has in them: what would break the line is written as an escape.
- A version that a server pushes, of a policy that is not in its list, is not kept by the store if
  it can never be put in force.
- With `KMIP_AGILITY_UNAVAILABLE_REFUSE`, a version pushed whose serial cannot be written makes the guards refuse, as one
  that is read does: the policies are unavailable until it can.
- The processes of one program may keep their serials in the same file: each takes nothing older
  than what the others took, and keeps the higher ones that they wrote. They take turns with the file `<path>.lock`.
- If a file in a folder of policies is replaced with a pipe while the folder is read, nothing
  waits for it.
- Reading a policy, writing a CBOM, and rotating, migrating or renewing take time in proportion to
  what is read: each type of a field is looked for once, and long lists are not compared one by one.
- The header says that `identity`, `cn` and `why`, in what a central server knows of its clients, are
  texts of the clients.
- The answers to a batch are counted as they are made: a batch whose answers do not fit in the
  response stops there.
- The answer of a program to a check has at most 1024 connections and 1024 recipes in each, the
  answers of all of them have 16 MiB at most, and why a program refuses the question is cut at 500
  characters.
- At most eight checks left in the state folder are asked at once: the others wait.
- A central server removes from `checks/` only its own questions and answers, and nothing if `checks`
  is a link.
- The journal, the history, and the questions and answers of a check are read only if they are
  files, and up to a size. What is not a file is an error at once.
- What a central server logs and `validate` says of a file or of a policy is one line, with the
  control characters of its name escaped.
- A policy file that is gone, or that says another name now, is no longer among the problems of a
  central server.
- A version whose serial is below that of the version published last is never published, whatever its
  identifier is.
- A central server keeps the reports of 256 connections that ended. When there are more, it
  forgets first those of connections that never listened for policies, and last the newest one of
  each program.
- A store told to refuse without its policies does so too when its connection to the central server
  opens and is lost before the server says anything.
- A file written whole (the serials a store remembers, a policy, the status) is there after a power
  cut: its folder is written to the disk too.
- `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` are not read in a program with more rights than who started it: one that is
  setuid or setgid, or whose file has capabilities. Such a program turns its logs on by itself
  ([docs/diagnostics.md](../../docs/diagnostics.md#the-librarys-logs)).
- A store of a central server that the program let go ends its connection when it has answered the
  request that the server sent.
- On a server of KMIP 3.0 whose links say the *Name* of the object they lead to (a *Name
  Reference*), a certificate can be renewed, a key or a pair migrated or rotated, and what two
  keys signed verified. The name was taken for an identifier, and no object was found, or the
  signature was given and then refused. The object that has that *Name* is looked for now, with
  a *Locate*.
- A program may unload the library (`dlclose`) while a thread that called it is alive: the library stays in
  memory once it was used. With OpenSSL inside, the program ended when that thread did.
- The name of the server is looked for in the same places of its certificate with every version of OpenSSL.
  With OpenSSL 4.1 or later, a certificate that has it only in the *Common Name* was refused, and with an older
  one it was not.
- A certificate renewed with an *Activation Date* to come among its attributes waits for it, as with
  an offset: it was activated at once, or said not to be valid yet.
- A new certificate that ends before it begins does not take the names of the old one.
- The name that the new key or certificate has until it takes the final one (`-migrating`,
  `-renewing`) is also taken away if the server had already given it the final one.
- A migration of a pair that goes on looks at the new public key too before it changes anything, and
  fails as unfinished if it is not what the recipe says or is linked to another key.
- The inventory leaves out a rule whose `when` names a field, inside an attribute, that the key does
  not have. Before, if anything else was not known, it said that it could not tell whether the key
  was allowed.
- A central server answers *Response Too Large* to a request with a negative *Maximum Response Size*. It was
  taken as if the request gave none.
- A central server refuses an operation that the version of the message does not have in the answer to that
  operation alone. The whole batch was answered with one error, even if some of it had been done.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the archives for macOS and Windows is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).

### Fixed

- The archives for macOS and Windows have the licence of the OpenSSL inside,
  `LICENSE-OpenSSL.txt`. Those of the versions before, from 1.0.0 on, did not.
- A central server lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at.

## [1.5.0] - 2026-12-27

### Added

- What each identifier of a result is, a text or a *Reference* of KMIP 3.0, also in the
  JSON of a rotation, a migration, an inventory, the certificates and a renewal: a number
  next to each, with its name and `_kind`.
- `crl_pem`, in the options of a connection: the revocation lists in memory, as in
  `kmipkit_c`.
- `kmip_agility_connection.connect`, with its `connect_user`: a function of the program
  that a store calls for each connection it opens, and that gives the options of that
  moment with `kmip_agility_connecting_use`, or says with
  `kmip_agility_connecting_fail` why there is none. A password, a certificate in memory
  or a host can change while the store lives, and so can those of
  `kmip_agility_store_check_with`.
- The connection of a store and of the reading of a server takes `kmip_options.signature_algorithms`
  and `kmip_options.crl_file` (kmipkit_c 1.5.0): the signature algorithms of TLS, and the lists that say
  whether the server's certificate was revoked.
- The check of a policy against a server knows what Cosmian KMS 5.31.0 makes: what it did
  with 5.30.0, and ML-KEM-512, ML-KEM-1024, ML-DSA-44 and ML-DSA-87. Of the PQCToday KMIP
  server it knows the pairs of Ed25519, Ed448, X448, ML-KEM, ML-DSA and SLH-DSA too.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: the ABI is number 2 (`KMIP_AGILITY_ABI_VERSION`), and the library
  `libkmipkit_agility_c.so.2` (macOS `libkmipkit_agility_c.2.dylib`): compile the program
  again with the headers of this release and of `kmipkit_c` 1.5.0.
- Breaking: each identifier is a `kmip_id`, its text and its kind, as in the core: the
  `unique_identifier` of `kmip_agility_created`, `kmip_agility_encrypted` and
  `kmip_agility_step`, the `public_key` of `kmip_agility_created`, `kmip_agility_step`,
  `kmip_agility_signature` and `kmip_agility_renewal`, and the `certificate` of
  `kmip_agility_renewal`. Pass it whole to the next request
  (`request.unique_identifier = key.unique_identifier`): a server of KMIP 3.0 may name its
  objects by a *Reference* and take nothing else back. Its text is `.text`, null for none.
  Look at each `printf`: to give one to `%s` compiles, with a warning (`-Wformat`), and
  does not print the text. Write `made.unique_identifier.text`.
  `identifier_kind`, `public_key_kind` and `certificate_kind` are gone: write
  `encrypted.unique_identifier.kind`.
- Breaking: `kmip_agility_step_identifier_kind` is gone: read `step.unique_identifier.kind`.
- Breaking: `kmip_agility_key` fills a `kmip_agility_step`, as `kmip_agility_rotate` does,
  and not a `char *`: start it with `KMIP_AGILITY_STEP_INIT`, read its `unique_identifier`,
  and free it with `kmip_agility_step_free`.
- Breaking: `kmip_agility_error_named`, `kmip_agility_error_replaced` and
  `kmip_agility_error_waiting` give a `const kmip_id *`: the text is `->text`.
- `kmip_agility_store_free` may be called by the own listener of the store: nothing is
  waited for there. Before, it waited for itself.
- Breaking: `https_path` turns HTTPS on by itself, as in Rust.
  A path without `https` was ignored, and the messages went as TTLV over TLS. A
  program that sets it and wants TLS takes it out.
- Breaking: the `kmip_options` of a store follow `kmipkit.h` 1.5.0: a `kmip_retry` of no
  `attempts` with another field given is refused, and one version in `versions` is asked
  of the server; `version` fixes one without asking.
- `options.vendors` with a product the library does not know is refused with the name as
  the program wrote it, and not in lower case.

### Fixed

- The pairs of a server of KMIP 3.0 that names its objects by a *Reference*, and takes
  nothing else back, can be rotated, migrated and verified, and their certificates
  renewed. It failed, with no key made: the other key of the pair is found by a link, and
  was asked for with an *Identifier*. It is named as the key that has the link is.
- A central server is no longer told why a program cannot read its policies, only that it
  cannot: the reason may be a text of the program's own, or name a file or a host of it.
  It is still in the program's error and in its logs.
- If OpenSSL fails to make the SHA-256 that tells one version of a policy from another, the policy
  is not taken and the error says why; what was in force stays. The failure was ignored, and a new
  version could pass for the old one.

## [1.3.0] - 2026-12-27

### Added

- The connection of a store and of the reading of a server takes
  `kmip_options.header_fields` (kmipkit_c 1.4.0): the fields of the request
  header a program says.
- `kmip_agility_inventory_cbom` writes the CBOM of an inventory with the certificates that
  `kmip_agility_certificates` gave, each with its subject, issuer, dates, the algorithm
  of its signature and its public key (docs/agility.md, "The certificates in the CBOM").
  `kmip_agility_inventory_export` is as before.
- `kmip_agility_inventory_without_policies` reads the keys of a server without a guard:
  its JSON has no `made_under`, `policies`, `recipe`, `today` nor `due`. For a program
  that sends the requests itself, `kmip_agility_inventory_start`.
- The JSON of a certificate has `signature_algorithm`, `key_algorithm` and `key_length`.
- `kmip_agility_policy_recipe` gives what a recipe says: what it makes, its attributes
  and its `rotate_every`. `kmip_agility_policy_under` limits a policy with another, the
  floor. `kmip_agility_signing_key_sign_with` signs a policy with another digest than
  SHA-256.
- A central server takes its certificate and its key from memory, in PEM or in a PKCS#12
  archive, an encrypted key with its passphrase, and the authorities of the clients from
  memory (`kmip_agility_central_options`: `certificate_pem`, `key_pem`, `pkcs12`,
  `pkcs12_password`, `key_passphrase` and `ca_pem`).
- A store reads its policies from a KMIP server, and a central server's administrator
  checks a KMS, over any connection the core can make: `kmip_agility_connection.options`
  takes the whole `kmip_options` of `kmip_connect` (HTTPS, JSON, XML, a certificate from
  memory or in PKCS#12, a user name and a password, and the rest).
- `kmip_agility_central_clients` gives what a central server knows of each connection: from
  where it connected, whether it listens, and the *Unique Identifier* of the version of each
  policy it was sent, with its answer.
- `kmip_agility_central_policies` gives the policies of a central server, by name, and the
  *Unique Identifier* of the version of each.
- A central server takes the other settings of a listener (`kmip_agility_central_options`:
  `timeout_ms`, `accept_timeout_ms`, `max_message_size` and `max_depth`), and a negative
  `message_timeout_ms` is no bound for a whole message.
- `kmip_agility_status_has_trouble` says whether something in the status of a central server
  needs a person.
- The key to verify, to decrypt or to renew with, and the certificate to renew, may be a
  *Reference* of KMIP 3.0: `identifier_kind` of `kmip_agility_encrypted`, `public_key_kind` of
  `kmip_agility_signature`, and `certificate_kind` and `public_key_kind` of
  `kmip_agility_renewal`. The two first also say it of what a task gives.

### Fixed

- `kmip_agility_steps_next`, told that a request failed, ends with the error the
  procedure makes of that failure when it makes one of its own, which says what to do
  (the link to take away before a certificate is renewed again): it ended with
  `KMIP_AGILITY_STATUS_SENDING` whatever the error was.
- `kmip_agility_renew_certificate` with a server that writes the link between a certificate and its key on
  the key only: when that key could not be read (a connection that drops), the new
  certificate was said not to be of the key asked for, as if it were of another. It is
  now said that the key could not be read, and the renewal goes on when asked again.
- The `"error"` of a certificate read again when its renewal ends is of what
  was read last: a *State* that could not be read and now is, is no longer told, and a
  value that is not an X.509 certificate is told also when the *State* cannot be read.
  A certificate OpenSSL reads only in part is told with nothing of what it says.
- A certificate whose *State* the server gives and cannot be read is not renewed:
  it may be *Compromised*, and it was renewed with the same key. The error is
  `KMIP_AGILITY_STATUS_NOT_KNOWN`. Such a *State*, also of the certificate that replaces
  another, is told in the `"error"` of the certificate:
  it was taken for one the server does not say.
- Two signatures of the same data are decided by one version of the policies, that in force when
  it is asked for. A refresh between the look at one key and at the other could let sign a pair
  that no version of the policies has. A re-encryption, the same.
- An identifier that a server of KMIP 3.0 writes as a *Reference* goes back to it as one, and
  not as an *Identifier*: `kmip_agility_step_identifier_kind`,
  which is new, says it for a program that sends the requests itself.
- A policy with a zero character (`"\0"`) in its name, or in that of a recipe or a rule, is not
  valid. C and the languages over it read another name, U+FFFD in its place, which could be that
  of another recipe.
- The limit of TLS handshakes from one address of a central server counts an IPv6 one by
  its network of 64 bits: a machine has all the addresses of its own, and with them could
  take every handshake.

## [1.2.0] - 2026-12-24

### Added

- `kmip_agility_certificates` gives the certificates of a server as JSON and
  says which end within a time, and `kmip_agility_renew_certificate` renews
  one, with `kmip_agility_renewal` (docs/certificates.md). Neither needs a
  guard. For a program that sends the requests itself,
  `kmip_agility_certificates_start` and `kmip_agility_renewal_start`. A renewal
  may have a new problem, `KMIP_AGILITY_PROBLEM_NOT_AS_REPLACED`.
- `KMIP_AGILITY_RENEWING_SUFFIX`: what is added to the name of a certificate while
  its renewal has a *Certify* make the new one.

### Fixed

- With `KMIPKIT_LOG`, a line is written without a lock. A process made with `fork`
  while another thread wrote one waited for ever at its own first line.
- A policy judged a key that comes wrapped (*Register*, *Import*) by the algorithm
  of the key that wraps it too, if its *Key Wrapping Data* names one: a rule that
  allows only AES keys refused an AES key wrapped with RSA. Now a rule with
  `operations` or `object_types`, the `when` of any rule and a `fill` look at the
  algorithm of the key only. A rule with neither still looks at both
  ([docs/agility/policy-format.md](../../docs/agility/policy-format.md#where-a-field-is-looked-for)).
- On Windows, what `kmip_agility_deprecate`, `kmip_agility_restore`, a central
  server (`status.json`) and `remember_serials` write does not fail at once if
  another program (a reader, an editor, an antivirus) has the file open: the
  replacing is tried for a second.
- The inventory of a server that gives other identifiers with each page of a
  *Locate* never ended. More than 1,048,576 objects of one type are now an error.

## [1.1.0] - 2026-12-23

### Added

- The inventory says whether each key resists a quantum computer
  (`quantum_safe`), and `kmip_agility_inventory_export` writes it as CSV or
  as a CycloneDX 1.6 CBOM.
- `kmip_agility_central_options.cipher_list`, `cipher_suites` and
  `minimum_tls_version` (at the end of the structure): the cipher suites of
  TLS 1.2 and of TLS 1.3 the central server accepts and the oldest TLS it
  accepts, as `kmip_listener_options` has them. Left at 0 or null, it
  behaves as before: TLS 1.2 or later with the cipher suites of Mozilla's
  "intermediate" configuration. The ABI is still 1; an older library
  ignores the three fields.
- `kmip_agility_central_options.message_timeout_ms` (at the end of the
  structure): how long a whole message may take on a connection of the
  central server, however its bytes are spread; 0 is 120 s. Without it,
  whoever sent a byte now and then held a connection for ever. An older
  library ignores it.

### Changed

- A structure of options larger than this library's (from a program built
  with a newer header) is refused with `KMIP_STATUS_INVALID_ARGUMENT` if it
  sets a field this library does not know: it was ignored without a word. One
  that leaves it at zero works as before.

### Fixed

- A policy taken away while an earlier push of it was still on its way from
  the central server was applied again until the program was told of the
  withdrawal. A push of a policy the server did not give at the last read is
  now checked against what it gives.
- A structure the library reads (options, a connection, a task) from a
  program built with an older header, smaller than the library's own, is read
  as far as its `size` says and the rest taken as not given, as `kmipkit_c`
  does. It would have been refused ("size is not set"), and this is the first
  release in which one of them grows.

## [1.0.1] - 2026-12-18

### Fixed

- A push of the central server that comes late, after a refresh already read
  a newer version of the policy, no longer brings the older version back
  until the next push: the store asks the server again.

## [1.0.0] - 2026-12-17

The first release of the C library of crypto-agility, `kmipkit_agility_c`:
policies kept outside the program, applied to every request of a client before
it leaves ([what it is](https://github.com/garaguv/KMIPKit/blob/c-agility-v1.0.0/docs/agility.md), [in
C](https://github.com/garaguv/KMIPKit/blob/c-agility-v1.0.0/docs/c/agility.md)). The ABI is **1** (`KMIP_AGILITY_ABI_VERSION`). A
program links `kmipkit_c` 1.0.0 (ABI 1), or a newer one of that ABI, too.

### Added

- Policies (`kmip_agility_policy_*`), with signing and trusted keys, and the
  guard (`kmip_agility_guard_*`), which applies them through the request hook
  `kmip_agility_hook`, with its findings and its mark.
- Keys by recipe and by name: `kmip_agility_create_key`, `kmip_agility_key`,
  `kmip_agility_rotate`, `kmip_agility_rotate_if_due` and
  `kmip_agility_inventory`.
- Migration to another algorithm or length: `kmip_agility_migrate`,
  `kmip_agility_reencrypt`, `kmip_agility_sign_dual` and
  `kmip_agility_verify_dual`.
- The store (`kmip_agility_store_*`): policies from a folder, a KMIP server or
  a central server, kept up to date while the program runs.
- The central server (`kmip_agility_central_*`) and its commands
  `kmip_agility_validate`, `kmip_agility_deprecate` and `kmip_agility_restore`.
- Whether a KMS can make the keys of a policy, before it is published:
  `kmip_agility_policy_check`, `kmip_agility_central_check` and
  `kmip_agility_check_with_server`.
- `kmip_agility_guard_start`, `kmip_agility_steps_next` and
  `kmip_agility_steps_answer`: the same procedures a request at a time, for a
  binding or an asynchronous client.
- Archives for Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows
  (x86-64), with the header, the shared and the static library and
  `kmipkit_agility.pc`.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/c-agility-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.1.0
[1.0.1]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.0.1
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.0.0
