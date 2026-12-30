# Changelog: `kmipkit-agility`

All notable changes to the crate `kmipkit-agility` (`crates/kmipkit-agility`)
are written here. The format is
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

- `CentralBuilder::max_connections_per_client`, and `--max-connections-per-client` in
  `kmipkit-agility-server`: how many connections of a central server may be open at once with
  one Common Name, 256 by default.
- `--max-message-size` in `kmipkit-agility-server`: the largest answer to a check that it reads.
- `--crl-file` in `kmipkit-agility-server`: the revocation lists that the certificate of each client
  is looked for in. A program that embeds the server gives them to its `ListenerConfig`.
- `Status::written`, and `written` in `status.json`: when the server wrote it. It writes it every 10
  seconds, also with nothing new to say.
- `--state` in the commands `deprecate` and `restore`: where the journal of the server is, if it is
  not in its default place.
- `InventoryOptions::time_limit`: how long an inventory, or the list of the certificates, may take in
  all. An hour by default, and with zero; `Duration::MAX`, for as long as it takes.
- `OldKey` and `ReencryptOptions::old_keys` (`old_key`): the old keys whose data is encrypted
  again, each with the *Cryptographic Parameters* of its data. The key and the parameters that the
  data says have to be those of one of them.
- `--client-name` and `--max-message-items` in `kmipkit-agility-server`: the names, one of which the
  certificate of a client has to be for, and the largest number of items a message of a client may
  have ([its options](../../docs/agility/central-server.md#running-it)).
- `Inventory::to_json` and `CertificateInventory::to_json`: what the C library gives its callers
  ([its format](../../docs/agility.md#the-reports-as-json)).

### Changed

- Breaking: a key that the server says is not *Sensitive*, or is *Extractable*, where its recipe
  says `Sensitive: true` or `Extractable: false`, is not what the recipe says: a rotation
  refuses it and a migration makes another, since *Re-key* gives the new key what the old one
  has. A key whose server does not say it is rotated as before.
- Breaking: `Guard::reencrypt` decrypts data only of the key in use, or of one it replaced as the
  links of the server say, up to 64 back, and with a tag of 12 bytes at least that the server
  checks. Other data is refused, with an error of the kind `Refused`, and no *Decrypt* is sent: give its key, with
  the *Cryptographic Parameters* of its data, in `old_keys`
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
- Breaking: what a rotation, a migration, a re-encryption, a renewal, a dual signature, an inventory or
  `Guard::key` refuses once it has asked the server something is an `Error::LaterRequest`, with the
  error of before inside. So is what a `KeyError` other than `Client` becomes when it is made an `Error`,
  but for a `NotVerified` refused before any request, as its new field `nothing_was_sent` says: an
  `Error::Refused` alone.
  `Error::nothing_was_sent` is false for an `Error::LaterRequest`; it was true. `kind` answers as before, and a `match` on the
  variant looks at `cause()`.
- Breaking: a central server closes a new connection of a client that has 256 open. The copies of a
  program that share a certificate are one client: with more than some 200, raise
  `max_connections_per_client`.
- Breaking: a central server reads messages of 64 KiB at most, and of 16,384 items. Only the answer to a
  check may be larger: as the `limits` of its `ListenerConfig` say, and 2 MiB without them
  (`DEFAULT_MAX_MESSAGE_SIZE`), as in `kmipkit-agility-server` and in the other languages. It was 16
  MiB. The largest that the library sends has 1 MiB.
- Breaking: `Status::has_trouble`, and the command `status`, say that there is trouble if the server
  has not written the status for 60 seconds: it does not run, or cannot write its state folder.
- Breaking: `deprecate` and `restore` refuse a file older than the version published last, as the
  journal of the server says.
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
- A `timeout`, a `message_timeout` or an `accept_timeout` of zero in the `ListenerConfig` of a
  central server is the default, as every other setting of it at zero and as in the other
  languages. The first two were refused, and with the third a thread was always busy.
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
- `kmipkit-agility-server` writes each line of its log on one line, with its control characters
  escaped, and cuts it at 8192 characters. Its command `status`
  reads 64 MiB of `status.json` at most.
- An inventory, or the list of the certificates, takes an hour at most, unless the program gives it
  another time limit. If the server has not ended its list by then, it is an error; if it has, the
  objects that were not read yet are listed with their error.
- The policies of a KMIP server are read page after page, if it gives some at a time. If it does not give them
  all, or nobody can tell, the policies are unavailable. Before, they were only when the server said that it
  had more.
- If the server says how many objects there are, an inventory no longer asks for a page after the
  last one.

### Fixed

- On a server of KMIP 3.0 whose links say the *Name* of the object they lead to (a *Name
  Reference*), a certificate can be renewed, a key or a pair migrated or rotated, and what two
  keys signed verified. The name was taken for an identifier, and no object was found, or the
  signature was given and then refused. The object that has that *Name* is looked for now, with
  a *Locate*.
- A listener of changes (`Store::on_change`) that closes the store, or takes itself away, is told nothing more: it
  was told the rest of the changes of that refresh.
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
- With `WhenUnavailable::Refuse`, a version pushed whose serial cannot be written makes the guards refuse, as one
  that is read does: the policies are unavailable until it can.
- The processes of one program may keep their serials in the same file: each takes nothing older
  than what the others took, and keeps the higher ones that they wrote. They take turns with the file `<path>.lock`.
- If a file in a folder of policies is replaced with a pipe while the folder is read, nothing
  waits for it.
- Reading a policy, writing a CBOM, and rotating, migrating or renewing take time in proportion to
  what is read: each type of a field is looked for once, and long lists are not compared one by one.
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
- A store of a central server that the program let go ends its connection when it has answered the
  request that the server sent.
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

- It needs `kmipkit` 1.5.1.

### Fixed

- A central server lets in a client that comes back with a TLS ticket of its last connection: it was
  refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at.

## [1.5.0] - 2026-12-27

### Added

- `Guard::clear_listener` and `Store::clear_listener` take away the function given to `on_finding`
  or `on_change`, as the other languages can.
- The function `identifier_kind` says what an identifier is as the C library does, and the
  JSON of `Steps` has it next to each identifier (`unique_identifier_kind`).
- `Guard::on_new_key`: a function that is told the new key of a rotation or a migration
  as soon as the server has made it, for a future that is dropped before its end.
- The check of a policy against a server knows what Cosmian KMS 5.31.0 makes: what it did
  with 5.30.0, and ML-KEM-512, ML-KEM-1024, ML-DSA-44 and ML-DSA-87. Of the PQCToday KMIP
  server it knows the pairs of Ed25519, Ed448, X448, ML-KEM, ML-DSA and SLH-DSA too.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: a `Store` that is dropped goes on while one of its guards, a clone of it
  or its hook is in use, and ends with the last of them, as in the other languages.
  Before, it stopped at once, and its guards kept a policy that nobody read again. To
  stop it with guards in use, write `store.close()`, which is new; a listener of the
  store may call it.
- It needs the `kmipkit` of the same release, whose responses have one more field,
  `message_extensions`.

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

- `Inventory::cbom_with` writes the CBOM with the certificates that `certificates` gave,
  each with its subject, issuer, dates, the algorithm of its signature and its public
  key (docs/agility.md, "The certificates in the CBOM"). `Inventory::cbom` is as before.
- The functions `inventory` and `inventory_async`, and `Steps::inventory`, read the
  keys of a server without policies and without a `Guard`: nothing is said of them
  (`MadeUnder::NotAsked`, `RulesToday::NotAsked`).
- `InventoryCertificate` says `signature_algorithm`, `key_algorithm` and `key_length`.
- `ClientReport::to_json` writes what a central server knows of a connection, as the C
  library gives it.
- `Policy::check_async` is `Policy::check` with the asynchronous client (feature `tokio`).
- `Step::reference` says whether the identifier of a step is a *Reference* of KMIP 3.0.

### Changed

- The policies for NIST SP 800-57 and PCI DSS of the repository refuse new DSA keys: FIPS
  186-5 approves DSA only to verify what was signed before. To register an old DSA public
  key, add DSA to your copy (docs/agility/packs.md).

### Fixed

- The limit of TLS handshakes from one address of a central server counts an IPv6 one by
  its network of 64 bits: a machine has all the addresses of its own, and with them could
  take every handshake.
- `Steps::next`, told that a request failed, ends with the error the procedure makes
  of that failure when it makes one of its own, which says what to do (the link to take
  away before a certificate is renewed again): it ended with `StepsError::Sending`
  whatever the error was, once a request had failed.
- `renew_certificate` with a server that writes the link between a certificate and its key on
  the key only: when that key could not be read (a connection that drops), the new
  certificate was said not to be of the key asked for, as if it were of another. It is
  now said that the key could not be read, and the renewal goes on when asked again.
- `InventoryCertificate::error` of a certificate read again when its renewal ends is of what
  was read last: a *State* that could not be read and now is, is no longer told, and a
  value that is not an X.509 certificate is told also when the *State* cannot be read.
  A certificate OpenSSL reads only in part is told with nothing of what it says.
- A certificate whose *State* the server gives and cannot be read is not renewed:
  it may be *Compromised*, and it was renewed with the same key. The error is
  `KeyError::NotKnown`. Such a *State*, also of the certificate that replaces
  another, is told in `InventoryCertificate::error`:
  it was taken for one the server does not say.
- Two signatures of the same data are decided by one version of the policies, that in force when
  it is asked for. A refresh between the look at one key and at the other could let sign a pair
  that no version of the policies has. A re-encryption, the same.
- A policy with a zero character (`"\0"`) in its name, or in that of a recipe or a rule, is not
  valid. C and the languages over it read another name, U+FFFD in its place, which could be that
  of another recipe.
- A listener of findings that panics is logged at `error`, as `a listener of findings failed;
  the request goes on`, and that is what the request does: the panic went on to the program that
  sent it. One of changes was logged already, and now is as `a listener of changes failed; the
  store goes on`.
- A limit of 0 in the `ListenerConfig` of a central server is its default, as in the
  options of a `Client`: it refused every message.
- Zero is the default of each time and number, as in the other languages, and not the smallest
  value: `StoreBuilder::every` (no periodic refresh; it was one every 10 ms) and
  `reconnect_between`, `CentralBuilder::every`, `ping_every`, `handshakes`,
  `handshakes_per_address`, `handshake_timeout` and `max_connections`, and
  `InventoryOptions::page_size` (500; it was 1).

## [1.2.0] - 2026-12-24

### Added

- `certificates` reads the certificates of a server and says which end within a
  time (`InventoryCertificate::expiring`), and `renew_certificate` renews one:
  for the same key pair (*Re-certify*), or for a new one or with a PKCS#10
  request (*Certify*). The new certificate is compared with the old one
  (before it takes its names with *Certify*; with *Re-certify* the server has
  moved them by then), the old one is neither revoked nor destroyed, and a
  renewal that stopped goes on when it is called again. Neither needs a policy.
  Also `certificates_async`, `renew_certificate_async`, `Steps::certificates`,
  `Steps::renew_certificate` and the problem `NotAsReplaced` (docs/certificates.md).
- Policies for standards, to copy and start from: PCI DSS v4.0.1, NIST SP
  800-57 Part 1 Rev. 5, CNSA 2.0 and Spain's ENS. They are files of the
  repository (docs/agility/packs.md), not a call of the crate.

### Fixed

- A policy judged a key that comes wrapped (*Register*, *Import*) by the algorithm
  of the key that wraps it too, if its *Key Wrapping Data* names one: a rule that
  allows only AES keys refused an AES key wrapped with RSA. Now a rule with
  `operations` or `object_types`, the `when` of any rule and a `fill` look at the
  algorithm of the key only. A rule with neither still looks at both
  ([docs/agility/policy-format.md](../../docs/agility/policy-format.md#where-a-field-is-looked-for)).
- On Windows, what `deprecate`, `restore`, a central server (`status.json`)
  and `remember_serials` write does not fail at once if another program (a
  reader, an editor, an antivirus) has the file open: the replacing is tried
  for a second.
- The inventory of a server that gives other identifiers with each page of a
  *Locate* never ended. More than 1,048,576 objects of one type are now an error.

## [1.1.0] - 2026-12-23

### Added

- The inventory says whether each key resists a quantum computer
  (`InventoryKey::quantum_safe`), and `Inventory::csv` and `Inventory::cbom`
  write it as CSV and as a CycloneDX 1.6 CBOM. A key of a cipher of 128 bits
  or more does, as NIST reads it ([docs/agility.md](../../docs/agility.md)).
- `kmipkit-agility-server --message-timeout`: how long a whole message may
  take on a connection, however its bytes are spread; 120 s by default. The
  `CentralServer` of the crate takes it from its `ListenerConfig`. Without
  it, whoever sent a byte now and then held a connection for ever.
- `kmipkit-agility-server --minimum-tls-version`, `--cipher-list` and
  `--cipher-suites`: the oldest TLS the server accepts and the cipher suites
  of TLS 1.2 and of TLS 1.3. Without them it behaves as before.

### Fixed

- A policy taken away while an earlier push of it was still on its way from
  the central server was applied again until the program was told of the
  withdrawal. A push of a policy the server did not give at the last read is
  now checked against what it gives.

## [1.0.2] - 2026-12-18

### Fixed

- A push of the central server that comes late, after a refresh already read
  a newer version of the policy, no longer brings the older version back
  until the next push: the store asks the server again.

## [1.0.1] - 2026-12-17

### Fixed

- The feature `tokio` alone did not compile, for a reason of `kmipkit` 1.0.0, nor
  did docs.rs make the documentation of the crate: it asks for `kmipkit` 1.0.1.

## [1.0.0] - 2026-12-17

The first release of crypto-agility for KMIPKit: policies kept outside the
program, applied to every request of a client before it leaves ([what it
is](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility.md), [in Rust](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/rust/agility.md)). It needs
`kmipkit` 1.0.0. The format of a policy file is settled: a file with
`format: 1` is read the same way by every later version.

### Added

- `Policy`: a YAML file ([its format](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility/policy-format.md),
  [samples](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility/samples.md)) with **recipes**, how each kind of
  key is made, and **rules** on any field of any operation, by the names of the
  specification (`allow`, `deny`, `warn`, `require`, `fill`). It is read
  strictly and checked whole.
- `Guard`: a set of policies applied through the client's request hook, in
  `Mode::Enforce`, `Mode::Warn` or `Mode::Off` (the default). What it does is
  logged and given to `Guard::on_finding`.
- Keys by recipe and by name: `Guard::create_key`, `Guard::key`,
  `Guard::rotate` and `Guard::rotate_if_due` (`rotate_every` of the recipe),
  and `Guard::inventory`, which says under which policies each key was made and
  whether the rules would allow it today. The guard writes that mark in each
  object made under its policies. None of them destroys or revokes a key.
- Migration to another algorithm or length: `Guard::migrate`,
  `Guard::reencrypt`, and two signatures of two algorithms with
  `Guard::sign_dual` and `Guard::verify_dual`.
- `Store`: policies read from a folder, from *Opaque Objects* of a KMIP server
  or from a central server, kept up to date while the program runs, each new
  version checked before it is in force; a floor no policy can lower; and what
  to do when the policies cannot be had (`WhenUnavailable`).
- The central server of policies, `CentralServer` and the program
  `kmipkit-agility-server`: it speaks KMIP, gives each program the policies
  that `clients.yaml` assigns to the name of its certificate, pushes each new
  version, and keeps the history of what it published. Its commands `validate`,
  `deprecate`, `restore`, `status` and `check` are functions too.
- Signed policies, optional (`SigningKey`, `TrustedKey`,
  `StoreBuilder::signed_by`): an older version cannot come back.
- Whether a KMS can make the keys of a policy, before it is published:
  `Policy::check`, `Store::check_with` and `CentralServer::check`.
- With the feature `tokio`, the calls that send requests have an `_async` form.
  `Guard::steps` gives them a request at a time, for a client of another
  language.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/rust-agility-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.1.0
[1.0.2]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.2
[1.0.1]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.1
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.0
