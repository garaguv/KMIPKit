# Changelog: `kmipkit-agility` for Java

All notable changes to the Java package of crypto-agility,
`io.github.kmipkit:kmipkit-agility` (`bindings/java-agility`), are written
here. The format is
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

- `CentralServer.Builder.maxConnectionsPerClient`: how many connections of a central server may be
  open at once with one Common Name, 256 by default.
- `CentralStatus.written`: when a central server wrote its status. It writes it every 10 seconds,
  also with nothing new to say.
- `Guard.inventory`, `Inventory.read` and `Certificates.list`, and those over a pool, take a
  `timeLimit` after the `pageSize`: how long it may take in all. An hour without it, and with null
  or zero; negative, for as long as it takes. It needs `kmipkit_agility_c` 1.6.0.
- `OldKey` and `ReencryptOptions.oldKeys`: the old keys whose data is encrypted again, each with
  the *Cryptographic Parameters* of its data. The key and the parameters that the data says have
  to be those of one of them.
- The function that gives each connection of a store, or of a check, may give a client of the program,
  with its trace, its request hook, its credentials and its transport, as in Rust. In C it is
  `kmip_agility_connecting_client`. In the other languages the options of a store may also have a
  trace and a request hook, which were refused.
- The defaults of a store and of a central server as constants, as in Rust.
- The logs of crypto-agility go where those of the library go, by the same call of the program, with the
  target `kmipkit::agility`. Only the environment turned them on before
  ([the library's logs](../../docs/diagnostics.md#the-librarys-logs)).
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
- The report of a KMS, the answer of a program to a check, and what a central server knows of a
  connection have their JSON: the same document in every language
  ([its format](../../docs/agility.md#the-reports-as-json)).
- `Steps`: the tasks of crypto-agility a request at a time, for a program that sends the requests its
  own way ([a task a request at a time](../../docs/agility.md#a-task-a-request-at-a-time)). Each
  task has its own, such as the one that rotates a key by its name. It was only in Rust and C.

### Changed

- Breaking: the library inside the jar comes before one installed on the system, which is the last
  looked for. A program that uses the installed one names it, with
  `-Dkmipkit.agility.library.path` or `KMIPKIT_AGILITY_LIBRARY`
  ([docs/java/agility.md](../../docs/java/agility.md#building-and-running)).
- Breaking: in a program with more rights than who started it (setuid, setgid, or a file with
  capabilities) `KMIPKIT_AGILITY_LIBRARY` is not read: whoever started it chose its environment.
  The property `kmipkit.agility.library.path` serves there.
- Breaking: an empty list of trusted keys is an `IllegalArgumentException` in
  `Store.Builder.signedBy`, `CentralServer.Builder.signedBy` and `Admin.validate`. To
  ask for no signature, do not call `signedBy`, and give null to `Admin.validate`, which
  takes it from this version on: write `Admin.validate(folder, clients, null, state)` where
  there was a `List.of()`.
- Breaking: a central server reads messages of 64 KiB at most, and of 16,384 items. Only the
  answer to a check may be larger: `CentralServer.Builder.maxMessageSize` says how much, 2 MiB if
  it is not given or is 0. The largest that the library sends has 1 MiB.
- Breaking: a central server closes a new connection of a client that has 256 open. The copies of
  a program that share a certificate are one client: with more than some 200, raise that limit.
- Breaking: `CentralStatus.hasTrouble` is true also for a status that was written over 60
  seconds ago: the server does not run, or cannot write its state folder.
- Breaking: a policy is not deprecated nor restored from a file older than the version published
  last, as the journal of the server says.
- Breaking: a key that the server says is not *Sensitive*, or is *Extractable*, where its recipe
  says `Sensitive: true` or `Extractable: false`, is not what the recipe says: a rotation
  refuses it and a migration makes another, since *Re-key* gives the new key what the old one
  has. A key whose server does not say it is rotated as before.
- Breaking: `Guard.reencrypt` decrypts data only of the key in use, or of one it replaced as the
  links of the server say, up to 64 back, and with a tag of 12 bytes at least that the server
  checks. Other data is refused, `REFUSED`, and no *Decrypt* is sent: give its key, with the
  *Cryptographic Parameters* of its data, in `oldKeys`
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
- The documentation says that `identity()` and `why()`, in the reports and in the status of a
  central server, are text that a program chose: escape it before a terminal or a log sees it.
- A central server closes a connection when the certificate of its client ends, as it refuses a new
  one.
- A central server reads what a client without a line in `clients.yaml` sends only up to 4 KiB, and
  keeps 32 connections of them open, all together. A few large messages at a time are decoded, over
  all the connections.
- A central server reads 256 MiB of its journal at most, has 8 checks under way at once, and cuts a
  problem in its status at 4,096 characters. A store keeps 4,096 bytes of why a version was refused.
- With `signedBy`, a central server warns if its state folder is in the folder of the policies, or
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
- `nothingWasSent()` is false for the exception of a request that the hook of the program refuses in the
  middle of a task, when others were sent before. It was true.
- The working directory is not searched for the library: the entries of `java.library.path` that
  are not whole paths are left out.
- The error of an identifier of a kind that a task does not take says the kind, and not the text
  of the identifier.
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
- With `Unavailable.REFUSE`, a version pushed whose serial cannot be written makes the guards refuse, as one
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

- The OpenSSL inside the jar, which macOS and Windows use, and Linux where the system has none, is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).

### Fixed

- A central server lets in a client that comes back with a TLS ticket of its last connection: it
  was refused. It gives no tickets now and keeps no sessions, so every connection makes a whole
  handshake, in which its certificate is looked at. The fix is in the native library, which the
  jar carries: one of your own has to be `kmipkit_agility_c` 1.5.1.

## [1.5.0] - 2026-12-27

### Added

- `Certificates.renew(client, id)` takes an `Id`, as `list` gives it.
- A policy store takes a function that gives its connection: `Source.kmip`,
  `Source.central` and `Store.checkWith` take a `Callable<Connection>` besides a
  `Connection`. The store calls it for each connection it opens, so a password, a
  certificate in memory or a host can change while the store lives. It needs
  `kmipkit_agility_c` 1.5.0.
- The check of a policy against a server knows what Cosmian KMS 5.31.0 makes: what it did
  with 5.30.0, and ML-KEM-512, ML-KEM-1024, ML-DSA-44 and ML-DSA-87. Of the PQCToday KMIP
  server it knows the pairs of Ed25519, Ed448, X448, ML-KEM, ML-DSA and SLH-DSA too.

### Changed

- Breaking: a cipher suite of TLS 1.3 that this OpenSSL does not have, misspelt or of an algorithm that its
  FIPS provider lacks, is refused by its name before connecting. Beside another that it had, it was
  passed over without a word: correct it, or take it out of the list.
- Breaking: it needs `kmipkit_agility_c` 1.5.0 or newer, whose ABI is 2, and refuses an
  earlier one when it loads it. The jar brings its own; a library of your own has to be of
  the same release or newer.
- Breaking: the identifiers of the results are an `Id` of `kmipkit`, and not a `String`:
  those of `Created`, `Rotated`, `InventoryKey`, `InventoryCertificate`, `Unfinished`, and what
  `Guard.key` and `keyAsync` return. Before, a server of KMIP 3.0 that names its keys with a
  *Reference* made `createKey` fail with the key made, and the other results did not say
  that it was one. Write `Id key = guard.key(client, name)`, and `key.text()` where a text
  is needed. The requests, `Certificates.renew` and `RenewOptions.publicKey` take the `Id`.
  Look for comparisons with a text: `id.equals("...")` still compiles, and is always false,
  as is `contains` of a collection of texts, and `get` of a map by text is always null. Use
  `id.text()`.
- Breaking: `InventoryKey` and `InventoryCertificate` have only their constructor with every
  field: those with fewer, of older versions, are gone.
- `Encrypted.of` takes the answer of an *Encrypt* whose key is a *Reference*, and says so
  in `reference()`: it refused it.
- Breaking: to cancel the future of a task over an `AsyncPool` that makes no key
  nor certificate (`keyAsync`, `inventoryAsync`, `Inventory.readAsync`,
  `Certificates.listAsync`, `reencryptAsync`, `signDualAsync`, `verifyDualAsync`)
  cancels the request under way too, and `cancel` returns `true`. Before, it waited
  for the answer. A program has nothing to write; one that counted on `false` and
  on waiting for the end takes the future as cancelled at once.
- Breaking: the own listener of a store may close it. Nothing is waited for there,
  and the last call in progress frees it. Before, it failed with an
  `IllegalStateException`. A program that counted on that error has to ask for it itself.
- Breaking: the checks for a `kmipkit_agility_c` older than 1.5.0 are gone, with their
  `UnsupportedOperationException`: the jar needs ABI 2, which no earlier library has. A program that caught it
  takes that out.

### Fixed

- The pairs of a server of KMIP 3.0 that names its objects by a *Reference*, and takes
  nothing else back, can be rotated, migrated and verified, and their certificates
  renewed. It failed, with no key made: the other key of the pair is found by a link, and
  was asked for with an *Identifier*. It is named as the key that has the link is.
- If OpenSSL fails to make the SHA-256 that tells one version of a policy from another, the policy
  is not taken and the error says why; what was in force stays. The failure was ignored, and a new
  version could pass for the old one.

## [1.4.0] - 2026-12-27

### Added

- `Inventory.cbom(certificates)` writes the CBOM with the certificates that
  `Certificates.list` gave, each with its subject, issuer, dates, the algorithm of its
  signature and its public key (docs/agility.md, "The certificates in the CBOM").
  `Inventory.cbom()` is as before.
- `Inventory.read` reads the keys of a server without policies and without a `Guard`:
  nothing is said of them (`MadeUnder.NOT_ASKED`, `RulesToday.Answer.NOT_ASKED`).
- `InventoryCertificate` says `signatureAlgorithm()`, `keyAlgorithm()` and `keyLength()`,
  and `CertificateInventory` has its `json()`. All of it needs `kmipkit_agility_c` 1.3.0.
- `Policy.recipe` gives what a recipe says (a `Recipe`): the request that makes its key and
  how often it is rotated. `Policy.under` limits a policy with another, the floor.
  `SigningKey.signWith` signs a policy with another digest than SHA-256. They need
  `kmipkit_agility_c` 1.3.0.
- A central server takes its certificate and its key from memory, in PEM or in a PKCS#12
  archive, an encrypted key with its passphrase, and the authorities of the clients from
  memory (`CentralServer.builder(folder)`: `certificatePem`, `keyPem`, `pkcs12`, `keyPassphrase` and `caPem`). They need
  `kmipkit_agility_c` 1.3.0.
- `CentralServer.clients` gives what the server knows of each connection (a `ClientReport`): from
  where it connected, whether it listens, and the version of each policy it was sent (a
  `Delivery`), with its answer. It needs `kmipkit_agility_c` 1.3.0.
- Every task that asks the server has a pair that takes an `AsyncPool`, returns a
  `CompletableFuture` and blocks no thread: `Guard.createKeyAsync`, `keyAsync`,
  `rotateAsync`, `rotateIfDueAsync`, `inventoryAsync`, `migrateAsync`, `reencryptAsync`,
  `signDualAsync` and `verifyDualAsync`, `Inventory.readAsync`, `Certificates.listAsync`
  and `Certificates.renewAsync`. A cancelled one does not lose the key the server had made.
- `new Connection(options)` takes the whole `ClientOptions` of `kmipkit`: a
  store reads its policies from a KMS, and checks one, over any connection
  (HTTPS, JSON, XML, a certificate from memory or in PKCS#12, credentials, a
  profile). It needs `kmipkit_agility_c` 1.3.0.
- The policies that a central server gives, by name, and the *Unique Identifier* of the version
  of each: `CentralServer.policies`. It needs `kmipkit_agility_c` 1.3.0.
- `Policy.checkAsync` is `check` over an `AsyncPool`.
- A central server takes the other settings of a listener (`CentralServer.Builder`: `timeout`,
  `acceptTimeout`, `maxMessageSize` and `maxDepth`), and a negative `messageTimeout` is no
  bound for a whole message. They need `kmipkit_agility_c` 1.3.0.
- `CentralStatus.of` reads the status of a central server, and `hasTrouble()` says whether
  something in it needs a person. It needs `kmipkit_agility_c` 1.3.0.
- The key to verify, to decrypt or to renew with, and the certificate to renew, may be an
  `Id.reference`, a *Reference* of KMIP 3.0 (`KeySignature`, `Encrypted`, `RenewOptions`,
  `Certificates.renew`), and what a task gives says whether it is one (`reference()`). The
  constructors of 1.3.0 stay. It needs `kmipkit_agility_c` 1.3.0.

### Fixed

- What a listener of findings or of changes throws is logged on
  `io.github.kmipkit.agility`, as `a listener of findings failed; the request goes on`
  or `a listener of changes failed; the store goes on`. It was dropped.
- `Certificates.renew` with a server that writes the link between a certificate and its key on
  the key only: when that key could not be read (a connection that drops), the new
  certificate was said not to be of the key asked for, as if it were of another. It is
  now said that the key could not be read, and the renewal goes on when asked again.
- `InventoryCertificate.error()` of a certificate read again when its renewal ends is of what
  was read last: a *State* that could not be read and now is, is no longer told, and a
  value that is not an X.509 certificate is told also when the *State* cannot be read.
  A certificate OpenSSL reads only in part is told with nothing of what it says.
- A certificate whose *State* the server gives and cannot be read is not renewed:
  it may be *Compromised*, and it was renewed with the same key. The error is
  an `AgilityException`, `NOT_KNOWN`. Such a *State*, also of the certificate that replaces
  another, is told in `InventoryCertificate.error()`:
  it was taken for one the server does not say.
- Two signatures of the same data are decided by one version of the policies, that in force when
  it is asked for. A refresh between the look at one key and at the other could let sign a pair
  that no version of the policies has. A re-encryption, the same.
- A policy with a zero character (`"\0"`) in its name, or in that of a recipe or a rule, is not
  valid. C and the languages over it read another name, U+FFFD in its place, which could be that
  of another recipe.
- A listener that sets the listener of another guard or store is refused, as one that sets its
  own was: two that set each other's from two threads waited for ever.
- An identifier that a server of KMIP 3.0 writes as a *Reference* goes back to it as one, and
  not as an *Identifier*. It needs `kmipkit_agility_c` 1.3.0.
- The limit of TLS handshakes from one address of a central server counts an IPv6 one by
  its network of 64 bits: a machine has all the addresses of its own, and with them could
  take every handshake.
- `Inventory.csv` and `Inventory.cbom` write the keys, and the certificates, there are when
  they are called: what a program left out or changed was written as the server had said it,
  and an inventory without its `json()` was an `IllegalStateException`.
- `CentralServer.port()` is read after `close()` too, as `address()`: it threw
  `IllegalStateException`.

## [1.3.0] - 2026-12-24

### Added

- `Certificates.list` gives the certificates of a server and says which end
  within a time (`InventoryCertificate.expiring()`), and `Certificates.renew`
  renews one, for the same key pair or for another (docs/certificates.md).
  Neither needs a `Guard`. A renewal may have a new problem,
  `RotationProblem.Kind.NOT_AS_REPLACED`. They need `kmipkit_agility_c` 1.2.0.
- `Policy.checkAnswer` gives the report of `check` from the answer to a *Query* of
  `Policy.CHECK_ASKS` that the program sent itself, with `sendRaw` of an `AsyncPool`
  for example.
- `Certificates.RENEWING_SUFFIX`: what is added to the name of a certificate while
  its renewal has a *Certify* make the new one.

### Fixed

- A policy judged a key that comes wrapped (*Register*, *Import*) by the algorithm
  of the key that wraps it too, if its *Key Wrapping Data* names one: a rule that
  allows only AES keys refused an AES key wrapped with RSA. Now a rule with
  `operations` or `object_types`, the `when` of any rule and a `fill` look at the
  algorithm of the key only. A rule with neither still looks at both
  ([docs/agility/policy-format.md](../../docs/agility/policy-format.md#where-a-field-is-looked-for)).
  With the native library of this release.
- On Windows, what `Admin.deprecate`, `Admin.restore`, a central server
  (`status.json`) and `rememberSerials` write does not fail at once if another
  program (a reader, an editor, an antivirus) has the file open: the replacing
  is tried for a second. With the native library of this release.
- The inventory of a server that gives other identifiers with each page of a
  *Locate* never ended. More than 1,048,576 objects of one type are now an error.
  With the native library of this release.

## [1.2.0] - 2026-12-23

### Added

- `InventoryKey.quantumSafe()` says whether a key resists a quantum computer,
  and `Inventory.csv()` and `Inventory.cbom()` write the inventory as CSV and
  as a CycloneDX 1.6 CBOM. With them the records `InventoryKey` and
  `Inventory` have a component more, the last, `quantumSafe` and `json`. The
  constructors of 1.1.0 stay; a program that takes one apart with a record
  pattern adds it.
- `CentralServer.Builder.minimumTlsVersion`, `cipherList` and
  `cipherSuites`: the oldest TLS the central server accepts and the cipher
  suites of TLS 1.2 and of TLS 1.3 it accepts, as `ListenerOptions` has
  them. Unset, it behaves as before. They need the native library of this
  release: with an older one, giving them throws
  `UnsupportedOperationException`.
- `CentralServer.Builder.messageTimeout`: how long a whole message may take
  on a connection of the central server, however its bytes are spread; 120 s
  by default. Without it, whoever sent a byte now and then held a connection
  for ever. With an older native
  library, giving it is refused in the same way.

### Fixed

- A policy taken away while an earlier push of it was still on its way from
  the central server was applied again until the program was told of the
  withdrawal. A push of a policy the server did not give at the last read is
  now checked against what it gives. With the native library of this release.

## [1.1.0] - 2026-12-18

### Added

- The jar carries the C library of crypto-agility for the five platforms of
  a release, as the core's jar carries its own, and takes the OpenSSL the
  core's took.

### Fixed

- A push of the central server that comes late, after a refresh already read
  a newer version of the policy, no longer brings the older version back
  until the next push: the store asks the server again.

## [1.0.0] - 2026-12-17

The first release of crypto-agility for Java: policies kept outside the
program, applied to every request of a client before it leaves ([what it
is](https://github.com/garaguv/KMIPKit/blob/java-agility-v1.0.0/docs/agility.md), [in Java](https://github.com/garaguv/KMIPKit/blob/java-agility-v1.0.0/docs/java/agility.md)). It brings
the jar `kmipkit` 1.0.0. It needs the libraries `kmipkit_c` 1.0.0 (ABI 1) and
`kmipkit_agility_c` 1.0.0 (ABI 1), or newer ones of those ABIs, which no jar
carries.

### Added

- Policies, signed or not (`Policy`, `SigningKey`, `TrustedKey`), and the guard
  (`Guard`), which applies them through the request hook of a client or a pool,
  with its findings and the mark it writes in each object it makes.
- Keys by recipe and by name: `createKey`, `key`, `rotate`, `rotateIfDue` and
  `inventory`.
- Migration to another algorithm or length: `migrate`, `reencrypt`, and two
  signatures of two algorithms with `signDual` and `verifyDual`.
- The store (`Store`, `Source`): policies from a folder, a KMIP server or a
  central server, kept up to date while the program runs.
- The central server (`CentralServer`), and its commands to validate, deprecate
  and restore a policy.
- Whether a KMS can make the keys of a policy, before it is published:
  `Policy.check`, `Store.checkWith` and `CentralServer.check`.
- Errors of its own, `AgilityException`, each with a status.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/java-agility-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-agility-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-agility-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-agility-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-agility-v1.0.0
