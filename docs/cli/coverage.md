# What the library does, and with which command

The library does more than any page of commands says. This is the whole of it: each row is one of
[what each language has](../languages.md), with the same words, and says the command or the option of
[`kmipkit`](../cli.md) that does it from a terminal, or why there is none.

Where no command has a name for something of KMIP, [`kmipkit send`](send.md) sends it: any operation,
of KMIP or of a vendor, with any field.

*To come* is what has no command of its own yet; before it is what does it today, if something does.

`cargo xtask check` reads both pages: a row that is only in one of them, or that names a command
that is not in these pages, is an error.

## The operations of KMIP

| What | With |
|---|---|
| *Create* | `kmipkit key create`, `kmipkit secret create` |
| *Create Key Pair* | `kmipkit key create` |
| *Register* | `kmipkit key import`, `kmipkit secret import`, `kmipkit opaque import`, `kmipkit certificate import` |
| *Re-key* | `kmipkit key rotate` |
| *Derive Key* | `kmipkit key derive` |
| *Certify* | `kmipkit certificate issue`, `kmipkit certificate renew` |
| *Re-certify* | `kmipkit certificate renew` |
| *Locate* | `kmipkit key list` |
| *Check* | `kmipkit key check` |
| *Get* | `kmipkit key export`, `kmipkit certificate show` |
| *Get Attributes* | `kmipkit attribute get`, `kmipkit key show` |
| *Get Attribute List* | `kmipkit attribute list` |
| *Add Attribute* | `kmipkit attribute add` |
| *Modify Attribute* | `kmipkit attribute modify` |
| *Delete Attribute* | `kmipkit attribute delete` |
| *Obtain Lease* | `kmipkit key lease` |
| *Get Usage Allocation* | `kmipkit key allocate` |
| *Activate* | `kmipkit key activate` |
| *Revoke* | `kmipkit key revoke` |
| *Destroy* | `kmipkit key destroy` |
| *Archive* | `kmipkit key archive` |
| *Recover* | `kmipkit key recover` |
| *Validate* | `kmipkit certificate validate` |
| *Query* | `kmipkit info`, and all of it with `--all` |
| *Cancel* | `kmipkit async cancel` |
| *Poll* | `kmipkit async poll` |
| *Notify* | `kmipkit listen` receives it; `kmipkit send` sends it |
| *Put* | `kmipkit listen` receives it; `kmipkit send` sends it |
| *Re-key Key Pair* | `kmipkit key rotate` |
| *Discover Versions* | `kmipkit info` |
| *Encrypt* | `kmipkit crypto encrypt` |
| *Decrypt* | `kmipkit crypto decrypt` |
| *Sign* | `kmipkit crypto sign` |
| *Signature Verify* | `kmipkit crypto verify` |
| *MAC* | `kmipkit crypto mac` |
| *MAC Verify* | `kmipkit crypto mac-verify` |
| *RNG Retrieve* | `kmipkit crypto random` |
| *RNG Seed* | `kmipkit crypto seed` |
| *Hash* | `kmipkit crypto hash` |
| *Create Split Key* | `kmipkit split-key create` |
| *Join Split Key* | `kmipkit split-key join` |
| *Import* | `kmipkit object restore` |
| *Export* | `kmipkit object backup` |
| *Log* | `kmipkit server log` |
| *Login* | `kmipkit session login` |
| *Logout* | `kmipkit session logout` |
| *Delegated Login* | `kmipkit session delegate` |
| *Adjust Attribute* | `kmipkit attribute adjust` |
| *Set Attribute* | `kmipkit attribute set` |
| *Set Endpoint Role* | `kmipkit send` |
| *PKCS#11* | `kmipkit send` |
| *Interop* | `kmipkit send` |
| *Re-Provision* | `kmipkit send` |
| *Set Defaults* | `kmipkit defaults set` |
| *Set Constraints* | `kmipkit constraints set` |
| *Get Constraints* | `kmipkit constraints get` |
| *Query Asynchronous Requests* | `kmipkit async list` |
| *Process* | `kmipkit async process` |
| *Ping* | `kmipkit server ping` |
| *Create Group* | `kmipkit group create` |
| *Obliterate* | `kmipkit key obliterate` |
| *Create User* | `kmipkit user create` |
| *Create Credential* | `kmipkit credential create` |
| *Deactivate* | `kmipkit key revoke` over KMIP 3.0, for any reason but a compromise |
| *Encapsulate* | `kmipkit crypto encapsulate` |
| *Decapsulate* | `kmipkit crypto decapsulate` |

## Messages

| What | With |
|---|---|
| Every field of every request and response: 325 fields in 132 payloads | `kmipkit send` |
| One call for each operation, with the client and with the asynchronous pool | `kmipkit send`, and the commands of the table above |
| A request sent by the blocking pool itself, without taking a client | Not for a command line: the command does one thing over one connection, and has no pool |
| Each common request from the few values it needs, without writing its items by hand | The commands of the table above |
| *Cryptographic Parameters* ready to use for AES, ChaCha20-Poly1305, RSA, ECDSA, HMAC, CMAC, ML-DSA and SLH-DSA, and the post-quantum algorithms by their security category | `--mode`, `--padding`, `--hash` and `--algorithm` of `kmipkit crypto encrypt`, `kmipkit crypto sign` and the others. With `--mode` they add that the server makes the IV, unless `--iv`, the *IV Length* of GCM and CTR, and for GCM and CCM a tag of 16 bytes; with `--padding` oaep or pss and `--hash`, the mask, and the salt of PSS; `--parameters` gives any other field. An algorithm is given by its name |
| A key, or a pair, of one kind made in one call, with the usage that its purpose needs and nothing else, and *Active* in the same request | `kmipkit key create` with `--algorithm`, `--length` and `--usage`; the usage of an HMAC key, MAC Generate and MAC Verify, is given with `--attribute`. `--activate` sends an *Activate* after it |
| A structure by its fields where an item is asked for, in a request and in a shortcut | Not for a command line: it is how a program writes a request |
| A key or a certificate that a file has in PEM or DER, registered in one call with the attributes that KMIP requires, and what a server gives written in PEM or DER | `kmipkit key import` with `--key-format`, and `kmipkit certificate import`, to which `--attribute` gives the usage, the length and any other attribute that a server asks of a certificate; `kmipkit key export` |
| Several requests in one message (*Batch*), of any operation: continue, stop or undo on an error; *Ephemeral*; the *ID Placeholder* | `kmipkit send` with a *Request Message* that has several, and `--on-error` |
| The error of one request of a batch as a value, without an exception | `kmipkit send`: each answer has its status and its reason |
| The payload of an answer of a batch that could not be read, by its receipt | `kmipkit send`, `kmipkit message show` |
| The same, of an answer that was read | `kmipkit send` with `--show` or `--out` |
| A receipt of another batch is refused | Not for a command line: there is one batch, that of the file |
| A batch has its requests as they were when they were added | Not for a command line: there is one batch, that of the file |
| A batch is sent once, and stays as it was if nothing was sent | Not for a command line: there is one batch, that of the file |
| The settings of a batch taken back after an attempt that sent nothing | Not for a command line: each command sends its message once, with the options it was given |
| A request that the KMIP version does not have is refused when it is added to a batch, which keeps the others | `kmipkit send`: it is refused, and nothing is sent |
| An identifier that is an empty text is sent, and is never the *ID Placeholder* | `kmipkit send` |
| An identifier that KMIP 3.0 requires and is not given is an error before anything is sent; in 2.0 and 2.1 it is the *ID Placeholder* | The commands of an object ask for its identifier, `kmipkit key show` for one. `kmipkit send` sends the fields that it is given |
| An optional text that is given and empty is sent empty | `kmipkit send` |
| A *Maximum Response Size* of zero, which no answer has, is never sent | Not for a command line: the header of the connection has none, and one that a file has is sent as it is |
| A time limit of zero for one call never sends a request that has no time for its answer | `--timeout`, `--exchange-timeout`: a zero is refused |
| A payload the program writes itself, for an operation of KMIP | `kmipkit send` with `--operation` |
| A message already encoded, sent through the library's own connection | `kmipkit send` with a *Request Message* that has its header |
| *Asynchronous Indicator*, *Poll*, *Cancel*, *Process* and *Query Asynchronous Requests* | `kmipkit send` with `--asynchronous`; `kmipkit async poll`, `kmipkit async cancel`, `kmipkit async process`, `kmipkit async list` |
| Waiting for the answer of a request that the server performs asynchronously, with a client, a pool and an asynchronous pool: how long, how often, and stopping it (from 2.0.0 on) | `kmipkit async poll` with `--wait`; Ctrl+C stops it |
| Data encrypted and decrypted in one call, with AES-GCM or ChaCha20-Poly1305: the nonce is made by the server, and decrypting takes back what encrypting gave (from 2.0.0 on) | `kmipkit crypto encrypt` and `kmipkit crypto decrypt`, with `--mode gcm`, and the *IV* and the tag that they print |
| An object by its name: none, one or several, told apart (from 2.0.0 on) | `kmipkit key list` with `--name`, which lists all that have it |
| An AES key derived from another or from a password, with HKDF or PBKDF2 (from 2.0.0 on) | `kmipkit key derive` with `--method hkdf` or `pbkdf2`; the usage is given with `--attribute` |
| A key wrapped with another, read, registered and imported (from 2.0.0 on) | `kmipkit key export` and `kmipkit key import` with `--wrapped-with`; *Import*, with `kmipkit send` |
| A certificate from a certificate request (CSR) in PEM or DER (from 2.0.0 on) | `kmipkit certificate issue` with `--request` |
| Whether a server is ready for post-quantum cryptography, as far as it says so (from 2.0.0 on) | To come. `kmipkit info` says what *Query* gives |
| Post-quantum signatures, from the pair to the verification: ML-DSA, HashML-DSA and SLH-DSA, with contexts | `kmipkit key create`, `kmipkit crypto sign` and `kmipkit crypto verify` |
| A secret agreed with a post-quantum key, and a key derived from it on both sides: ML-KEM, and its hybrids with X25519 and P-256 | `kmipkit crypto encapsulate`, `kmipkit crypto decapsulate` and `kmipkit key derive` |
| A post-quantum private key by its seed: a pair made from it, registered, imported, and taken out (from 2.0.0 on) | To come. `kmipkit send` |
| A post-quantum key, registered from a file and written to one (from 2.0.0 on) | `kmipkit key import`, and `kmipkit key export` with `--key-format pem` |
| A key that says for how many years it has to protect, and what the server keeps of it (from 2.0.0 on) | `--attribute` of `kmipkit key create`, for each of the three attributes; `kmipkit attribute get` reads them |
| What a call of several requests that stopped had done, and what it left in the server, as values (from 2.0.0 on) | Its message says it |
| Data in several requests, one part after another, with a client and without blocking: checked, and never sent twice (from 2.0.0 on) | *To come*. `kmipkit send` sends each part, one request at a time; for a file, `kmipkit encrypt` |
| Destroying an object and all trace of it, KMIP 3.0: a plan that only reads, and a purge that does what it says if the server and the object are still those of the plan (from 2.0.0 on) | Not yet. `kmipkit key destroy` and `kmipkit key obliterate` do each step, without comparing anything |
| Rotating a key or a pair in one call: what would stop it is read before, and the new key after, without a policy (from 2.0.0 on) | `kmipkit key rotate` |
| An AES key that two sides have from a KEM (*Encapsulate*, *Decapsulate* and *Derive Key* in one call), with a client and without blocking; only tried on test servers (from 2.0.0 on) | *To come*. `kmipkit send` sends each request |
| The answer of *Poll* as the response of the operation polled | `kmipkit async poll` |
| The same, read in the version of the connection, which the program gives | `kmipkit async poll` |
| The same with the fields of a vendor, the message as it arrived and the attributes not read, in the version of the connection | `kmipkit async poll` with `--out` or `--show` |
| *Client Correlation Value* | `kmipkit send` |
| Fields of a vendor in any request, and those of a response | `kmipkit send` |
| A Message Extension of a request, and those of its answer | `kmipkit send` |
| An operation of a vendor (`8XXXXXXX`), or a header field that only the program can say, such as *Maximum Response Size* | `kmipkit send` |
| The answer as the server wrote it, beside the typed one, in TTLV, JSON or XML | `kmipkit send` with `--as` and `--show` or `--out` |
| An item read from TTLV, JSON or XML within limits of the program's own: the most bytes, the deepest nesting and the most items | Not for a command line: what it reads is a file of yours or the answer of the server, with the limits of the library |
| The same with no limit given: TTLV of any size, JSON and XML up to 16 MiB; a limit of 0 is its default | `kmipkit message show`, `kmipkit message convert` |
| A function or a return code of PKCS#11 read by its name in JSON and XML (`C_Initialize`, `OK`), and written as its number | `kmipkit message convert`, `kmipkit send` |
| A 0 told from a value that is not there, in the length of a *Key Block* and in the *Qlength* of the domain parameters | `kmipkit send`, `kmipkit message convert` |
| Finding an item in another by its tag, at any depth | Not for a command line: a function to read an answer in a program; a script has `--json` |
| The payload of any request or response as an item, and an item as a request or a response | Not for a command line: for a program that writes or carries the messages itself. `kmipkit send` takes the fields and `--json` gives them |
| A whole message, with its header, written and read by the program | Not for a command line: for a program that writes or carries the messages itself |
| The type of a whole message, with named fields and checks for its version (`RequestMessage`, `ResponseMessage`, `RequestHeader`, `ResponseHeader`, `RequestBatchItem`, `ResponseBatchItem`) | Not for a command line: it is for a program that handles the messages itself |
| An item whose text has a zero character, read and written again in TTLV and JSON | `kmipkit message convert` |
| The same text as an identifier, in a link or in an option is refused, and nothing is sent | An argument of a command cannot have one. In a file for `kmipkit send`, the item is sent whole |
| Whether two items are equal: the tag, the type and the value of each and of all that is inside | Not for a command line: a function to compare two items in a program; a script has `--json` |
| Checking and showing a request without sending it (`validate`, `preview`) | `--dry-run` |
| The same with a pool for threads, without a connection | `kmipkit message show` |

## Tags, attributes and objects

| What | With |
|---|---|
| The 414 tags and the 771 values of the 70 enumerations and masks of KMIP 2.0, 2.1 and 3.0 | Every command takes them by name; `kmipkit send` takes all of them |
| A tag of KMIP, and a value of an enumeration or a bit of a mask, from its name | Every command takes them by name |
| Whether a version of KMIP has a value of an enumeration or a bit of a mask | Every command, which does not send what the version does not have, and says so |
| The name in JSON and XML of a tag, and of a value of an enumeration or a bit of a mask | Not for a command line: for a program that writes those names or offers a list of them. `--json` gives the names of the specification |
| All the tags of KMIP, and all the values of an enumeration or the bits of a mask, as a list | Not for a command line, as the row above |
| The names of the functions and of the return codes of PKCS#11, asked for by their tag, as those of an enumeration of KMIP | `--json` gives them in an answer |
| A number KMIP does not define, sent and read | `kmipkit send` |
| A value of an enumeration that the KMIP version in use does not have, sent as given: in one request, with the client and with the asynchronous pool, and in a batch | `kmipkit send` |
| Any attribute, of KMIP or of a vendor, by its tag | `kmipkit attribute get`, `kmipkit attribute set`, `kmipkit attribute add` |
| A vendor attribute, by its name (its vendor and its name): set, asked for, read and deleted | `kmipkit attribute get`, `kmipkit attribute set`, `kmipkit attribute delete` with `VENDOR:NAME` |
| A method of its own for each attribute | `kmipkit attribute set` with the name of each |
| Any object or structure, as items | `kmipkit send` |
| With a type or a function of its own: *Certificate*, *Symmetric Key*, *Public Key*, *Private Key*, *Secret Data* | `kmipkit key create`, `kmipkit key import`, `kmipkit certificate import`, `kmipkit secret import` |
| The same: *Opaque Object* | `kmipkit opaque import` |
| The same: *Split Key*, *PGP Key*, *Certificate Request*, and the credentials of KMIP 3.0 as objects (password, device, one-time password, hashed password) | `kmipkit split-key create`; `kmipkit credential create` for the credentials; `kmipkit send` for the others |
| The same: *Name*, *Link*, *Revocation Reason*, *Cryptographic Parameters*, *Cryptographic Domain Parameters* | `kmipkit attribute set`, `kmipkit key revoke`, `kmipkit crypto sign`, `kmipkit send` |
| The same: *Attribute Reference* | `kmipkit attribute get`, `kmipkit attribute delete` |
| The same: *Key Wrapping Specification* | `kmipkit key export`, `kmipkit object backup` with `--wrapped-with` |
| The same: *Usage Limits*, *Alternative Name*, *Digest*, *Application Specific Information*, *Key Value Location*, *RNG Parameters*, the names of X.509... | `kmipkit attribute set` with the item in a file |
| A *Key Block* whose key is bytes: *Raw*, *Opaque*, PKCS#1, PKCS#8, PKCS#12, X.509, *ECPrivateKey*... | `kmipkit key import`, `kmipkit key export` with `--key-format` |
| A *Key Block* that is wrapped, or whose key is transparent (RSA, DSA, DH, EC, symmetric) or a seed | `kmipkit key export`, `kmipkit key import` with `--wrapped-with`; `kmipkit send`, `kmipkit object backup` for a transparent one |
| Reading an attribute the client does not understand: refused, or kept | `kmipkit attribute get` keeps it, and marks it |

## Credentials

| What | With |
|---|---|
| *Username and Password*, in the options of the connection | `--username`, `--password-file` |
| Any other, in the options of the connection | `--credential-file` |
| A user name goes before the other credentials of the options, also in the command line and in the PKCS#11 module | `--username` and `--device-serial-number` together |
| Any, added to an open client or asynchronous pool, and taken away | Not for a command line: the credentials are of the connection, and a command has one |
| A type of its own for *Device*, *Attestation*, *One Time Password*, *Hashed Password* and *Ticket* | `--device-serial-number` and its like; `--credential-file` |
| The same for *Password* and *Certificate* (KMIP 3.0) | `--credential-file`; `kmipkit credential create` |

## Connection

| What | With |
|---|---|
| KMIP 2.0, 2.1 and 3.0; the version agreed with the server, or fixed | `--kmip-version` |
| TTLV, JSON and XML | `--transport` |
| Straight over TLS, and over HTTPS; a path for HTTPS turns it on by itself | `--transport`, `--https-path` |
| Certificates and keys in PEM, from a file or from memory, and in PKCS#12; an encrypted key | `--cert`, `--key`, `--key-passphrase-file`, `--pkcs12` |
| The authorities to trust in several files, for a client and for a listener | `--ca`, a file with all of them |
| Lowest and highest version of TLS, ciphers, groups, the name of the server | `--minimum-tls-version`, `--maximum-tls-version`, `--cipher-list`, `--cipher-suites`, `--groups`, `--server-name` |
| Signature algorithms of TLS; the lists of revoked certificates, from a file or from memory | `--signature-algorithms`, `--crl-file` |
| Reusing the TLS session of an earlier connection, or not | `--disable-tls-session-reuse` |
| Taking the name of the server from the *Common Name* of its certificate, if it has no host name in its *Subject Alternative Name*; without that, only from the second, with every version of OpenSSL | `--allow-common-name` |
| Checking the settings of TLS without connecting, and which one is wrong (the words) | `kmipkit config check` with `--offline` |
| The version, cipher and group of an open connection: client | `kmipkit config check` |
| The version, the cipher and the group, the three of one connection, also over a transport that connects again meanwhile | `kmipkit config check` |
| The same: asynchronous pool | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| Time limits: connecting, each read, the whole exchange, waiting for the pool | `--connect-timeout`, `--timeout`, `--exchange-timeout` |
| Opening the connection again, and retrying what is safe to send again | `--retry` |
| Limits of the size, the depth and the items of a message | Not for a command line: it is the memory of a program that has to be held; a command uses the limits of the library |
| A pool of connections | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| An asynchronous pool | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| The version an asynchronous pool speaks | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| A pool of size zero is refused | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| The counts of a pool, also once it is closed: its size, none idle and none in use | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| Closing a pool closes the clients it lent, each after its call | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| Closing a pool without waiting, or waiting, for the calls under way | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| Opening an asynchronous pool without holding the thread, and ending it | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| The attempts of a retry, without a wait between them | `--retry`, as `5,0` |
| Cancelling a request that is under way | Ctrl-C ends any command; what the server did is not undone |
| What was cancelled says whether it had been sent | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| Whether a cancelled call was sent, in the trace | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| One client of an asynchronous pool kept for several calls | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| A transport of the program's own, synchronous or asynchronous, for TTLV | Not for a command line: it is code of the program |
| The same, also with JSON or XML, its TLS details, a time limit for each call and requests of the server | Not for a command line: it is code of the program |
| A transport of the program that says that nothing was sent, and is kept | Not for a command line: it is code of the program |
| The kind of error of a transport of the program: out of time, of TLS, of HTTP, or an answer that is not KMIP | Not for a command line: it is code of the program |
| The time of an exchange of an asynchronous transport of the program, if its call does not say | Not for a command line: it is code of the program |
| The size of the TTLV message that starts with a header, for a transport over a stream | Not for a command line: it is code of the program |

## Servers that differ from the standard

| What | With |
|---|---|
| The settings of server compatibility, for a connection, a batch or one call | `--profile`, `--setting` |
| How a client writes and reads JSON and XML, for an item or a listener, from its settings | Not for a command line: for a program that encodes an item or listens |
| The profiles of the servers known, one from a file or a text, and finding which fits | `--profile`, `--profile-file`; `kmipkit info` finds which fits; `kmipkit profile list`, `kmipkit profile show`, `kmipkit profile check` |
| The tags, values, bits of masks and vendor attributes of a product, by name | `--vendor`; `kmipkit vendor list`, `kmipkit vendor show` |
| A vendor the library does not know, from its file | `--vendor-file` |
| All that is wrong in the file of a vendor, in one error | `kmipkit vendor check` |
| All that is wrong in the file of a vendor, one by one, as values | `kmipkit vendor check` |
| Checking the file of a vendor without loading it | `kmipkit vendor check` |
| The values of an enumeration of a vendor's own, by name | `kmipkit send`, `kmipkit message show` with `--vendor` or `--vendor-file` |
| An item as text for a person, with what is of a vendor by its name | `kmipkit message show`, `--trace` |
| The list of them | `kmipkit vendor list` |
| Measuring what a server needs (probe) | `kmipkit probe`, or `kmipkit-probe`, a [program of its own](../probe.md) |

## Requests of the server

| What | With |
|---|---|
| Receiving *Put*, *Notify* and *Query* on the connection of the client | Not for a command line: it needs a connection that lives, whose roles change |
| Answering *Query*, *Discover Versions* and *Set Endpoint Role* oneself, with what KMIP has in the answer of a client | Not for a command line: the answer is a function of the program. `kmipkit listen` gives that of the library |
| A listener for them, over TLS or HTTPS, and the certificate of who calls | `kmipkit listen` |
| Reading the *Message Extensions* of one of them, all at once | `kmipkit listen`; their fields with `--trace` |
| The encoding of each request of a listener over HTTPS, and one that cannot be read given to the program | `kmipkit listen` |
| Accepting a connection apart from its TLS handshake; the whole address of the listener | Not for a command line: it is for a program that has many connections and their threads |
| Reading what comes before the TLS handshake, for the header of a balancer | Not for a command line: it is for a server behind a balancer, which lives |
| The socket of a connection that came in, before its TLS handshake | Not for a command line: it is for a program that sets an option of the socket |
| A client that comes back to a listener and offers it a TLS session, let in by a whole handshake | Not for a command line: it is what a listener that lives does by itself |
| The names of the servers a listener lets in, whoever signed their certificates | `kmipkit listen` with `--server-name`, one name |
| The revocation lists of a listener, from a file read again for each connection and from memory | `kmipkit listen` with `--crl-file`; from memory is for a program |
| A server that connects to a listener and says nothing holds no other, and how many may at once | Not for a command line: it is what a listener that lives does by itself |
| Receiving and answering them one by one; the time and the limits of an answer | `kmipkit listen` |
| Closing a connection from its own handler, and whether it ended because the program closed it | `kmipkit listen`: Ctrl-C ends it |
| Whether a listener was closed | Not for a command line: nobody else can close it |
| Whether the options of a listener ask whoever connects for a certificate | `kmipkit listen`: it says so when it begins |

## Errors, logs and telemetry

| What | With |
|---|---|
| The kind of error, whose it is, the status, reason and message of the server, a hint, whether nothing was sent, and an answer that cannot be read | Every command: its kind, its message with the reason of the server, and a hint; with `--json` too |
| The encoding of an answer that cannot be read, kept or not | Not for a command line: it is the one the command was told to speak |
| An error of what the server gave (a key that does not sign, a signature that cannot be checked here), or of an envelope or a transfer after the server was asked, does not say that nothing was sent; one that came before any request does | Not for a command line: it has no such question, and the message says what failed |
| Every detail as a field: versions offered, tags not read, time waited, line of a wrong profile... | Every command, in its message |
| Whether a field of a structure is missing or not expected, as values | Every command, in its message |
| The operation, the encoding, the settings and the profile of a request that the server refused, as values | Every command, in its message |
| A cancelled call told from one that ran out of time | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| A hook that sees, fills or refuses each request | `--policy`, which is one, and `--dry-run`; one of a program is code of it |
| Whether OpenSSL's FIPS module is in use, and which | `kmipkit fips-state` |
| A log, and an event for each call and each wait | `--trace` |
| An adapter for OpenTelemetry | Not for a command line: it is for a program that lives and has telemetry |
| The connections of a pool in it, and the reports of one pool stopped | Not for a command line: it is for a program that lives and has telemetry |
| Its span for a call of a client, under the span of the program | Not for a command line: it is for a program that lives and has telemetry |
| The same for a call of an asynchronous pool | Not for a command line: it is for a program that lives and has telemetry |

## Helpers

| What | With |
|---|---|
| Envelope encryption: values, files, streams, changing the key, data keys reused and kept | `kmipkit encrypt`, `kmipkit decrypt`, `kmipkit rewrap`, `kmipkit rewrap-all` |
| Its limits as constants, and the key it seals with | `kmipkit inspect` |
| Envelope encryption with nonces made inside the cryptographic module (`suite` 2, from 1.5.0 on) | `kmipkit encrypt` with `--suite 2` |
| Blind index | `kmipkit blind-index create-key`, `kmipkit blind-index fingerprint` |
| The sealed key of a blind index is of one column, and one of 1.5 is still read and can be bound to its own (from 1.6.0 on) | `kmipkit blind-index create-key` with `--context`, or with `--any-column` as those of 1.5; `kmipkit blind-index fingerprint` reads both. Binding one of 1.5 is for a program |
| Signing JWT and JWS, and the public keys as a JWK Set | `kmipkit jwt sign`, `kmipkit jwt jwks` |
| Wrapping a key for AWS, Azure or Google (BYOK) | `kmipkit key byok` |
| Those (envelope, tokens, keys of the platform, BYOK) and *retire* with the identifier the server gave, a *Reference* of KMIP 3.0 too | Every command: an identifier of the server is a text |
| The attributes of the key of a tape, as the *Tape Library Client* profile asks (from 1.6.0 on) | `kmipkit tape attributes`, `kmipkit tape create-key`, `kmipkit tape find` |
| Moving keys from a server to another | `kmipkit transfer` |
| Retiring an object: *Revoke*, *Deactivate* and *Destroy*, as its version wants | `kmipkit key retire` |
| A key of the KMS that signs as a private key of the platform: RSA and EC | Not for a command line: it is an object of a program. The [PKCS#11 module](../pkcs11.md) gives it to the programs of others |
| Decrypting with it: RSA, OAEP | Not for a command line: it is an object of a program |
| The same, with another hash in the mask than for the data | Not for a command line: it is an object of a program |
| The same for signing: Ed25519 | Not for a command line: it is an object of a program |
| A TLS server whose key stays in the KMS, on Linux | Not for a command line: it is a server of yours: the [PKCS#11 module](../pkcs11.md) gives it the key |
| The same, on Windows and macOS | Not for a command line: it is a server of yours: the [PKCS#11 module](../pkcs11.md) gives it the key |

## Crypto-agility

| What | With |
|---|---|
| Policies in YAML, signed or not; from a file, a folder, a KMS or a central server; refreshed | `--policy`, `--trusted`; `kmipkit policy validate`, `kmipkit policy sign`, `kmipkit policy verify`, `kmipkit policy fetch` |
| A store that remembers the serials of its policies in a file, the highest of each key that signed them | Not for a command line: a command reads its policies once and ends. `--trusted` looks at who signed them, and not at the serial |
| Reading them from a KMS over any connection | `kmipkit policy fetch` |
| A function of the program for each connection of a store, or of a check that a central server asks for: another password, certificate or host each time | Not for a command line: it is code of the program; a command connects once |
| A store with a client of the program: its trace, its request hook, its credentials, its transport | Not for a command line: it is code of the program; `--trace` shows the requests of any command |
| A vendor or a server profile that the program loaded, in the connection of a store: a file is loaded once, for the core and for crypto-agility | `--vendor-file`, `--profile-file` |
| Refusing or reporting what the policy does not allow; tagging what is made | `--policy`, with `--policy-mode` |
| Keys by recipe and by name; rotating, migrating, encrypting again, two signatures | `kmipkit key create` with `--recipe`; `kmipkit policy rotate`, `kmipkit policy migrate`, `kmipkit crypto reencrypt`, `kmipkit policy sign-dual`, `kmipkit policy verify-dual` |
| Encrypting again only what the program, or the links of the server, say: the old keys, and the parameters of their data | `kmipkit crypto reencrypt`, with `--old-key` |
| A new key is asked for once, whatever is said of what is sent again: the mark of a request, and of a batch | `kmipkit policy rotate`, `kmipkit policy migrate`, `kmipkit crypto reencrypt`: `--retry` repeats only what reads |
| The key in use, or a new one if there is none: also when two programs, a migration or a lost answer are in the way | Not for a command line: it is for a program that starts and wants its key. `kmipkit key create` with `--recipe` makes one, and `kmipkit policy rotate` uses the one there is |
| What a migration would do, and the trial of the new pair before it gets the name, for those that are tried | `kmipkit policy migrate` with `--dry-run`; the trial is made, or not with `--no-trial` |
| The inventory of keys, with policies or without; CSV and CBOM, with the certificates | `kmipkit inventory`, `kmipkit policy inventory` |
| The CSV and the CBOM of an inventory that the program filtered or changed | Not for a command line: a script filters the JSON or the CSV itself |
| The certificates that end soon, and renewing them | `kmipkit certificate expiring`, `kmipkit certificate renew` |
| These tasks, the certificates included, and whether a server can make the keys of a policy, over the asynchronous pool, without a thread that waits | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| The same tasks a request at a time, which the program sends its own way: in a queue of its own, or the next one later (how) | Not for a command line: a command does the task to its end |
| A task that is cancelled once the server made the key says which | `kmipkit policy rotate`, `kmipkit policy migrate` |
| A task over the asynchronous pool that makes nothing: to cancel it ends the request under way | Not for a command line: one command makes one call at a time; pools and futures are for a program that makes many |
| A store that the program lets go goes on while one of its guards is in use; closing it ends it, from its own listener too | Not for a command line: a command ends its store when it ends |
| The keys that a server of KMIP 3.0 names with a *Reference*: they say so in every result | Every command: an identifier of the server is a text |
| The key to verify, decrypt or renew with, as a *Reference* of KMIP 3.0, and the pairs of a server that names them so | `kmipkit certificate renew` with `--public-key` |
| The certificate, the key or the pair that a link of KMIP 3.0 leads to by a *Name Reference*, when it is renewed, migrated or signs with another | `kmipkit certificate renew`, `kmipkit policy migrate`, `kmipkit policy sign-dual`, `kmipkit policy verify-dual` |
| Whether a server can make the keys of a policy | `kmipkit policy check` |
| The report of a KMS, the answers of the programs, what a central server knows of a connection, and the keys and the certificates of a server, each as the same JSON | `--json` of `kmipkit policy check`, `kmipkit policy server check`, `kmipkit policy inventory` and `kmipkit certificate expiring`; what a central server knows of a connection is for a program, and a command gives its status |
| The central server of policies, its commands and its state | `kmipkit policy server`; `kmipkit-agility-server`, a [program of its own](../agility/central-server.md) |
| How many connections one client may have with a central server, and when the server wrote its status | `kmipkit policy server` with `--max-connections-per-client`, and `kmipkit policy server status` |
| Whom a central server lets in: the revocation lists, the names of the certificates; and the most items of a message | `kmipkit policy server` with `--crl-file`, `--client-name` and `--max-message-items` |
| Its certificate in PKCS#12 or from memory | `kmipkit policy server` with `--pkcs12`; from memory is for a program |
| Its limits: the time to read or write, to accept and for a whole message, each of them also without limit; the size and the depth of a message | `kmipkit policy server` with `--timeout`, `--message-timeout`, `--handshake-timeout`, `--max-message-size`; without limit, and the depth, are for a program |
| Its status, field by field, and whether something in it needs a person | `kmipkit policy server status` |
| A time, a number or a size of zero is the default, as if it were not given, in the options of a store, of a central server (those of its listener too) and of an inventory | `kmipkit policy server`: an option that is not given is the default, and a zero is refused |
| The defaults of a store and of a central server, by name | Not for a command line: the page of [`kmipkit policy server`](central.md) says the default of each option |
| The log of crypto-agility, where that of the library goes | `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE`, for both |
| How long an inventory, or the list of the certificates, may take in all | `--time-limit`, in every command that lists them |
| All its reports: address of each client, whether it listens, the object of each delivery, the policies it gives and the version of each | `kmipkit policy server status`, and the log of `kmipkit policy server`; the object of each delivery is for a program |
| What is inside a recipe; limiting a policy with another (`Policy::under`); signing a policy with another digest (`sign_with`) | `kmipkit policy sign` with `--digest`; the rest is for a program that makes policies |

## Examples

| What | With |
|---|---|
| The same examples, doing the same: the first request, connecting, the life of a key, encrypting, signing, a wrapped key, a certificate, the two pools, a batch, diagnostics, profiles, the probe and the listener | These pages have an example of each command; those are programs |
