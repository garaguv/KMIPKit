# The profile probe: `kmipkit-probe`

A KMIP server may need something from its clients that KMIP does not say:
masks written as numbers, names in hexadecimal, an answer read with a
setting. A [server profile](profiles.md) holds what one product needs.
`kmipkit-probe` finds it out: it talks to the server, tries each setting,
and writes

- the **profile**, a file every KMIPKit library loads, each setting with
  why and the requests that show it;
- a **report** of everything it tried and what the server answered.

It decides by rules, with the same result for the same answers, and it
**leaves nothing of its own on the server that can be used**
([what that means exactly](#what-it-leaves-on-the-server)).

- [Installing it](#installing-it)
- [Running it](#running-it)
- [What the server says it is](#what-the-server-says-it-is)
- [What it leaves on the server](#what-it-leaves-on-the-server)
- [Stopping a run](#stopping-a-run)
- [If a run is cut](#if-a-run-is-cut)
- [What the account needs](#what-the-account-needs)
- [How each setting is measured](#how-each-setting-is-measured)
- [What else it looks at](#what-else-it-looks-at)
- [Reading the report](#reading-the-report)
- [When something needs a person](#when-something-needs-a-person)
- [Using the profile](#using-the-profile)
- [Options](#options)
- [As a library](#as-a-library)

## Installing it

The command comes with KMIPKit in every language. It is one program, inside
the library: the options, the files it writes, what it prints and the exit
codes are the same everywhere, so take it from the language you have:

| With | Install it | Run it | What it needs |
|---|---|---|---|
| Python | `python -m pip install kmipkit` | `kmipkit-probe` | Nothing else: the wheel has the library inside. |
| Java | [the jar and the native library](java/install.md#from-a-releases-files) | `java -jar kmipkit-VERSION.jar` | `KMIPKIT_LIBRARY`, the path of the library (from 1.1.0 on, only to use another than the jar's). |
| C# | [the package](csharp/install.md#in-a-net-project) and the native library | A program of yours that calls [`Probe.Command(args)`](csharp/probe.md#the-command) | `KMIPKIT_LIBRARY`, the path of the library (from 1.1.0 on, only to use another than the package's). |
| C++ | [the binding](cpp/install.md#from-a-release-archive) | A program of yours that calls [`kmipkit::Probe::command(args)`](cpp/probe.md#running-the-cli-entry-point) | The C library. |
| Go | `go install github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-probe@latest` | `kmipkit-probe` | The C library, [where Go finds it](go/probe.md#the-command). |
| Node.js | `npm install kmipkit`, from 1.3.0 on ([install](node/install.md#from-npm)) | `npx kmipkit-probe` | Nothing else: the package has the library inside. |
| C | [the C library](c/building.md), and the example [`kmipkit_probe.c`](c/probe.md#the-command), compiled | `./kmipkit_probe` | The C library. |
| The command line | [`kmipkit`](cli.md#install), from 1.6.0 on | [`kmipkit probe`](cli/profile.md), with the connection of its other commands, and the options of this page after `--` | Nothing else. |
| Rust | `cargo install --locked kmipkit-probe` ([crates.io](https://crates.io/crates/kmipkit-probe)) | `kmipkit-probe` | Rust, and OpenSSL with its headers ([platforms](platforms.md)). |

It is in every release from 0.3.0 on of Python, Java, Go and C, and in every
one of C# and C++. From a clone,
`cargo run -p kmipkit-probe --` takes the place of `kmipkit-probe`.

`kmipkit-probe` is also a [package of its own](releases.md#each-package-has-its-own-version),
from 0.1.0 on. Its [releases](https://github.com/garaguv/KMIPKit/releases)
have the program ready to run for Linux (x86-64 and arm64, with the system's
OpenSSL 3), macOS and Windows (OpenSSL inside), for whoever has none of those
languages.

## Running it

```bash
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

It tries KMIP over TLS (port 5696) and over HTTPS (port 5696 too,
path `/kmip`) in TTLV, JSON and XML, in KMIP 3.0, 2.1 and 2.0, and leaves out
what the server does not answer. Against Eviden KMS (formerly Cosmian KMS) 5.30.0, whose HTTPS is
at another port (`--https-port 9998`), it takes some 20 seconds and 250 requests:

```text
kmipkit-probe: run 3f09c2b7 against kms.example.com
  tag_names              standard works
  enumeration_names      needs hexadecimal
  mask_names             needs number
  extension_names        not probed: no vendor was named (--vendor)
  json_numbers           standard works
  json_date_times        standard works
  structure_types        standard works
  xml_namespace          not probed: no channel in JSON or XML where it matters answered
  text_reading           needs lenient
  unreadable_attributes  needs keep
  negotiation            needs unreadable_is_refusal
  departs from KMIP: Attributes of an object (TTLV/TLS, KMIP 2.1): sends of a key, otherwise than KMIP 2.1 defines them: Short Unique Identifier
  ...
  object 5193f0d9-db46-472a-a742-03249ff3a758 (kmipkit-probe-3f09c2b7-1): destroyed; the server keeps a record
profile written to probe/cosmian-kms-5.30.0-profile.yaml
report written to probe/cosmian-kms-5.30.0-report.md
```

On Windows, a server of the same machine that listens only in IPv4 is
measured much faster as `--host 127.0.0.1` (with `--server-name localhost` if
that is the name in its certificate): `localhost` is tried in IPv6 first, and
Windows takes some two seconds to say that nobody listens there, each time
the probe connects.

The two files are named after the product: `--product` and
`--product-version`, or else what the server says of itself. **No file that is there is written over**: if one of
the two is, both take a number (`cosmian-kms-5.30.0-2-report.md`), and the
command prints the names it used. A file of `--transcript` that is there is
refused before anything is sent.

To send nothing that creates or changes anything, add `--read-only`. All
but two settings are measured the same.

| Exit code | Means |
|---|---|
| 0 | Every setting was decided (or says why it was not probed), and nothing of the probe's own can be used. |
| 2 | The measure is done and [something needs a person](#when-something-needs-a-person). |
| 1 | The run could not be done ([nothing says which product it is](#what-the-server-says-it-is), no channel answers...) or was interrupted, or an object of its own may still be usable or be left: the report says which. |

To see what the library does under a run (each connection, request and
refusal), turn on [its logs](diagnostics.md#the-librarys-logs), which carry
no key and no password. They are off by default, and go to the standard
error, among the progress, or to the end of the file `KMIPKIT_LOG_FILE`
names:

```bash
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=probe.log kmipkit-probe --host kms.example.com ...
```

## What the server says it is

A profile is of one product at one version, so the probe first asks the
server what it is: its *Server Name* (or its *Product Name*), its *Server
Version* and its *Vendor Identification*, in the answer to *Query*. What the
first answer leaves out is asked again in every other version and channel
the server has.

**What nobody says, you have to say.** KMIP requires none of it but the
vendor, and some servers give only that (Utimaco ESKM 8.54.9 does). If one of the three is missing, or
the version is not `major.minor.patch`, the probe measures nothing, makes
nothing on the server, and ends with code 1 and what to give:

```text
kmipkit-probe: the server does not say its name (Server Name, Product Name) in any answer to Query: give it with --product
kmipkit-probe: the server does not say its version (Server Version) in any answer to Query: give it with --product-version
```

| Missing | Give |
|---|---|
| The name | `--product "Acme KMS"` |
| The version | `--product-version 8.5.0`: the one its administrator sees |
| Who makes it | `--product-vendor "Acme Inc."`. It is not `--vendor`, which names tables KMIPKit has. |

The vendor is never taken for the name of the product, and what one answer
says is not put together with what another says of a different product. If no
single answer has the name, the version and the vendor, the profile has no
`identifies` either. What you give wins
over what the server says, and the profile says in `source` what was given by
hand. Such a profile has no `identifies`, because nothing in the server's
answers could lead [the detection](profiles.md#detecting-the-profile-of-a-server)
back to it: the program names it.

## What it leaves on the server

**It creates as little as it can.** Nine of the eleven settings are
measured with requests that create and change nothing: *Query*, *Discover
Versions*, *Locate* of a name no object has, *Get* of an identifier that
does not exist. A refusal says enough: *Item Not Found* shows that the
server read the request, *Invalid Message* that it did not.

Two settings cannot be measured without an object:

| Setting | What the probe makes | When |
|---|---|---|
| `unreadable_attributes` | One AES key of 128 bits, to read its attributes. The *ID Placeholder* case of `enumeration_names` uses the same key. | Always, but with `--read-only` |
| `extension_names` | An RSA key pair and a few certificates of it. | Only with `--vendor cosmian`, and not with `--read-only` |

The requests about an object that does not exist name it
`kmipkit-probe-<run>-0`. Before any other of them, the probe asks the server
for the *State* of that identifier (*Get Attributes*). If there is an object
with it, nothing is measured and the run fails, asking for another `--run`:
those requests would reach somebody's key.

**It touches only what it made.** Its objects are named
`kmipkit-probe-<run>-<n>`, with the random identifier of the run. It
activates, revokes, destroys and reads the objects it made and no others:
it never adds or changes an attribute, and never reads the key material of
anyone. What the server says is not trusted: an answer may name the object
of somebody else, and a server that does not read the *Name* it is asked for
may answer *Locate* with every object the client can see. So:

- When the server has made an object, the first thing the probe asks is its
  *Name* and its *Object Type* (*Get Attributes*). With another name or
  another type, the identifier is of somebody else's object: it is not
  touched, and the name of the probe's is reported as one that may be left.
  With no name, or if the server does not answer that, the object is taken
  for the probe's, because the answer to its own request says so, unless
  the identifier is one that a *Locate* had shown before, or that another
  request had given. An identifier refused once stays refused: it is not
  taken later because it has the name looked for.
- A creating answer that gives a name, a placeholder or a number in the place
  of the identifier gives none: the object is looked for by its name.
- Before any search by name, the probe asks *Locate* for a name no object
  has. If the server gives something for it, nothing that *Locate* gives is
  used.
- An object found by its name is the probe's only if the server, asked for
  the *Name* and the *Object Type* of that identifier (*Get Attributes*),
  answers exactly the name looked for and no other, and the type the probe
  makes with that name. With another name or type, none, one that cannot be
  read, or an error, the object is not touched. At most four are asked for
  each name.
- The run makes one object with each name. If more than one has it, or
  *Locate* says that there are more than it gives, or gives the same ones again when
  it is asked for the next ones without saying how many there are, none of those that were
  found is touched, and the name is reported: they may be of another run with
  the same `--run`.
- The port of TLS and the port of HTTPS may lead to two servers. An object is
  destroyed at the port it was made at.

**It always cleans up, and then checks.** When the measure ends, fails,
panics, or is stopped with Ctrl-C or SIGTERM, it destroys every object it
made, the newest first (with *Revoke* before, where the server does not
destroy an active object). If *Destroy* fails for anything else, or is not
answered, the server has to say again that the object is the probe's before
another request changes it. An object whose *Create* was not answered, or was
answered with neither success nor failure, is looked for by its name, and
destroyed if it is proved to be the probe's.
Then it asks the server: *Get* of every identifier must give nothing, and
*Locate* by every name no other object of the probe. Only an answer of the
server counts: if *Get* could not be asked, the object is reported as one
that may still be usable, if *Locate* was not answered, its name is reported
as one that may be left, and the exit code is 1. (A server that has no
*Locate*, or does not look at the *Name*, cannot be asked the second; the
report says so, and that alone is no failure.)

**It says what it cannot know.** If the answer to a *Create* was lost and
the object could not be found, or what was found could not be proved to be
the probe's, the report has its name under *Objects that may be left*, with
the reason, and the exit code is 1. That does not mean it is there: a
server may not have made it, or may not keep the name of every object
(Eviden KMS 5.30.0 keeps none of a certificate). Look for it with the
server's own tools.

**Its ledger and its transcript are their owner's alone** (on Unix, mode
`0600`), and neither has a password or a key.

### What KMIP cannot erase

The probe uses *Destroy*, the strongest operation of KMIP 2.0 and 2.1. It
destroys the key material; those versions have no operation that removes the
trace of the object. KMIP 3.0 has one, *Obliterate*, which a server may have
or not, and the probe does not use it. So two things may stay:

- **A record of each destroyed object**, where the server keeps them: its
  name, its dates and other attributes, in the state *Destroyed*. The
  report says it for each object.
- **The server's own logs**, with every request received, these included.
  No KMIP request reads or changes them, so the report cannot say what they
  have.

With `--read-only` there is no object, and so no record: only the logs.

Measured on Eviden KMS 5.30.0 (2026-12-10), comparing its database before
and after:

| | After `--read-only` | After a complete run |
|---|---|---|
| Objects that were there | The same, unchanged | The same, unchanged |
| *Locate* without attributes | The same identifiers | The same identifiers |
| What is new | Nothing | One record for each object the probe made (one, or six with `--vendor cosmian`), in the state *Destroyed* |

In that server, the record of a destroyed **key** keeps its attributes
(name, algorithm, length, usage mask, dates, links, the reason of the
revocation, and the SHA-256 digest of the destroyed material) and not the
key material, which is empty. The record of a destroyed **certificate**
keeps the certificate itself, which is public, with the name the probe gave
it as its subject. *Get* of any of them is refused (*Object Destroyed*),
*Locate* does not find them, and *Get Attributes* still answers. Eviden KMS
has a way of its own to remove a record, outside KMIP; the probe does
not use it, as it uses nothing that is not KMIP.

If not even a record may stay, use `--read-only`, or run the probe against
a test installation of the same version: what a product needs does not
depend on what it stores.

## Stopping a run

Ctrl-C or SIGTERM for the command; for a program,
[what its language has](#as-a-library). The rule is one, in every language:

**A stop can be asked at any moment, and as many times as wanted. It stops
the measuring, the cleanup runs to its end, the call does not return before
that, and the caller learns that the run was stopped.**

| When it is asked | What happens |
|---|---|
| Before the run starts | Nothing is sent. |
| While the probe connects, or waits for an answer | That is waited for: at most `--timeout` without hearing from the server, and at most 120 seconds for a request and its whole answer. Nothing else is measured. |
| From the function that is told each request | That request is not sent, and the function is not called again. |
| While the cleanup runs, the first time or again | The cleanup goes on: no Ctrl-C cuts it. The run ends as one that was stopped. |
| With `--cleanup`, while no server has answered it | It ends, from 1.6.0 on: nothing was changed yet. Once one has answered, the cleanup goes on to its end. |
| When the program ends | It ends after the cleanup, if the language lets a program wait: [Java](java/probe.md#stopping-it), [C#](csharp/probe.md#stopping-it) and [Python](python/probe.md#stopping-it) do it alone; in Go, C, C++, Rust and Node.js the program waits for the call before it ends. |

The run ends with code 1 and the report, without a profile, and the settings
it did not reach are *not probed*. The cleanup is short: some requests for
each object of the run, each waited for as above. To end the
process without it, kill it (`kill -9`): its ledger is then what finishes.

## If a run is cut

A process that is killed (`kill -9`, a power cut) cannot finish. The probe
writes each name in a **ledger**
before it asks for the object, and the identifier as soon as it has it:
`kmipkit-probe-<run>.ledger`, in the directory of `--out`. If the ledger
cannot be made, nothing is measured; if a line of it cannot be written, the
probe makes no object from then on. The exit code is 1 in both cases. It
never writes over a ledger that is there. `--read-only` writes none. To
finish:

```bash
kmipkit-probe --cleanup --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

destroys what the ledgers of that directory list, checks it as above, and
writes a report for each, `kmipkit-probe-<run>-cleanup.md`, with a number if
it is there. Ledgers of runs that ended clean are passed over. On Unix, the
ledger of a run that is still going on, or that another cleanup is using, is
refused; everywhere, one that changed during its cleanup is not marked clean.
A ledger or a
report that fails is said, and does not stop the others; the exit code is
then 1. So it is if the directory has no ledger.

An identifier that the server gave as a *Reference* of KMIP 3.0 is in the ledger as one, and a `kmipkit-probe` of
before 1.6.0 does not read that ledger.

**A ledger is not believed.** Time has passed and the file may have changed,
so each object must be proved to be the probe's: the server must say that it
has exactly the name in the ledger and no other, and the type. If it says
another, none, one that cannot be read, or does not answer, the object is not touched, and the report has it
under *Objects that may be left*. There is one exception: a certificate
without a name, if the ledger says it is one, the server says so too, and
its subject is the one the probe gives (`O=KMIPKit probe`, and the name as
`CN`). Eviden KMS 5.30.0 keeps no name of a certificate, so this is how
those of a run are proved there; one made while that server did not read the
subject cannot be, and has to be destroyed by hand.

The ledger has the server of its run (the host, the two ports, the HTTPS
path and the name its certificate is checked against), and `--cleanup` does
nothing with the ledger of another: give them as they were then. It also has
the transport, the version and the settings the run had found to work, which
are tried first, so a server that does not read the standard forms is
cleaned up too. If the port an object was made at does not answer, the other
is asked, and there only an object proved to be the probe's counts: that it
has none does not say that it is gone. A server that opens connections and answers nothing is asked
at most 13 times, each waited for as [above](#stopping-a-run). Of a query in the HTTPS path, which may
be a credential, the ledger has only a digest, which no message nor report has. On Unix, a ledger that is a symbolic link, that another user
owns, or that others can write is refused.

Without the ledger, `--cleanup --run 3f09c2b7` looks for the names of that
run, from `kmipkit-probe-3f09c2b7-1` to `-32`. KMIP has no search by the
start of a name, so the identifier of the run is needed; it is the first
line the program prints. Here every object comes from *Locate*, so each one
must be proved to be the probe's as above. The search is 33 requests, and a
*Locate* can be slow on a server with hundreds of thousands of objects:
each object is destroyed as soon as it is found, and the command can be
given again if it was cut.

If `--cleanup` keeps saying that an object may be left and you have seen on
the server that it is not, delete the ledger.

## What the account needs

The client's certificate or credential must be allowed to do:

| For | Operations |
|---|---|
| Everything, `--read-only` included | *Discover Versions*, *Query*, *Locate*, *Get*, *Get Attributes* |
| [What else it looks at](#what-else-it-looks-at) | The operations of its table; one the account may not use is *not clear* in the report, and nothing else changes |
| `unreadable_attributes`, and the cleanup | *Create*, *Revoke*, *Destroy* |
| `extension_names` (`--vendor cosmian`) | Also *Create Key Pair*, *Activate*, *Certify* |

An account of its own, with no access to other keys, is the safest. If the
server refuses *Create*, the settings that need an object are not probed
and the report says why; the rest is measured. So it is, from 1.6.0 on, if *Locate* gives more
identifiers than the probe remembers, 64 MiB of them: it could not tell an object of its own from the others.

Give passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them. No
password is in any file the probe writes.

## How each setting is measured

A form of JSON or XML **works** when the server answers a request written
that way as it answers the same request in TTLV, where there is only one
form. If TTLV is refused too, the request says nothing and is not used. A server
without TTLV is measured [in another way](#without-ttlv).

| Setting | The requests | Object |
|---|---|---|
| `tag_names` | *Locate* of a name no object has; *Query* | no |
| `enumeration_names` | *Get* of an object that does not exist, asking for `PKCS_8`; *Locate* with `X_509`; *Locate* and *Get Attributes* of the *ID Placeholder* in one message | the last one, the probe's key |
| `mask_names` | *Locate* with a mask of one bit, and of two | no |
| `json_numbers` | *Locate* with *Maximum Items* | no |
| `json_date_times` | *Locate* with an *Activation Date* | no |
| `structure_types` | *Query*; *Locate* | no |
| `xml_namespace` | *Query* | no |
| `text_reading` | Every answer in JSON and XML is read strictly first; if that fails and reading it leniently does not, the server needs `lenient` | no |
| `negotiation` | *Discover Versions* in each version: an answer that cannot be read where a refusal was due | no |
| `unreadable_attributes` | *Get Attributes* of the probe's key, on every channel and version | the probe's key |
| `extension_names` | *Certify* with the subject in the vendor's own structure, in each form; the certificate must have it | a key pair and certificates |

For each channel in JSON or XML and each version, the probe starts from the
standard forms and tries each setting with each of its values, the others
as found so far, until a round changes nothing. A setting no value of which
works alone is tried together with each other one. If the server answers no
message at all in the standard forms, the probe first looks for the forms
it does answer, the fewest changes first, and starts from them. Where the standard form works,
it stays. At the end, the settings needed anywhere are tried all together on
each channel: where they do not work together, they are a conflict.

### Without TTLV

A server with nothing but JSON or XML over HTTPS gets a profile too (from kmipkit-probe
1.6.0 on; before, only the forms without which it answered nothing were in it).
Each request is then compared with **the same request without what the setting
changes**, over the same channel: a *Locate* with a mask, with the *Locate* of the
name alone; a *Get* that asks for `PKCS_8`, with one that asks for no format, which
is refused because the object does not exist. Where nothing is left without it
(*Query*, the *Locate* of the name, the *ID Placeholder* of the probe's key), the
form works if the server does what is asked, as KMIP says.

It shows less in one case. If a request works in no form, nobody can say whether
the server reads none of them or does not do what is asked, which TTLV tells
apart. The request is not used, and a setting with no other is **not probed**,
where with TTLV it would be *no value works*. If the server has TTLV
at some port, measure it too.

**What it cannot see.** A server that ignores what it does not understand,
and answers as if nothing had happened, looks like one that read it. That
is why `extension_names` needs certificates. For the rest, the complete
[verification](interop.md#verifying-a-server-completely) with the profile
is the check that remains.

## What else it looks at

Settings are what a client can do about a server. After them, the probe
looks at what a client cannot change, in each version, over the TTLV channel
where it made its key (attributes, on every channel). None of these requests
creates or changes anything: an operation that acts on an object is asked to
act on one that does not exist, and the answer (*Item Not Found*, or
*Operation Not Supported*) already tells whether the server has it.

| What | The requests | Departs from KMIP when |
|---|---|---|
| Protocol versions | The answers to *Discover Versions* | It lists a version it does not answer in, or answers in one it does not list |
| Each *Query Function* of the version | One *Query* for each | It is refused, or cannot be read, or lacks what KMIP requires (the operations, the object types, the vendor and *Server Information*, the random number generators, the tag and type of each extension) |
| Several operations in one message | Two *Query* | It is not answered |
| *Locate* by *Name* | A name no object has | It finds something |
| *Get*, *Get Attributes*, *Get Attribute List*, *Check*, *Obtain Lease*, *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify*, *Validate*, *Hash*, *RNG Retrieve*; from KMIP 2.1 *Ping* and *Get Constraints* | Each once | *Query* lists it and the server does not have it, or the other way round; or the answer cannot be read |
| Attributes of an object | *Get Attributes* of the probe's key (not with `--read-only`) | It sends an attribute otherwise than KMIP defines it: which ones |

Each has a verdict: **as KMIP says**, **departs from KMIP**, **not
supported** (which KMIP allows) or **not clear** (a permission that is
missing, for example). The command prints the second; the report has them
all, with what the server said: its operations, its object types, its
profiles.

**None of it changes the exit code or the profile**: there is no setting for
it. It is for knowing, before a program meets it, that this server's
*Query Extension Map* cannot be read, for instance. What each operation does
with real objects is not looked at here, nor the operations that would
create or change something: that is what
[the complete verification](interop.md#verifying-a-server-completely)
measures.

## Reading the report

| Outcome | Means | In the profile |
|---|---|---|
| **standard works** | KMIP's own form works everywhere it was tried. | — |
| **needs** *value* | The standard form does not work, and this value does, everywhere. | the setting |
| **no value works** | Neither value works. | — |
| **conflict** | One channel or version needs a value that another refuses. | — |
| **not observed** | No answer needed the setting. | — |
| **not probed** | It was not measured; it says why. | — |

The report has, in order: the result; how it compares with the profile the
library has of that server, if it has one; the table of settings and, for
each, what happened on each channel; [what else it saw](#what-else-it-looks-at),
what departs from KMIP first; the probe's own objects and what
remains of them; and every request, numbered. The notes of the profile
refer to those numbers: the report is its evidence, so keep both.

There are no passwords or key material in it. What the server wrote is
shown as text and cannot format the page. It does have the host name, and
the messages of the server may name things of yours: read it before you
publish it.

## When something needs a person

Exit code 2. The profile is still written, with the settings that were
decided.

- **No value works.** First look at the messages of the server in *Every
  request*: perhaps it does not support the operation or the attribute, and
  no form would help. If it supports it and reads no form of it, this is a
  deviation KMIPKit has no setting for:
  [open an issue](https://github.com/garaguv/KMIPKit/issues) with the
  report.
- **Conflict.** A profile has one value for each setting. Put in it the one
  of the channel you use and give the other on the connection that needs it
  ([three levels](profiles.md#three-levels)), or measure only your channel:
  `--transports json-https`.

## Using the profile

Load it and give it to the connection
([loading a profile](profiles.md#loading-a-profile-at-run-time)):

```rust,ignore
use kmipkit::{Client, profiles::Profile};

let profile = Profile::from_file("acme-kms-profile.yaml", "1.2.0")?;
let mut client = Client::builder("kms.example.com").profile(profile).connect()?;
```

To see what the server does with it, run the verification with the profile
([interop.md](interop.md#verifying-a-server-completely)): it creates many
objects, so use a test server.

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports ttlv-tls,json-https --profile probe/acme-kms-1.2.0-profile.yaml
```

[adding-a-server.md](adding-a-server.md) has the whole way, with the
server's preparation and how to read what comes. Then [contribute it](../CONTRIBUTING.md#contributing-a-server-profile), so
that everyone has it without measuring.

If the library already has a profile of that product and version, it does
not load another that says something else, unless the built-in one sets
nothing: then yours wins (from 1.6.1 on). The report says where the two
differ. To try yours all the same, give it another name with `--product`.

## Options

Those of the connection have the names of `kmipkit-verify`, and there are some more. Each can be given
in the environment too: `--tls-port` is `KMIPKIT_PROBE_TLS_PORT`. A flag
wins. The variable of an option without a value is `1`, `true`, `yes` or
`on`, or `0`, `false`, `no` or `off`, in any case; with anything else, or
empty, the command says so and does nothing. So it does with a variable
`KMIPKIT_PROBE_...` of no option, or that is not UTF-8, and with an option
that is missing its value (a value that begins with `--` is given as
`--product=--x`): what was lost could be `--read-only`. A program with more rights than who
started it (setuid) reads none of the variables, from 1.6.0 on.

| Option | What it is |
|---|---|
| `--host HOST` | The server. The only one required. |
| `--transports LIST` | `ttlv-tls`, `ttlv-https`, `json-https`, `xml-https`, separated by commas. Default: all. One in TTLV says more: JSON and XML are compared with it ([without it](#without-ttlv)). |
| `--versions LIST` | `2.0`, `2.1`, `3.0`. Default: all. |
| `--tls-port`, `--https-port`, `--https-path` | Default: 5696 both, and `/kmip`. Eviden KMS has HTTPS on 9998: `--https-port 9998`. |
| `--ca`, `--cert`, `--key`, `--pkcs12`, `--pkcs12-password`, `--server-name`, `--cipher-list`, `--insecure` | TLS: how the server is verified and who the client is. |
| `--cipher-suites`, `--groups`, `--signature-algorithms`, `--minimum-tls-version`, `--maximum-tls-version` | TLS too: what is offered, for a server or a policy with [a list](tls-recipes.md). From 1.5.0 on. |
| `--crl-file FILE` | The [revocation lists](tls-recipes.md#revoked-certificates) (PEM) that the server's certificate and its chain are looked for in, read for each connection. From 1.5.0 on. |
| `--require-subject-alt-name` | Look for the name of the server only in the *Subject Alternative Name* of its certificate, and not in its *Common Name* ([where](tls-recipes.md#the-name-of-the-server)). From 1.6.0 on. |
| `--disable-tls-session-reuse` | Make a whole TLS handshake for every connection, and not one that takes up [the session](tls-recipes.md#reusing-sessions) of an earlier one. From 1.6.0 on. |
| `KMIPKIT_PROBE_KEY_PASSPHRASE` | The passphrase of `--key`, when it is encrypted. Only a variable: a command line is seen by every user of the machine. From 1.5.0 on. |
| `--timeout SECONDS` | How long to wait in each read and write, at least 1. Default: 30. |
| `--connect-timeout`, `--exchange-timeout` | In seconds: how long to wait for the connection to open (default: `--timeout`), and how long a request and its whole answer may take (default: 120). From 1.5.0 on. |
| `--connection MODE` | `persistent` (default), or `per-request`: a connection for each request, for a server that closes it after its answer. From 1.5.0 on. |
| `--username`, `--password` | A *Username and Password* credential in every request. |
| `--device-serial-number`, `--device-password`, `--device-identifier`, `--network-identifier`, `--machine-identifier`, `--media-identifier` | A *Device* credential in every request, with the former or without. Any of its fields but the password sends it. From 1.5.0 on. |
| `--vendor NAME` | The product's [vendor tables](vendors.md), if KMIPKit has them (`cosmian`): the profile then has `vendor`, and `extension_names` is measured. |
| `--product NAME`, `--product-version X.Y.Z`, `--product-vendor NAME` | What the profile says the product is, instead of what the server says. Required when [the server does not say it](#what-the-server-says-it-is). |
| `--read-only` | Send nothing that creates or changes anything. |
| `--out DIR` | Where the files go, never over one that is there. Default: the current directory. |
| `--cleanup` | [Finish a run that was cut](#if-a-run-is-cut). Not with `--read-only`, `--replay` or `--transcript`. |
| `--run ID` | With `--cleanup`, the run to finish. Without it, the identifier of this run. |
| `--transcript FILE` | Also write every exchange in a new file, [without credentials or key material](#what-a-transcript-has), to play the run back. |
| `--replay FILE`, `--date YYYY-MM-DD` | Play a transcript back instead of talking to a server: the same `--run`, `--date`, `--vendor`... as the run it records. Not with `--transcript`. |

A wrong setting of TLS is said before the run, by the name it was given with, `--crl-file` or
`KMIPKIT_PROBE_CRL_FILE`: a file that cannot be read or has something else, a passphrase that does not open the
key, a name that OpenSSL does not have. A key in a device is asked for then, once more than the connections of
the run ask for it. From 1.5.0 on.

### What a transcript has

Every request and answer, in TTLV and in the text that was sent, without
what may be secret: the *Authentication* of the requests is taken out, the
bytes of every Byte String and Big Integer are zeros (but a certificate and
the number of a request), and so is everything inside *Key Value*, *Key
Material*, *Opaque Data Value*, *Credential*, *Password* and the others that
hold secrets. **An answer that could not be read is left out**, because
nobody can say what it has: the transcript says that there was one. Like the
report, it has the names and the messages of the server: read it before you
publish it.

## As a library

A program can measure a server itself, and have the findings, the objects,
the profile and the report as values:

| Language | Measure | Finish a run that was killed | How it is stopped |
|---|---|---|---|
| [Rust](rust/probe.md) | `kmipkit_probe::run` | `kmipkit_probe::cleanup_run` | The flag `Options::stop` |
| [C](c/probe.md) | `kmip_probe_run` | `kmip_probe_cleanup` | `kmip_probe_stop_now`, from any thread or a signal handler |
| [Java](java/probe.md) | `Probe.run` | `Probe.cleanup` | `Thread.interrupt()`, or the end of the JVM |
| [C#](csharp/probe.md) | `Probe.Run` | `Probe.Cleanup` | A `CancellationToken`, Ctrl-C, or the end of the process |
| [C++](cpp/probe.md) | `kmipkit::Probe::run` | `kmipkit::Probe::cleanup` | `ProbeStop::stop()`, from any thread |
| [Python](python/probe.md) | `kmipkit.probe.run` | `kmipkit.probe.cleanup` | Ctrl-C (`KeyboardInterrupt`), or a `ProbeStop` |
| [Go](go/probe.md) | `kmipkit.Probe` | `kmipkit.ProbeCleanup` | The end of the context |
| [Node.js](node/probe.md) | `probe.run` | `probe.cleanup` | An `AbortSignal` in `signal` |

In all of them:

- What is measured, the rules of [what it leaves](#what-it-leaves-on-the-server)
  and the result are the same: there is one implementation.
- However the run ends, the cleanup has run when the call returns
  ([the rule](#stopping-a-run)). The library catches no signal: the program
  does, as each language's page says.
- The only file it writes is the ledger, if it is given a path. Without one,
  nothing says what a process that is killed had made: only the identifier
  of the run, if the program knows it, finds it again.
- A function of the program's can be told each request before it is sent.

### What can change

The profile is for programs, and its format is settled
([`format: 1`](profiles/format.md)). So are the exit codes and the names of
the settings and their values. The report, what the command prints and the
words of a finding or of an observation are for people, and change between versions; so do the
requests of a run and their numbers, so a transcript may play back only with
the version that recorded it. A later version may measure more settings.

How it is tested, and against what:
[testing.md](testing.md#the-profile-probe). Why it is made this way:
[decision 0033](decisions/0033-the-profile-probe.md).
