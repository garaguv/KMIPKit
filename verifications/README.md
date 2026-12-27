# Verifications

Programs that verify what a KMIP server does: they try everything KMIP
defines against it, check by check, and write what they found as a document.
The same checks for every server, so that the documents can be compared.

Use one before you depend on a server: to know which operations, object
types, algorithms and attributes it really has, in which KMIP versions and
encodings, and where it departs from the standard. A report looks like
[the one of Cosmian KMS 5.30.0](../docs/interop/cosmian-kms-5.30.0.md).

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.

| | |
|---|---|
| `rust/` | `kmipkit-verify`, built on the Rust library ([`rust/README.md`](rust/README.md)). |
| `c/` | `kmipkit-verify-c`, built on the C ABI ([`c/README.md`](c/README.md)): the same checks, options and report. |
| `java/` | `kmipkit-verify-java`, built on the Java binding ([`java/README.md`](java/README.md)). |
| `csharp/` | `KmipKit.Verify`, built on the C# binding ([`csharp/README.md`](csharp/README.md)). |
| `cpp/` | `kmipkit-verify-cpp`, built on the C++20 binding ([`cpp/README.md`](cpp/README.md)). It compiles the files of `c/` that make no request. |
| `python/` | `kmipkit-verify-python`, built on the Python binding ([`python/README.md`](python/README.md)). |
| `go/` | `kmipkit-verify-go`, built on the Go binding ([`go/README.md`](go/README.md)). |
| `node/` | `kmipkit-verify-node`, built on the Node.js binding ([`node/README.md`](node/README.md)). |
| `claims/` | What each server's documentation says it supports, as data, to compare with what is measured. Shared by every language. |

One project per language: when the library exists in another one, its
verification goes in a folder next to `rust/`, with the same checks, the same
options and the same report. Two reports of the same server made with two
languages must say the same: a difference is a defect of one of the
libraries, or something one of them cannot do.

## Running it

One language is enough to know a server. There are two ways, and the report is the same:

| | With | For whom |
|---|---|---|
| [The published packages](#with-the-published-packages) | The library as the registries serve it | Who has a server to try. Only the program of Rust needs Rust |
| [The sources](#with-the-sources) | The library built from this repository | Who changes KMIPKit, or needs a function that is not published yet |

### With the published packages

Take the programs of a release, and give them the packages of that release. A program uses the
functions of its own version of the library: one of another version may not build
([decision 0083](../docs/decisions/0083-the-verification-with-the-published-packages.md)).

```bash
V=1.5.0
curl -L https://github.com/garaguv/KMIPKit/archive/refs/tags/v$V.tar.gz | tar -xz
cd KMIPKit-$V/verifications
```

`$V` is also the version of each package, unless the table *Packages* of [its
release](https://github.com/garaguv/KMIPKit/releases) says another one. Then, in one language, from
that folder. The options are [below](#the-options); here `OPTIONS` stands for them, and
the least are `--host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem`.

**Rust**, with [Rust](../docs/platforms.md) and OpenSSL 3 with its headers:

```bash
cargo add --package kmipkit-verify kmipkit@=$V kmipkit-agility@=$V
cargo run -p kmipkit-verify -- OPTIONS
```

**C**, with `make`, a C compiler and OpenSSL 3 with its headers. The archives are for each platform
([which](../docs/releases.md#what-a-release-contains), and [how to check
them](../docs/releases.md#checking-a-download)):

```bash
mkdir kmipkit
for library in kmipkit_c kmipkit_agility_c; do
    curl -LO https://github.com/garaguv/KMIPKit/releases/download/v$V/$library-$V-linux-x86_64.tar.gz
    tar -xzf $library-$V-linux-x86_64.tar.gz --strip-components=1 -C kmipkit
done
make -C c KMIPKIT_INC=$PWD/kmipkit/include AGILITY_INC=$PWD/kmipkit/include KMIPKIT_LIB=$PWD/kmipkit/lib
c/kmipkit-verify-c OPTIONS
```

**Java**, with JDK 22 or later and Maven. The version is in its `pom.xml`:

```bash
mvn -f java/pom.xml package
java -jar java/target/kmipkit-verify.jar OPTIONS
```

**C#**, with the .NET 8 SDK:

```bash
cd csharp/KmipKit.Verify
dotnet remove reference ../../../bindings/csharp/src/KmipKit/KmipKit.csproj \
    ../../../bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj
dotnet add package KmipKit --version $V
dotnet add package KmipKit.Agility --version $V
dotnet run -- OPTIONS
```

**C++**, with CMake, a C++20 compiler with `std::format` and OpenSSL 3 with its headers. The binding is
published as sources, which are those of this folder; CMake downloads the C libraries:

```bash
cmake -S cpp -B build -DKMIPKIT_AGILITY_CPP_FETCH_C=ON
cmake --build build --parallel 4
build/kmipkit-verify-cpp OPTIONS
```

**Python**, 3.10 or later:

```bash
python3 -m venv venv
venv/bin/pip install --require-hashes -r python/requirements.txt
venv/bin/pip install kmipkit==$V kmipkit-agility==$V
PYTHONPATH=python/src venv/bin/python -m kmipkit_verify OPTIONS
```

**Go**, 1.24 or later, with a C compiler, `pkg-config` and OpenSSL 3 with its headers. A command of the
module downloads the C libraries, which a Go module cannot carry:

```bash
cd go
M=github.com/garaguv/KMIPKit/bindings
go mod edit -dropreplace=$M/go -dropreplace=$M/go-agility \
    -require=$M/go@v$V -require=$M/go-agility@v$V
go mod tidy
eval "$(go run $M/go/cmd/kmipkit-library@v$V -agility)"
go build -o kmipkit-verify-go .
./kmipkit-verify-go OPTIONS
```

**Node.js**, 22.18 or later:

```bash
cd node
npm install --omit=dev --ignore-scripts kmipkit@$V kmipkit-agility@$V
node src/main.ts OPTIONS
```

### With the sources

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

The same in C, with the same options:

```bash
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
```

```bash
make -C verifications/c
```

```bash
verifications/c/kmipkit-verify-c --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

In Java, C#, C++, Python, Go and Node.js the options are the same too; the README of each
says how it is built and run. For a server nobody has tried yet, start with
[adding-a-server.md](../docs/adding-a-server.md).

### The options

With only the server and who the client is, it verifies every KMIP version the server offers (of 2.0, 2.1 and 3.0)
over TTLV on TLS, port 5696, and writes `<server name and version>-results.md`
in the current directory. The options, which `--help` lists:

| Option | |
|---|---|
| `--host HOST` | The server. The only one required. |
| `--suite LIST`, `--list-suites` | What is tried, separated by commas, and what there is to try: [the suites](#the-suites). Default: `kmip`, and `vendor` too with `--vendor`. |
| `--transports LIST` | `ttlv-tls`, `ttlv-https`, `json-https`, `xml-https`, separated by commas. Every check runs once over each. Default: `ttlv-tls`. |
| `--versions LIST` | `2.0`, `2.1`, `3.0`. Default: those of them the server lists in *Discover Versions*. |
| `--tls-port`, `--https-port`, `--https-path` | Default: 5696, 5696 too and `/kmip`: many servers have HTTPS on a port of its own. |
| `--ca`, `--cert`, `--key`, `--pkcs12`, `--pkcs12-password`, `--server-name`, `--cipher-list`, `--insecure` | TLS: how the server is verified and who the client is. |
| `--ipv6-host ADDRESS` | An IPv6 address of the server, for the IPv6 check. Default: one `--host` has (it is one, or its name has one); with none, that check is not tried. |
| `--connection MODE` | `persistent` (one connection kept open, the default) or `per-request` (a new connection for each request, for a server that closes it after each answer). |
| `--timeout SECONDS` | How long to wait for the server in each read and write. Default: 30. |
| `--username`, `--password` | A *Username and Password* credential in every request. |
| `--vendor NAME` | The product, if KMIPKit has its tables (`cosmian`). Its own items are written by name in the flexible way, and the suite `vendor`, what it adds to KMIP, runs too. |
| `--vendor-cases DIR` | Only in Rust. A folder with [cases of your own](../docs/vendor-cases.md), requests and right answers in files, of the suite `vendor`. |
| `--profile FILE` | A server profile, as [`kmipkit-probe`](../docs/probe.md) writes it: the flexible way is then its settings. |
| `--claims FILE` | What the server's documentation says, to compare with what is measured. |
| `--name NAME`, `--output DIR` | The name of the report and where it is written. |
| `--only TEXT` | Only the checks of the rows whose name contains the text; no report is written. A check that is the evidence for other rows too is counted in them, and one that belongs to another row is not run though it is evidence for this one. |
| `--verbose` | Print the checks that pass too. |

Every option can be given in the environment instead: `--tls-port` is
`KMIPKIT_INTEROP_TLS_PORT`. That is the place for a password.
A switch (`--insecure`, `--verbose`, `--help`) is there `1`, `true`, `yes` or
`on`, or `0`, `false`, `no` or `off`; with anything else the program stops
before it does anything (`check-options.sh` holds it in every language).

The program ends with 0 when the verification was done, whatever the server
supports, and with 1 when it could not be done (the server cannot be
reached, an option is wrong) or it left objects on the server.

### The suites

[`suites.txt`](suites.txt) says what each one tries, its parts, and what it needs of the server; it
is what `--list-suites` prints. Each has a result of its own, and they are never added up. A check
that needs an option or an operation that is not there is *not run*, which is no failure.

| Program | Suites |
|---|---|
| Rust | All, with those that measure the server or a program made in Rust: `oasis`, `security`, `load` and `tools` ([`suites-rust.txt`](suites-rust.txt)) |
| C, C++, C#, Go, Java, Node.js, Python | `kmip`, `post-quantum`, `agility`, `data`, `signing`, `transfer`, `client` and `vendor`. Asked for one of the four of Rust, they end with 1 and say so |

They have the same rows, and say the same of a server. These are the exceptions; a language that
is not named does as Rust:

| Row | In Rust | In the others |
|---|---|---|
| *Those of the product* and *Those of --vendor-cases* (`vendor:cases`) | Run | **The seven**: not run, only the program in Rust plays files |
| *Error: what was closed* | Not run: using what is closed does not compile | **C**: not run, what was freed is not to be used. **The other six**: run |
| *Envelope: a writer that takes a part each time* | The rest is written | **C, C#, Java, Node.js**: not run, a writer takes all or fails. **C++, Go**: a writer that takes less than it is given has failed, and the check is that the error says so |
| *Platform key: a TLS server* | Run | **C, C++, Node.js, Python**: run with `--pkcs11-module`, through the PKCS#11 module. **C#**: not run, `SslStream` takes no such key in .NET 8 |
| *Platform key: a certificate request* | The request is read, and its signature verified | **Node.js**: only its signature is verified, since `node:crypto` reads no request |
| The columns of a database (`data:field-encryption`) | The envelope, with the column as its context | **Go**: the package `sqlfield`; a moved value is written again under the new key. **Java**: the function of [the guide](../docs/java/envelope.md), to copy |

### The eight at once

```bash
cargo xtask verify --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

Builds the C libraries and the eight programs, runs them one after another with
the options given, and compares what they say check by check. The reports go
to `target/verify/<language>/` (or `--output DIR`), next to `comparison.md`.
It ends with an error if one cannot be built, does not end well, runs no
check (an `--only` that matches no row), or says something else than the
others.

Everything is built each time: a program left from before a change would
measure another thing and nothing would say it. They never run at the same
time, because some checks change what the whole server does for a moment.

| Language | What it needs | Says another |
|---|---|---|
| Rust, and the C libraries | `cargo`, OpenSSL with its headers | `CARGO` |
| C | `make`, a C compiler, OpenSSL with its headers | `CC` |
| Java | JDK 22 or later and Maven | `JAVA_HOME`, `MVN` |
| C# | .NET 8 SDK | `DOTNET` |
| C++ | `cmake`, a C++20 compiler with `std::format` (CI builds it with the GCC of `ubuntu-latest`), OpenSSL with its headers | `CMAKE`, `CXX` |
| Python | `verifications/python/.venv`, [installed once](python/README.md#installing) | |
| Go | `go`, `pkg-config`, a C compiler | `GO` |
| Node.js | Node.js 22.18 or later with npm, a C compiler | `NODE`, `NPM` |

`--languages rust,c` runs only those, and `--build-only` only builds.

### The eight with the published packages

```bash
cargo xtask verify --published --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

The same, with what the registries serve: crates.io, Maven Central, NuGet, PyPI, npm, the Go proxy
and the releases of GitHub. It is the proof that a release works, and it does by itself what is
[above](#with-the-published-packages).

- **The program of each language is that of the tag of its package** (`java-v1.5.0`), the newest that
  this clone has: `git fetch --tags` first. `--published 1.4.0` takes the newest up to that version.
- **It is copied to `~/.cache/kmipkit-verify/<language>/`**, without the sources of the library, and
  built there with nothing left from another time: a new environment of Python, a new
  repository of Maven, a new folder of packages of NuGet.
- **A registry that does not have the version yet** is named, with what it has: "its program needs
  kmipkit 1.5.0, and the newest of Maven Central is 1.4.0". `--wait 60` asks again for an hour.
- **One language that fails does not stop the others**: they run, and the command ends with an
  error that names it.
- Each report, and `comparison.md`, says that it was with the published packages, and which. The
  command fails if the program says another version of the library than the one of its package.

It needs `curl`, `tar`, `git` and [the tools above](#the-eight-at-once), and for Python `uv`
(`UV` says another). Linux and macOS; tried on Linux.

The programs up to 1.4.0 do not have the suites. They try *Set Constraints* and *Set Defaults*
without being asked, and leave the server with none: the command says so before it starts.

## What a run does

Every check is one thing tried in one configuration (a KMIP version over a
transport): an operation, an object type, a key format, an algorithm, an
attribute. It is tried **the standard way** first, with the library as it is
by default, which is strictly what KMIP says. Only if that does not pass, it
is tried again **the flexible way**, with the options the library has to
adapt to a server: the other forms the KMIP Profiles allow for enumerations
and masks in JSON and XML, and attributes that cannot be read kept apart
(the settings of the server profiles, [`docs/profiles.md`](../docs/profiles.md)).
Passing either way counts as compatible, and the report says which. When
both ways fail, the report shows the flexible way's outcome, the furthest
the check got (what the server does once it can read the request), with
the standard way's failure as a note ("the standard way: ...") when it was
another.

The programs do the same the flexible way: enumeration values in
hexadecimal, masks as numbers (`MaskNames::Number`; `MaskNames.NUMBER` in
Java, Python and Node.js, `MaskNames.Number` in C#, `MaskNames::Number` in C++, `MaskNamesNumber` in Go, `KMIP_MASK_NAMES_NUMBER` in C),
and unreadable attributes kept apart. By default the library writes masks
by the names of their bits, as KMIP's test cases do; a server that reads
only numbers, as Cosmian KMS 5.30.0 does in JSON, gets them from its
profile or, here, the flexible way. Against such a server every JSON check
that sends a mask fails the standard way, by design.

All of them can take the flexible way from a server profile instead
(`--profile FILE`, as [`kmipkit-probe`](../docs/probe.md) writes it):
[how](rust/README.md#with-a-profile).

The flexible way, a check may also follow a rule the standard lets a server
have and gives no way to learn. There is one: a *Rotate Name* is then the
*Unique Identifier* of its object, set with *Add Attribute*.

A check never stops the run. The objects it creates have a name that starts
with `kmipkit-interop-` and are destroyed when it ends; the report lists any
that could not be, and the program then ends with 1.

In KMIP 3.0 it also creates users, groups and credentials, if the server lets
it, and removes them with *Destroy* or, where that is refused, *Obliterate*.
One that neither removes is in that list: take it out yourself, because it
could let somebody in.

## Every night

The workflow `interop.yml` runs the eight programs against Cosmian KMS
5.30.0 in a container ([`cosmian/`](cosmian/README.md)): they must say the
same of every check, and the summary of the Rust report must be the one
published in `docs/interop/`.

## After each release

The workflow `interop-published.yml` runs the eight [with the published
packages](#the-eight-with-the-published-packages), against the same server, when the workflow of a
release ends, and by hand with a version:

```bash
gh workflow run interop-published.yml -f version=1.5.0
```

It waits up to two hours for the registries. One that is late is an error that names it.

## The connection

The table *Connection* is about how the server is reached, not about a
message: whether it accepts TLS 1.2 when nothing newer is offered, and TLS
1.3 when nothing older is accepted (KMIP allows nothing older than 1.2, so
nothing older is tried), whether it agrees on the group `X25519MLKEM768` in
TLS 1.3 (tried with OpenSSL 3.5 or later), and whether it answers at an IPv6
address. Each sends *Query* on a connection of its own. One of them failing to connect is
its result, not a server out of reach: it does not make the run end with 1.

Three checks of the *Credential* row send *Query* with another credential
than the run's: a *Username and Password* of their own, a *Device* credential,
and none, even if `--username` gives one.

## Tokens

The rows of *Sign and Signature Verify* that start with `JWS:` sign a
[JSON Web Token](../docs/jwt.md) with `JwsKey`, as a program does. The other rows
of that table try each form of the parameters by itself; these try the one the
library sends, which says the algorithm in the two ways that servers read. *Wrong
result* means a server signs in another way than it was asked, and no token can
be signed there with that algorithm.

The three rows `Digested Data` say whether the server signs a digest as it is and does
not hash it again. It is what a [key of the KMS as a private key of the
platform](../docs/platform-keys.md) needs with the libraries that give it a digest;
with those that give the message, the rows `JWS:` have the same request.

The row `Wrapped for a cloud` says whether the server can wrap a private key as [taking a
key to a cloud](../docs/byok.md) needs: a new AES key under an RSA public key of another,
and the private key, in PKCS#8, under that AES key. The rows `RSA-OAEP` have the
other form, of a symmetric key under the RSA key alone. *Wrong result* means the server
wrapped something else than the key, or gave it in clear.

## The package of crypto-agility

The rows of the table *Crypto-agility* that start with `Policy:` use the
package of crypto-agility of each language
([agility.md](../docs/agility.md)). Its rows with no prefix measure
what the server does by itself; in these the package does the work, with a
policy of their own: keys made by recipe, requests that rules refuse, fill
in or report, the mark in a key, the inventory, a policy that changes while
the program runs, rotation, migration, data encrypted again, and two
signatures. One that does not pass says what a program with policies cannot
do on that server: *server refuses* if a request was refused, and *wrong
result* for what the package says by itself.

*Policy: whether the server can make its keys* compares what the package
says before making a key with what happens.

The central server of policies is not tried here: it needs the certificate
of a server, which a verification is not given. It is in the examples that
[`cosmian/agility-examples.sh`](cosmian/README.md) runs.

`--only "Policy:"` runs these rows alone.

## Envelope encryption

The four rows of the table *Crypto-agility* that start with `Envelope:` use
the envelope encryption of each language ([envelope.md](../docs/envelope.md)):
data sealed by the program with a data key that a KMS key protects with
*Encrypt* and *Decrypt* in AES-GCM. They need only that of the server. Each
check makes its own AES keys and destroys them when it ends.

- *seal and open*: the data comes back as it was sealed.
- *a changed byte or another context is refused*: both fail with the kind
  *Integrity*, and not with another error.
- *rewrap to another key*: the data moves to a second KMS key and opens
  with it.
- *rewrap of files, resumable*: three sealed files move to
  a new key with `rewrap_files`; a second run rewraps nothing more, and a
  file opens with the new key.

One that does not pass says what a program that seals data cannot do on
that server. `--only "Envelope:"` runs these rows alone.

## Certificates

The two rows of the table *Crypto-agility* that start with `Certificates:` use
the list and the renewal of each language ([certificates.md](../docs/certificates.md)).

- *the one that ends soon*: a certificate made here, of 30 days, is registered,
  and the list of those that end within 60 has it, with its date. It reads
  every certificate the client sees.
- *one issued again*: the server certifies a key, and the certificate is
  renewed, with nothing left to look at but its dates: two issued one after the
  other can end at the same time. If the server refuses to do it without
  a PKCS#10 request, it is asked again with one, and the report says so.

*Server refuses* in the second means that there is no renewal through that server:
the list is still of use. `--only "Certificates:"` runs these rows alone.

## What is tested in each version

Every check runs in every version, written in the forms of that version (a
*Name* is a structure in 2.0 and 2.1 and a text in 3.0). What a version does
not have is not sent, and is reported as *not in this version*. What is of
one version is here:

| Version | What it has of its own |
|---|---|
| 2.0 | Nothing: it is what the three share. That the server keeps to it when it is spoken to in 2.0: it lists no operation or object type of a later version, and gives no attribute of one. *Link* and *Object Group*, also in 2.1. |
| 2.1 adds to 2.0 | *Ping*; *Set Constraints* and *Get Constraints*; *Set Defaults*, read back with *Query*; *Query Asynchronous Requests* and *Process*, by themselves and with a request that is really pending; the *Rotate* attributes, and what a *Re-key* does to them in the new key and in the old one. |
| 3.0 changes | Links and groups: an attribute for each type of link, *Create Group* and *Group Link* in place of *Object Group*. The *Unique Identifier* is always written, and can be a reference by *Name*. |
| 3.0 adds | *Deactivate*, with its reason; *Obliterate*; *Create Credential* (password, device, one time password, hashed password, certificate), *Create User* and *Create Group*; *Encapsulate* and *Decapsulate* (ML-KEM, RSASVE); *Query Credential Information*; *Object Class*, the counters of use, *NIST Security Category*; post-quantum keys by their own names, as a seed, and signatures with a *Context String*. |

The checks of one version are in `rust/src/checks/versions.rs` and its
equivalents, but those that are about one operation or attribute among many
(*Ping*, *Rotate Interval*), which are with the rest of them. The table *What
each KMIP version defines* of the report has the rules that go through the
whole protocol.

## The report

- A summary: checks by outcome, in each configuration.
- One table for each part of KMIP: what was measured in each version, and,
  with `--claims`, what the documentation says and where the two differ.
- For every check that did not pass the standard way, what was sent and what
  came back.
- Every check, one line each.

The reports of the servers verified so far, and the analysis of each, are
in [`docs/interop/`](../docs/interop/README.md).

## Claims

A claims file says, row by row, what a server's documentation claims. The
format is described at the top of
[`claims/cosmian-kms-5.30.0.claims`](claims/cosmian-kms-5.30.0.claims); the
tables and rows are those of [`rust/src/catalogue.rs`](rust/src/catalogue.rs).
A row that is not in the file counts as not mentioned, and a row that is not
mentioned and works is marked as a difference. A table the file has no
section for, and a KMIP version its `versions:` line does not name, are not
covered: their Claimed cells are empty and nothing is compared.

## Adding a check

A check goes in the file of `rust/src/checks/` for its part of KMIP, and its
row in `rust/src/catalogue.rs` if it is new. It is about KMIP, not about a
server: what only one product does is a row of the suite `vendor`, in the table of that
product, and runs only when `--vendor` names it.

A check added to the Rust program is added to the other seven (C++ compiles
the catalogue of C): the eight
must give the same counts against the same server, and that is how a
forgotten one is noticed
([decision 0020](../docs/decisions/0020-the-bindings.md)).

A new row goes in the catalogue of every language: `cargo xtask check`
fails, naming each row that differs, unless the seven catalogues
(`catalogue.rs`, `catalogue.c`, `catalogue.go`, `Catalogue.java`,
`Catalogue.cs`, `catalogue.py`, `catalogue.ts`) hold the same tables and the same rows in the same order.
It compares the rows, not the checks of each row: those are code, and only
a run against a server shows a check that one program lacks.

## Status

Three servers have been verified
([the record](../docs/interop.md#servers-tested)). Every check had the
same outcome in every program: the seven there were then, against the three, on 2026-12-22. The ten checks of 1.3.0 have been
run since on Cosmian KMS and Utimaco ESKM, in Rust and Python (2026-12-23). The
program of Node.js came after: it has met Cosmian KMS alone, [every night](#every-night),
where the eight said the same on 2026-12-26.

- **Cosmian KMS 5.30.0**, in KMIP 2.0 and 2.1, over TTLV and JSON: of 3804
  checks, 1886 pass the standard way and 833 more only the flexible way, 443
  are refused, 4 are library errors, 332 wrong results and 306 not in the
  version (most of them, of KMIP 3.0). Over JSON almost every check passes
  only the flexible way, because the server refuses masks by name.
- **Utimaco ESKM 8.54.9**, in KMIP 2.0, 2.1 and 3.0, over TTLV: of 1887
  checks, 1252 pass, all the standard way; 445 are refused, 9 are library
  errors, 64 wrong results, 111 not in the version and 6 transport errors
  (TLS 1.3, which the server refuses)
  ([the analysis](../docs/interop/utimaco-eskm-8.54.9.md#the-differences)).
- **PQCToday KMIP server 0.17.0**, in KMIP 3.0, over TTLV: of 619 checks,
  300 pass, all the standard way
  ([the analysis](../docs/interop/pqctoday-kmip-0.17.0.md#the-differences)).

XML is accepted by the programs and has not met a server yet. What another
server shows to be an assumption about Cosmian in a check is a defect of the
check ([decision 0016](../docs/decisions/0016-verification-is-its-own-project.md)).

On every change CI builds and starts the programs, with no KMIP server
([testing.md](../docs/testing.md#continuous-integration)); they run against
one [every night](#every-night).

## Moving keys from another server

Three checks say what a server does of what [moving the keys of a server to
another](../docs/transfer.md) asks of the target. In the row *Import*, "a Deactivated key of
another server, with its dates": whether it keeps the state, the dates and the Alternative Name
that marks the object. In the row *Register*, "a key of another server, with its dates and an
Alternative Name": the same of what *Register* takes, and whether *Locate* finds the object by that
name, which is how a run that lost its journal knows what is there. *Wrong result* names the
attributes that it did not keep. In the rows of *key wrapping*, "Import a key wrapped with OpenSSL,
unwrapping it": whether the target opens the key, so that the wrapping key is not needed after the
move. Of the source, look at the rows *Export*, and at "Export wrapped" in those of *key wrapping*.
