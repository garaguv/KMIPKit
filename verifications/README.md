# Verifications

Programs that verify what a KMIP server does: they try everything KMIP
defines against it, check by check, and write what they found as a document.
With [`--suite`](#the-suites), also what KMIPKit does with it.
The same checks for every server, so that the documents can be compared.

Use one before you depend on a server: to know which operations, object
types, algorithms and attributes it really has, in which KMIP versions and
encodings, and where it departs from the standard. A report looks like
[the one of Eviden KMS (formerly Cosmian KMS) 5.31.0](../docs/interop/cosmian-kms-5.31.0.md).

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
| `runners/rust/` | `kmipkit-verify`, built on the Rust library ([`runners/rust/README.md`](runners/rust/README.md)). |
| `runners/c/` | `kmipkit-verify-c`, built on the C ABI ([`runners/c/README.md`](runners/c/README.md)): the same checks, options and report. |
| `runners/java/` | `kmipkit-verify-java`, built on the Java binding ([`runners/java/README.md`](runners/java/README.md)). |
| `runners/csharp/` | `KmipKit.Verify`, built on the C# binding ([`runners/csharp/README.md`](runners/csharp/README.md)). |
| `runners/cpp/` | `kmipkit-verify-cpp`, built on the C++20 binding ([`runners/cpp/README.md`](runners/cpp/README.md)). It compiles the files of `runners/c/` that make no request. |
| `runners/python/` | `kmipkit-verify-python`, built on the Python binding ([`runners/python/README.md`](runners/python/README.md)). |
| `runners/go/` | `kmipkit-verify-go`, built on the Go binding ([`runners/go/README.md`](runners/go/README.md)). |
| `runners/node/` | `kmipkit-verify-node`, built on the Node.js binding ([`runners/node/README.md`](runners/node/README.md)). |
| [`catalog/`](catalog/) | Suite descriptions and the source of the comments above each check. |
| [`vendors/`](vendors/) | Each product has its own `claims/` for documented capabilities and `cases/` for XML test cases, as needed. |
| [`fixtures/`](fixtures/) | Test data shared by the programs, including post-quantum keys. |
| [`servers/`](servers/) | Scripts and settings to start test servers. |
| [`tests/`](tests/) | Checks of the verification programs and the examples. |
| [`results/`](results/) | Recorded passes against real servers and the runs they came from. |

One project per language: when the library exists in another one, its
verification goes in a folder next to `runners/rust/`, with the same checks, the same
options and the same report. Two reports of the same server made with two
languages must say the same: a difference is a defect of one of the
libraries, or something one of them cannot do.

## Verify a capability declaration

The [Markdown template](catalog/capabilities.md) lists the protocol capabilities
in the verification catalog. Copy it and fill in the cells for your test
server. Keep the table headings and columns when editing by hand or with an
AI tool. Explanatory prose and unrelated tables can go outside the capability
tables. Omitted rows are outside the scope of the declaration.

| Cell | Meaning | What the verifier does |
|---|---|---|
| `X` | Declared support | Runs the associated checks and compares their results with the declaration. |
| `-` | Declared unsupported | Skips the checks for this cell. |
| `?` | No declaration | Runs the checks and reports what it found under Discovered. |
| `N/A` | Outside this version of KMIP | Skips this cell. |

Set unused transports to `-`. A test can rely on another operation for setup or
cleanup. The report names those steps and records any prerequisite that prevented
the test from running. A capability with no evidence is inconclusive.

From the checkout, using the Rust verifier:

```bash
cargo run -p kmipkit-verify -- --validate my-kms.md
cargo run -p kmipkit-verify -- --capabilities my-kms.md \
    --host kms.example.com --ca ca.pem --cert client.pem --key client-key.pem
```

With `--all`, the verifier runs the KMIP catalog for the selected versions and
transports without a declaration. It discovers versions from the server by
default. Set `--versions` and `--transports` to choose them explicitly. The
existing `--suite` option selects other suites and their parts.

```bash
cargo run -p kmipkit-verify -- --all \
    --host kms.example.com --ca ca.pem --cert client.pem --key client-key.pem
```

Both modes write one `<name>-results.md` file. The capability matrix links to
its evidence and the checks to review link to their individual diagnostics.
Each diagnostic gives the configuration, what the check expected, what happened
and the available request and response traces, including setup and cleanup.
The traces show decoded KMIP structures with sensitive fields redacted. A
request marked as prepared for transport can lack a response if the connection
fails or KMIPKit cannot decode the reply. The reproduction command uses the
exact check selector and environment variables for local credential and file
values.

For a product known to KMIPKit, run `--template --vendor NAME` to include its
extensions in the template. With `--vendor NAME`, a selected extension also
runs the XML cases assigned to that capability in the product's
`vendors/<name>/extensions.yaml`. The library maintainers edit these lists.
The declaration contains the capability names and cell values.

The Markdown declaration and its report are available through the Rust verifier.
The commands below describe the suite and claims workflow for the eight
language-specific programs.

## Running it

What has passed so far, check by check, in which language and against which server, is in
[one table](../docs/verification-table.md).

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
V=1.6.1
curl -L https://github.com/garaguv/KMIPKit/archive/refs/tags/v$V.tar.gz | tar -xz
cd KMIPKit-$V/verifications
# Older releases keep the programs in this directory.
if [ -d runners ]; then cd runners; fi
```

`$V` is also the version of each package, unless the table *Packages* of [its
release](https://github.com/garaguv/KMIPKit/releases) says another one. Then, in one language, from
that folder. The options are [below](#the-options); here `OPTIONS` stands for them, and
the least are `--host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem`.

**Rust**, with [Rust](../docs/platforms.md) and OpenSSL 3 with its headers:

```bash
cargo add --package kmipkit-verify kmipkit@=$V kmipkit-agility@=$V
cargo add --package kmipkit-oasis-player kmipkit@=$V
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

**Java**, with JDK 25 or later and Maven. The version is in its `pom.xml`:

```bash
mvn -f java/pom.xml package
java -jar java/target/kmipkit-verify.jar OPTIONS
```

**C#**, with the .NET 10 SDK:

```bash
cd csharp/KmipKit.Verify
bindings=../../../bindings
if [ ! -d "$bindings" ]; then bindings=../../../../bindings; fi
dotnet remove reference "$bindings/csharp/src/KmipKit/KmipKit.csproj" \
    "$bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj"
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

**Python**, 3.11 or later:

```bash
python3 -m venv venv
venv/bin/pip install --require-hashes -r python/requirements.txt
venv/bin/pip install kmipkit==$V kmipkit-agility==$V
PYTHONPATH=python/src venv/bin/python -m kmipkit_verify OPTIONS
```

**Go**, 1.26 or later, with a C compiler, `pkg-config` and OpenSSL 3 with its headers. A command of the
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
make -C verifications/runners/c
```

```bash
verifications/runners/c/kmipkit-verify-c --host kms.example.com \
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
| `--suite LIST` | [The suites](#the-suites) to run, separated by commas; `suite:part` runs a part. Default: `kmip`, and `vendor` too with `--vendor`. |
| `--list-suites` | What each suite tries, its parts, what it needs of the server and its own options. Nothing is sent. |
| `--transports LIST` | `ttlv-tls`, `ttlv-https`, `json-https`, `xml-https`, separated by commas. Every check runs once over each. Default: `ttlv-tls`. |
| `--versions LIST` | `2.0`, `2.1`, `3.0`. Default: those of them the server lists in *Discover Versions*. |
| `--tls-port`, `--https-port`, `--https-path` | Default: 5696, 5696 too and `/kmip`: many servers have HTTPS on a port of its own. |
| `--ca`, `--cert`, `--key`, `--pkcs12`, `--pkcs12-password`, `--server-name`, `--cipher-list`, `--allow-common-name`, `--insecure` | TLS: how the server is verified and who the client is. |
| `--ipv6-host ADDRESS` | An IPv6 address of the server, for the IPv6 check. Default: one `--host` has (it is one, or its name has one); with none, that check is not tried. |
| `--connection MODE` | `persistent` (one connection kept open, the default) or `per-request` (a new connection for each request, for a server that closes it after each answer). |
| `--timeout SECONDS` | How long to wait for the server in each read and write. Default: 30. |
| `--username`, `--password` | A *Username and Password* credential in every request. |
| `--vendor NAME` | The product, if KMIPKit has its tables (`cosmian`). Its own items are written by name in the flexible way, and the suite `vendor`, what it adds to KMIP, runs too. |
| `--vendor-cases DIR` | Only in Rust. A folder with [cases of your own](../docs/vendor-cases.md), requests and right answers in files, of the suite `vendor`. |
| `--profile FILE` | A server profile, as [`kmipkit-probe`](../docs/probe.md) writes it: the flexible way is then its settings. |
| `--claims FILE` | What the server's documentation says, to compare with what is measured. |
| `--name NAME`, `--output DIR` | The name of the report and where it is written. |
| `--server-settings` | Also try what [changes the whole server](#verifications) for a moment: *Set Constraints* and *Set Defaults*. |
| `--only TEXT` | Only the checks of the rows whose name contains the text; no report is written. A check that is the evidence for other rows too is counted in them, and one that belongs to another row is not run though it is evidence for this one. |
| `--verbose` | Print the checks that pass too. |

Every option can be given in the environment instead: `--tls-port` is
`KMIPKIT_INTEROP_TLS_PORT`. That is the place for a password.
A switch (`--insecure`, `--allow-common-name`, `--verbose`, `--help`) is there `1`, `true`, `yes` or
`on`, or `0`, `false`, `no` or `off`; with anything else the program stops
before it does anything (`tests/check-options.sh` holds it in every language).

The program ends with 0 when the verification was done, whatever the server
supports, and with 1 when it could not be done (the server cannot be
reached, an option is wrong) or it left objects on the server.

The options of a suite are [below](#the-suites), and one of a suite that was not asked for is an
error, before anything is sent.

### The suites

```bash
cargo run -p kmipkit-verify -- --suite kmip:algorithms,data --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

| Suite | What it tries | Its options |
|---|---|---|
| `kmip` | What KMIP defines, whatever the server is | `--server-settings` |
| `post-quantum` | What of it resists a quantum computer. Its rows are of other suites: they run once and count in both | |
| `agility` | [Crypto-agility](#the-package-of-crypto-agility) | `--policy`, `--policy-signers`, `--issuer` |
| `data` | [Data that the program encrypts](#envelope-encryption) with keys that a key of the KMS protects | `--file-size` |
| `signing` | [Signing with a key that does not leave the KMS](#tokens) | `--pkcs11-module` |
| `transfer` | [Taking keys to a cloud, or to another server](#moving-keys-from-another-server) | `--cloud-key`, `--to-host` and the rest of `--to-` |
| `client` | What the library does between the program and the server: pools, retries, what is cancelled, errors | `--concurrency`, `--listen` |
| `vendor` | What one product adds to KMIP | `--vendor-cases`, only in Rust |
| `oasis` | [The test cases of OASIS](#the-test-cases-of-oasis). Only in Rust | `--oasis-profiles`, `--server-settings` |
| `security` | [What a server must refuse](#security). Only in Rust | `--other-cert`, `--other-key`, `--ended-cert`, `--ended-key` |
| `load` | [How many operations a second](#load). Only in Rust | `--connections`, `--duration` |
| `tools` | [The programs of KMIPKit](#the-programs-of-kmipkit). Only in Rust | `--cli`, `--probe`, `--pkcs11-module`, `--terraform`, `--terraform-provider`, `--operator`, `--kube-context` |

`--suite all` is every one but `load`, which has to be named; `vendor` is in it only with
`--vendor`. Each suite has its own result, and they are not added. Why it is so:
[decision 0082](../docs/decisions/0082-the-verification-in-suites.md). Which one to choose, for the
maker of a KMS: [Trying your KMS](../docs/verifying-your-server.md).

[`catalog/suites.txt`](catalog/suites.txt) has the parts of each one and what it needs of the server; it
is what `--list-suites` prints. A check that needs an option or an operation that is not there is
*not run*, which is no failure.

| Program | Suites |
|---|---|
| Rust | All, with those that measure the server or a program made in Rust: `oasis`, `security`, `load` and `tools` ([`catalog/suites-rust.txt`](catalog/suites-rust.txt)) |
| C, C++, C#, Go, Java, Node.js, Python | `kmip`, `post-quantum`, `agility`, `data`, `signing`, `transfer`, `client` and `vendor`. Asked for one of the four of Rust, they end with 1 and say so |

They have the same rows, and say the same of a server. These are the exceptions; a language that
is not named does as Rust:

| Row | In Rust | In the others |
|---|---|---|
| *Those of the product* and *Those of --vendor-cases* (`vendor:cases`) | Run | **The seven**: not run, only the program in Rust plays files |
| *Error: what was closed* | Not run: using what is closed does not compile | **C**: not run, what was freed is not to be used. **The other six**: run |
| *Envelope: a writer that takes a part each time* | The rest is written | **C, C#, Java, Node.js**: not run, a writer takes all or fails. **C++, Go**: a writer that takes less than it is given has failed, and the check is that the error says so |
| *Platform key: a TLS server* | Run | **C, C++, Node.js, Python**: run with `--pkcs11-module`, through the PKCS#11 module. **C#**: not run, `SslStream` takes no such key |
| *Platform key: a certificate request* | The request is read, and its signature verified | **Node.js**: only its signature is verified, since `node:crypto` reads no request |
| The columns of a database (`data:field-encryption`) | The envelope, with the column as its context | **Go**: the package `sqlfield`; a moved value is written again under the new key |

### The eight at once

```bash
cargo xtask verify --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

Builds the C libraries and the eight programs, runs them one after another with
the options given, and compares what they say check by check. The reports go
to `target/verify/<language>/` (or `--output DIR`), next to `comparison.md`.
It ends with an error if one cannot be built, does not end well, runs no
check (an `--only` that matches no row), or says something else than another
of a check that both ran. A check that a language does not have, or did not run, is
no difference: `comparison.md` names the languages that ran it.

Everything is built each time: a program left from before a change would
measure another thing and nothing would say it. They never run at the same
time, because some checks change what the whole server does for a moment.

| Language | What it needs | Says another |
|---|---|---|
| Rust, and the C libraries | `cargo`, OpenSSL with its headers | `CARGO` |
| C | `make`, a C compiler, OpenSSL with its headers | `CC` |
| Java | JDK 25 or later and Maven | `JAVA_HOME`, `MVN` |
| C# | .NET 10 SDK | `DOTNET` |
| C++ | `cmake`, a C++20 compiler with `std::format` (CI builds it with the GCC of `ubuntu-latest`), OpenSSL with its headers | `CMAKE`, `CXX`, and `CMAKE_BUILD_PARALLEL_LEVEL`, how many files at once: without it, all that the machine can |
| Python | `verifications/runners/python/.venv`, [installed once](runners/python/README.md#installing) | |
| Go | `go`, `pkg-config`, a C compiler | `GO` |
| Node.js | Node.js 22.18 or later with npm, a C compiler | `NODE`, `NPM` |

`--languages rust,c` runs only those, and `--build-only` only builds.

With `--keep`, and `--name` with the product and its version (`cosmian-kms-5.31.0`), what passed
is added to [the table of what has passed against a real server](../docs/verification-table.md), in
[`results/`](results/). Only for the servers that have [their page](../docs/interop/README.md).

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
only numbers, as Eviden KMS 5.30.0 does in JSON, gets them from its
profile or, here, the flexible way. Against such a server every JSON check
that sends a mask fails the standard way, by design.

All of them can take the flexible way from a server profile instead
(`--profile FILE`, as [`kmipkit-probe`](../docs/probe.md) writes it):
[how](runners/rust/README.md#with-a-profile).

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

The workflow `interop.yml` runs the eight programs against Eviden KMS
5.31.0 in a container ([`servers/cosmian/`](servers/cosmian/README.md)): they must say the
same of every check, and the summary of the Rust report must be the one
published in `docs/interop/`.

## After each release

The workflow `interop-published.yml` runs the eight [with the published
packages](#the-eight-with-the-published-packages), against the same server, when the workflow of a
release ends, and by hand with a version:

```bash
gh workflow run interop-published.yml -f version=1.6.1
```

It waits up to two hours for the registries. One that is late is an error that names it.

## The connection

The table *Connection* is about how the server is reached, not about a
message: whether it accepts TLS 1.2 when nothing newer is offered, and TLS
1.3 when nothing older is accepted (KMIP allows nothing older than 1.2:
`security:tls` tries that it is refused), whether it agrees on the group `X25519MLKEM768` in
TLS 1.3 (tried with OpenSSL 3.5 or later), and whether it answers at an IPv6
address. Each sends *Query* on a connection of its own. One of them failing to connect is
its result, not a server out of reach: it does not make the run end with 1.

Three checks of the *Credential* row send *Query* with another credential
than the run's: a *Username and Password* of their own, a *Device* credential,
and none, even if `--username` gives one.

## Tokens

`signing:tokens` signs a [JSON Web Token](../docs/jwt.md) with a key of the KMS, as a program
does. The rows of *Sign and Signature Verify*, in `kmip:algorithms`, try each form of the
parameters by itself; these try the one the library sends, which says the algorithm in the two
ways that servers read. *Wrong result* means that the server signs in another way than it was
asked, and no token can be signed there with that algorithm.

`signing:platform-keys` uses a key of the KMS as [a private key of the
platform](../docs/platform-keys.md): it signs, decrypts, makes a certificate request and is the key
of a TLS server. Some libraries give it a digest: the three rows `Digested Data` of
`kmip:algorithms` say whether the server signs one as it is and does not hash it again.

## The package of crypto-agility

The suite `agility` uses the package of crypto-agility of each language
([agility.md](../docs/agility.md)), with policies of its own or those of `--policy`: keys made by
recipe, requests that a rule refuses or fills in, the inventory, a policy that changes while the
program runs, rotation, migration and two signatures. It also starts a central server of policies,
in this machine, and asks it as a program does. What the server does by itself when a key changes is
in `kmip:rotation`.

One that does not pass says what a program with policies cannot do on that server: *server
refuses* if a request was refused, and *wrong result* for what the package says by itself. *Policy:
whether the server can make its keys* compares what the package says before making a key with what
happens.

## Envelope encryption

`data:envelope` uses the envelope encryption of each language ([envelope.md](../docs/envelope.md)):
the program seals the data with a data key, and a key of the KMS protects that one with *Encrypt*
and *Decrypt* in AES-GCM. It needs only that of the server. The large file is 5 MB, or
`--file-size`.

The rest of the suite `data` is built on it: [the columns of a
database](../docs/field-encryption.md) and [their blind index](../docs/blind-index.md), without a
database, and [the secrets of a configuration](../docs/config-secrets.md). One that does not pass says
what a program that seals data cannot do on that server.

## Certificates

`agility:certificates` uses the list and the renewal of each language
([certificates.md](../docs/certificates.md)).

- *the one that ends soon*: a certificate made here, of 30 days, is registered,
  and the list of those that end within 60 has it, with its date. It reads
  every certificate the client sees.
- *one issued again*: the server certifies a key, and the certificate is
  renewed, with nothing left to look at but its dates: two issued one after the
  other can end at the same time. If the server refuses to do it without
  a PKCS#10 request, it is asked again with one, and the report says so.
- *one of the authority of `--issuer`*: *Certify*, of a PKCS#10 request made here, with a
  *Certificate Link* to the certificate of an authority that is in the server already. The option is
  its identifier. That authority is only read, and the new certificate is destroyed.

*Server refuses* in the second means that there is no renewal through that server:
the list is still of use.

## The test cases of OASIS

`oasis` sends the cases that OASIS publishes with KMIP ([how, and what an answer may differ
in](../docs/oasis-player.md)), with a result for each profile. Three things to know before:

- **They use names of their own**, those of the cases, and not `kmipkit-interop-`. A request that
  would work with an object that the cases did not make is not sent, and what they made is
  destroyed at the end.
- **Some make users and passwords** of the case, for a moment. `--username` is not sent with them.
- The cases of *Set Defaults* and *Set Constraints* run only with `--server-settings`.

`--oasis-profiles BL,SKLC` plays only those whose names start so.

## Security

`security` looks for what a server lets pass and must not. A few messages of each kind, one after
the other: it does not try to bring the server down with many.

> [!CAUTION]
> - **The server may stop.** A message that is too long or too deep is there for that: never on a
>   server that others use.
> - **What fails goes to the maker of the server first, in private.** Do not publish the report.

| Part | What must happen |
|---|---|
| `tls` | TLS 1.0 and 1.1 are refused, and so is a client without a certificate, with one of another authority, or with one that has ended (`--ended-cert`) |
| `clients` | The client of `--other-cert` cannot find, read, use, change nor destroy a key of the first |
| `messages` | One that is cut, too long, too deep or with a wrong length is answered or its connection is closed, and the server goes on attending: the connection that was open, and a new one |

`clients` says what the server does, and not that it is wrong: if both are of one user or of one
group, sharing the keys may be what was asked of it. Without its options, what needs them is *not
run*. In TLS 1.0 and 1.1, *not run* means that the OpenSSL of the program no longer has them.

## Load

`load` calls the server as fast as it answers, for 3 seconds each thing (`--duration`, up to 60),
over one connection and then over 1, 4 and 16 at once (`--connections`, up to 64). It says what it is
going to do before it starts. Not on a server that others use.

The report has the operations a second and the times of a call: half of them, 99 of 100 and the
longest. **They are of this machine, the network and the server together**, with a program built
without `--release` they are lower, and no check fails for being slow: only if a call does. To
compare, and to know what is of the library, [performance.md](../docs/performance.md).

## The programs of KMIPKit

`tools` runs each program where its option says, with the connection of the run, and looks at what
it did with the library. Without the option, that part is *not run*.

| Part | Options | What it does |
|---|---|---|
| `cli` | `--cli FILE` | [`kmipkit`](../docs/cli.md) makes, finds, revokes, retires and destroys a key, changes its attributes, takes keys and certificates from files and back, restores the backup of a key, encrypts, signs and makes tokens with keys of the server, seals and opens a file, gives a secret to a program, sends an operation written in a file, fetches a policy that the server keeps, and says what the server says of itself |
| `probe` | `--probe FILE` | [`kmipkit-probe`](../docs/probe.md) writes a profile, and a connection with it works |
| `pkcs11` | `--pkcs11-module FILE` | [The module](../docs/pkcs11.md) signs and encrypts, and OpenSSL checks it here |
| `terraform` | `--terraform FILE`, `--terraform-provider FOLDER` | Apply, a plan with nothing to do, and destroy ([the provider](../docs/terraform.md)). The first can be `tofu`; the folder has the program of the provider |
| `kubernetes` | `--operator FILE`, `--kube-context NAME` | [The operator](../docs/kubernetes.md) runs here and makes a key that a `KmipObject` declares, in a namespace of its own that is deleted after. It needs `kubectl`, and `crds.yaml` in the cluster |

`--kube-context` is always needed: the context that happens to be active is never taken. If the
cluster has an operator of KMIPKit, nothing is run: two would do the same work.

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

The checks of one version are in `runners/rust/src/checks/versions.rs` and its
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
[`vendors/cosmian/claims/cosmian-kms-5.30.0.claims`](vendors/cosmian/claims/cosmian-kms-5.30.0.claims); the
tables and rows are those of [`runners/rust/src/catalogue.rs`](runners/rust/src/catalogue.rs).
A row that is not in the file counts as not mentioned, and a row that is not
mentioned and works is marked as a difference. A table the file has no
section for, and a KMIP version its `versions:` line does not name, are not
covered: their Claimed cells are empty and nothing is compared.

## The comment above each check

Above each check, in the eight languages, there is a comment that says what it tries, the sections
of the standard that say so, and the KMIP message it sends:

```rust
// [operations/activate/a-pre-active-key]
// ...
```

- **The message is in XML**, as OASIS writes its test cases: it says the names of KMIP, one in each line,
  and it can be copied to [a case of your own](../docs/vendor-cases.md).
- **It is the request the check is about**, without its header, which is the same in all: the version of
  KMIP, and in 2.x how many requests there are. A check about the header shows it. The requests
  before it (*Create*, *Activate*) are in the text of the call.
- **What is not the same each time has a name in its place**, as in those test cases:
  `$UNIQUE_IDENTIFIER_0` is the first object that the request names, `$NAME_0` a name of this run, `$NOW+3600` an
  hour after it began. `(32 bytes)` are bytes: a key, a text, a signature. A key that is made for the run may have a
  few more or fewer.
- **A call in a loop makes several checks**: the comment says how many, the first of them, the message of one,
  and what changes in the others.

The comments are generated from [`catalog/checks.txt`](catalog/checks.txt), the same for the eight
(`cargo xtask check-comments`), and they cannot say what is not so: a test of the program in Rust
([`recorded.rs`](runners/rust/src/recorded.rs)) runs every check against the test server of the repository, and
compares what that server received with what the comments say.

## Adding a check

A check goes in the file of `runners/rust/src/checks/` for its part of KMIP, and its
row in `runners/rust/src/catalogue.rs` if it is new. It is about KMIP, not about a
server: what only one product does is a row of the suite `vendor`, in the table of that
product, and runs only when `--vendor` names it.

A check added to the Rust program is added to the other seven (C++ compiles
the catalogue of C): the eight
must give the same counts against the same server, and that is how a
forgotten one is noticed
([decision 0020](../docs/decisions/0020-the-bindings.md)).

Above its call, in each language, goes a line with its id, `// [part/what-it-tries]`, the same in the
eight; and in [`catalog/checks.txt`](catalog/checks.txt), an entry with that id: what it `tests`, the `standard`, and the
request it `shows`. The rest is written:

```bash
KMIPKIT_RECORD=1 cargo test -p kmipkit-verify recorded  # the message, in checks.txt
cargo xtask check-comments                              # the comments, in the eight
cargo xtask verification-table                          # its row, red until a server passes it
```

A new row goes in the catalogue of every language: `cargo xtask check`
fails, naming each row that differs, unless the seven catalogues
(`catalogue.rs`, `catalogue.c`, `catalogue.go`, `Catalogue.java`,
`Catalogue.cs`, `catalogue.py`, `catalogue.ts`) hold the same tables and the same rows in the same order.
It compares the rows, not the checks of each row: those are code, and only
a run against a server shows a check that one program lacks.

## Status

Five servers have been verified
([the record](../docs/interop.md#servers-tested)). Every check had the
same outcome in every program: the seven there were then, against the first three, on 2026-12-22. The ten checks of 1.3.0 have been
run since on Eviden KMS and Utimaco ESKM, in Rust and Python (2026-12-23). The
program of Node.js came after: it has met Eviden KMS, [every night](#every-night),
where the eight said the same on 2026-12-26, and the two last servers of this list, where they said the same on 2026-12-30.

- **Eviden KMS 5.31.0**, in KMIP 2.0 and 2.1, over TTLV and JSON: of 3336
  checks of the suite `kmip`, 1756 pass the standard way and 821 more only the
  flexible way, 437 are refused, 2 are library errors and 320 wrong results;
  another 402 are not in the version (most of them, of KMIP 3.0). Over JSON almost every check passes
  only the flexible way, because the server refuses masks by name.
- **Utimaco ESKM 8.54.9**, in KMIP 2.0, 2.1 and 3.0, over TTLV: of 1887
  checks, 1252 pass, all the standard way; 445 are refused, 9 are library
  errors, 64 wrong results, 111 not in the version and 6 transport errors
  (TLS 1.3, which the server refuses)
  ([the analysis](../docs/interop/utimaco-eskm-8.54.9.md#the-differences)).
- **PQCToday KMIP server 0.17.0**, in KMIP 3.0, over TTLV: of 614 checks,
  319 pass, all the standard way
  ([the analysis](../docs/interop/pqctoday-kmip-0.17.0.md#the-differences)).
- **PyKMIP 0.11.0**, in KMIP 2.0, over TTLV: of 535 checks, 118 pass, all the
  standard way
  ([the analysis](../docs/interop/pykmip-0.11.0.md#the-differences)). [How to start
  it](servers/pykmip/README.md).
- **keytend-kmip-server 0.10.0-rc.1**, a server for tests, in KMIP 2.0, 2.1 and 3.0, over TTLV, JSON and XML: of 6812
  checks, 5432 pass, all the standard way, on 2026-12-30
  ([the analysis](../docs/interop/keytend-kmip-server-0.10.0-rc.1.md#the-differences)).

What another
server shows to be an assumption about Eviden KMS in a check is a defect of the
check ([decision 0016](../docs/decisions/0016-verification-is-its-own-project.md)).

On every change CI builds the programs and runs them against `kmipkit-test-server`, the server of
the tests ([testing.md](../docs/testing.md#continuous-integration)): the suites that try what
KMIPKit does, where every check that runs has to pass (`tests/check-suites.sh`), and what the program says
of the settings of a server (`tests/check-settings.sh`). That server refuses most of `kmip`, which runs
against a real one [every night](#every-night).

### keytend-kmip-server

How to start the server of [its page](../docs/interop/keytend-kmip-server-0.10.0-rc.1.md) again, for a test: the image is in its
[release](https://github.com/keytend/keytend-kmip-server/releases/tag/v0.10.0-rc.1), and its documentation says how to check the
signatures and to load it. In an empty folder, with [`servers/common/certs.sh`](servers/common/certs.sh) for the certificates (`KMIPKIT` is this repository):

```bash
IMAGE=localhost/keytend-kmip-server:0.10.0-rc.1
$KMIPKIT/verifications/servers/common/certs.sh certs
FP=$(openssl x509 -in certs/client.crt -outform DER | sha256sum | cut -d' ' -f1)
echo "{\"principals\":{\"$FP\":{\"name\":\"kmipkit\",\"operations\":[$(seq -s, 66)]}}}" > certs/policy.json
docker run --rm --network none --user $(id -u):$(id -g) -v $PWD/certs:/c $IMAGE generate-master-key --output /c/master.key
docker network create --internal --subnet 172.31.96.0/24 kmipkit-keytend
docker run -d --name kmipkit-keytend --network kmipkit-keytend --ip 172.31.96.2 --user $(id -u):$(id -g) --cap-drop ALL --security-opt no-new-privileges \
    --read-only --tmpfs /tmp:mode=1777 --tmpfs /data:mode=0700,uid=$(id -u),gid=$(id -g) --memory 1g \
    -v $PWD/certs:/c:ro $IMAGE serve \
    --cert /c/server.crt --key /c/server.key --ca /c/ca.crt --policy /c/policy.json --master-key /c/master.key \
    --https-listen 0.0.0.0:5697 --experimental-v3 --triple-des enabled --ec-curves extended --interop-test-mode --validation-ca /c/ca.crt
```

Then, from this repository, with `C` that folder of certificates:

```bash
cargo xtask verify --host 172.31.96.2 --server-name localhost --https-port 5697 --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --transports ttlv-tls,ttlv-https,json-https,xml-https --name keytend-kmip-server-0.10.0-rc.1
docker rm -f kmipkit-keytend; docker network rm kmipkit-keytend
```

The network has no way out, and this machine reaches the container by its address (on Linux). The store is
in memory: it ends with the container.

## Moving keys from another server

`transfer:servers` moves keys that it makes to the server of `--to-host`, which is reached with
`--to-port`, `--to-ca`, `--to-cert`, `--to-key` and `--to-profile`, and destroys them in both
([what it is for](../docs/transfer.md)). Without `--to-host` only the row that stays within one server
is run. `transfer:cloud` wraps a key as AWS, Azure and Google take it ([byok.md](../docs/byok.md)), with
a key made here or with `--cloud-key`. No cloud is called.

Three checks of `kmip` say what a server does of what a move asks of the target. In the row
*Import*, "a Deactivated key of another server, with its dates": whether it keeps the state, the
dates and the Alternative Name that marks the object. In the row *Register*, "a key of another
server, with its dates and an Alternative Name": the same of what *Register* takes, and whether
*Locate* finds the object by that name, which is how a run that lost its journal knows what is
there. *Wrong result* names the attributes that it did not keep. In the rows of *key wrapping*,
"Import a key wrapped with OpenSSL, unwrapping it": whether the target opens the key, so that the
wrapping key is not needed after the move. Of the source, look at the rows *Export*, and at "Export
wrapped" in those of *key wrapping*.
