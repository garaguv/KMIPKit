# A server KMIPKit does not know yet

From a server nobody has tried with KMIPKit to its profile, its report and
the analysis of what it does its own way. Half a day, most of it reading
what the programs wrote; they run by themselves in under an hour.

You do not need all of it. To **use** the server from your program, steps 1
to 3 are enough. Steps 4 to 6 are for knowing all it does, and for sharing
it.

1. [Prepare the server](#1-prepare-the-server)
2. [Check that you get in](#2-check-that-you-get-in)
3. [Measure what it needs: the probe](#3-measure-what-it-needs-the-probe)
4. [Try everything: the verification](#4-try-everything-the-verification)
5. [Read the results](#5-read-the-results)
6. [Write it down](#6-write-it-down)

[When something does not work](#when-something-does-not-work) has what
usually stops people.

## 1. Prepare the server

**A test server, never the one with your keys.** The probe destroys the few
objects it makes, but the verification creates and destroys hundreds, and in
KMIP 3.0 tries to create users, groups and credentials.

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

What it needs, whatever the product calls it:

| What | Notes |
|---|---|
| KMIP enabled on a port | 5696 for TTLV over TLS. If it also has KMIP over HTTPS (TTLV, JSON, XML), its port and path too. |
| The certificate of its CA | As PEM: `ca.pem`. |
| A client certificate it accepts, with its key | The profiles of KMIP 2.0 and 2.1 require one (mutual TLS), and those of 3.0 recommend it. The server takes the user from it: the certificate has to name a user that exists, in the field the product reads. |
| A user for KMIP, of its own | Not the administrator. |
| Every permission for that user, over its own objects | A new user may be allowed only part: look for a page of permissions or of allowed operations, and for one per group. Utimaco ESKM 8.54.9 gives them to the user's group, toward each group of objects, and has none for *Deactivate*, *Obliterate*, *Create User*, *Create Group* and *Create Credential* of KMIP 3.0. What is not allowed is measured as *Permission Denied*, which says nothing of the server. |
| Its name and exact version | From its administration pages: a server may not say them in KMIP (Utimaco ESKM 8.54.9 says neither, and PQCToday KMIP 0.17.0 not its name). |

## 2. Check that you get in

The probe, without creating anything, over the channel you are sure of:

```bash
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports ttlv-tls --read-only --out probe/
```

Three things may come:

- It says what it found: go on.
- It says that the server does not say its name, its version or its vendor:
  you did get in. Give them from now on (`--product "Acme KMS"`,
  `--product-version 8.5.0`, `--product-vendor "Acme Inc."`;
  [why](probe.md#what-the-server-says-it-is)).
- It does not connect: [below](#when-something-does-not-work).

## 3. Measure what it needs: the probe

```bash
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

Every channel and every version, in about a minute. It writes the
**profile** (the settings a client of that server needs) and a **report**,
which says too [what departs from KMIP](probe.md#what-else-it-looks-at)
where no setting can help. [Its guide](probe.md) explains both, and what to
do when a setting cannot be decided.

Load the profile in your program and the server works as far as a client can
make it work: [loading a profile](profiles.md#loading-a-profile-at-run-time).

## 4. Try everything: the verification

The [verification programs](../verifications/README.md) try all that KMIP
defines, in each version, with the profile you have just made:

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports ttlv-tls,json-https \
    --profile probe/acme-kms-8.5.0-profile.yaml \
    --name acme-kms-8.5.0 --output reports/
```

That builds the library of this repository. With the published packages, in the language you
have and without Rust, the options are the same: [how, language by
language](../verifications/README.md#with-the-published-packages).

Give `--transports` those the probe found. It takes a few minutes for each
version and transport.

**To contribute the server, run the eight languages.** One command builds
them all (so that none is left from before a change), runs them one after
another and says whether they agree:

```bash
cargo xtask verify --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports ttlv-tls,json-https \
    --profile probe/acme-kms-8.5.0-profile.yaml \
    --name acme-kms-8.5.0 --output reports/
```

It needs the tools of each language
([what each one needs](../verifications/README.md#the-eight-at-once)); with
`--languages rust,c` it runs only those. The reports are in `reports/rust/`,
`reports/c/`..., and `reports/comparison.md` says in which checks they
differ. **They must not differ**: run the row again by itself
(`--only "Locate"`), and if it still does, it is a defect of a program or of
a library of ours. Open an issue.

If the vendor has published what it supports, write it as a
[claims file](../verifications/README.md#claims) and give it with
`--claims`: the report then says where the document and the server differ.

## 5. Read the results

Most of the checks that do not pass are **not** defects of the server. KMIP
lets a server have only a part of it. Sort them in this order, which leaves
few for the end:

| What the report says | What it is |
|---|---|
| *not in this version* | Nothing: KMIP has it in another version. |
| *Permission Denied* | Your user, not the server. Give the permission and run that row again. |
| *Operation Not Supported*, *Feature Not Supported*, or an algorithm that is refused | The server does not have it. It is not a defect, unless its *Query* says it has (the probe's report compares that). |
| *pass only the flexible way* | It needs its profile. |
| *library error* | The answer is not as KMIP defines it, or the library is wrong. **Look at this first**: compare what came back with the text of the specification. |
| *wrong result* | The server did something else than was asked. The important ones are here: a key wrapped in another way, a count that is not right. |
| *server refuses*, with *Invalid Message* or *Invalid Field* | It asks for a field that KMIP leaves optional, or does not read a form KMIP allows. |

For each one that is left, before you say that the server is wrong:

1. Read what KMIP says, **in the version of the check**, and note the
   section.
2. Look at what travelled: `KMIPKIT_LOG=trace` writes each message without
   its secrets ([diagnostics.md](diagnostics.md)).
3. Ask whether the check takes something for granted that the standard does
   not say. It was written with other servers in view, and that has happened:
   then the check is what has to change
   ([decision 0016](decisions/0016-verification-is-its-own-project.md)).

A defect of the server does not change the library. A server that needs
something no setting does is a reason for a new setting, with the standard
as its default ([profiles.md](profiles.md#adding-a-profile)).

## 6. Write it down

| What | Where |
|---|---|
| The profile | `profiles/<product>/`, and `cargo xtask generate` builds it in ([how](profiles.md#adding-a-profile)) |
| What the product adds to KMIP (tags, values of enumerations, operations, vendor attributes) | `vendors/<product>/vendor.yaml`: [adding a vendor](vendors.md#adding-a-vendor): one file, from an example |
| The page of the server: the run, what it says about the library, its profile, between two marks the tables of the report, then the analysis, then two marks for the list of every check | `docs/interop/<product>-<version>.md`, like [that of Eviden KMS (formerly Cosmian KMS)](interop/cosmian-kms-5.31.0.md), and its entry in the menu (`docs/website/SUMMARY.md`) |
| The tables and the checks, from the report of the Rust program | `cargo xtask server-pages --report <product>-<version>-results.md`. Then `cargo xtask server-pages --check` fails on any row with a wrong result, a library error or a transport error that the analysis does not explain |
| What passed, in each language, for [the table of the verifications](verification-table.md), if every check of the server may be published | Its name in `PUBLISHED` (`crates/xtask/src/verification_table.rs`), and `--keep` in the run of `cargo xtask verify`, or `cargo xtask verification-table --add reports/` afterwards |
| What the product makes and refuses, for the check of a policy ([crypto-agility](agility.md#can-the-kms-do-it)) | `cargo xtask measured`, from sections 8 and 9 of the page. A row it does not know is added to its map, in `crates/xtask/src/measured.rs` |
| The analysis: each difference a heading `### X1. Title`, and under it `*Whose:* the server. *Rows:* 1 Locate; 16 Comment.`: whose it is (the server, KMIPKit, the verification, neither, the server's design) and the rows of the tables it explains, which get a comment that links to it. Then what KMIP says with its section, and how to see it again | The same page |
| The server, in the record | [interop.md](interop.md#servers-tested) and the table of [the tested KMS servers](interop/README.md) |
| The new page, on the website | `docs/website/SUMMARY.md`, and the page in `book.toml` ([why](website/README.md)) |

**Read the reports before you share them.** They have the name of the host,
the messages of the server and the names of what the programs made; no keys
and no passwords. If the product is not free software, look at whether its
licence lets you publish measurements of it. Tell the vendor about what you
found.

[CONTRIBUTING](../CONTRIBUTING.md#contributing-a-server-profile) says what
the pull request needs.

## When something does not work

| What you see | What it usually is |
|---|---|
| The connection is refused, or there is no answer | KMIP is not enabled, it is another port, or a firewall. |
| The server's certificate is not accepted | `ca.pem` is not the CA that signed it, or the certificate names another host: `--server-name` says which name it has. |
| The connection ends in the middle of the handshake, or right after | The server does not accept your client certificate: it does not know the CA that signed it, or it has no user with that name. Look at its log. |
| *Authentication Not Successful* | The certificate is right and the user is not: it does not exist, it is not active, or the server also wants a name and a password (`--username`, and the password in `KMIPKIT_PROBE_PASSWORD`). |
| *Permission Denied* in everything that creates | The permissions of the user, or of its group. |
| Only TTLV/TLS answers | The server may have nothing else: Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 have not. `--transports ttlv-tls` avoids the waiting. |
| The first request works and the next ones end with *the other end closed the connection*, or work only because they are sent again | The server closes the connection after each answer, as PQCToday KMIP 0.17.0 does. Verify with `--connection per-request`; a program sets `Connection::PerRequest` ([connections](connections.md#persistent-or-one-connection-per-request)). |
| A version is missing | It may be turned off in the server's settings. |
| The verification ends with 1 and a list of objects | They could not be destroyed. Their names start with `kmipkit-interop-`: remove them from the server's pages. In KMIP 3.0 they may be users or credentials: remove those without fail. |

To start again from nothing with every message on the screen, see
[diagnostics.md](diagnostics.md).
