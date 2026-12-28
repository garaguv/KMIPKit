# 0012. Vendor extensions are tables per vendor, named by type

**Status:** Accepted · 2026-12-08. Amended 2026-12-27: the tables of a vendor are one YAML
file ([below](#amendment-2026-12-27-one-yaml-file-for-each-vendor)), and that file has a
format with a number, which a vendor fills in alone
([below](#amendment-2026-12-27-a-file-that-a-vendor-writes-alone)).

## Context

Real KMIP servers add tags and enumeration values of their own, in the ranges
the specification reserves for that. Until now the library carried them
without understanding them (a number, an untyped item) and failed to read a
response whose payload had one. The goal is for the library to know each
vendor's extensions as well as it knows the standard, from the vendor's
documentation or a server to test against.

Two vendors may give the same number to different things, and a response does
not say whose its items are.

## Decision

- Each vendor has its tables in `vendors/<vendor>/`, in the same form as
  `spec/`, and a generated module `kmipkit::vendors::<vendor>`, apart from
  `spec` and from the other vendors.
- **The vendor is named where the item is used, by its Rust type**, not on the
  connection: a vendor's value or tag is put in a request like a standard
  one, and a response's vendor items are read with that vendor's trait.
- A response keeps the fields of its payload that have an extension tag, in
  `extensions`, instead of failing. It interprets nothing.
- Every row has the version of the product it exists since (required) and
  until (optional), and says whether the first is where the item was
  introduced or only the oldest version verified.
- Telling the client which product it talks to is optional and has two
  effects only: a request using what that version does not have is not sent,
  and the product's names are read in JSON and XML. In those encodings vendor
  items are written in hexadecimal unless the caller asks for names.
- An application can describe a vendor in its own code with the same public
  types.

## Rationale

- **By type, not on the connection.** A connection-wide setting ("this is
  vendor X") makes the meaning of a number depend on configuration far from
  the code that uses it. With the type, the collision between vendors cannot
  be written: `cosmian::Tag` and another vendor's are different types.
- **Reading is explicit** because it has to be: only the caller knows which
  server it is talking to. The alternative, a field per vendor in every
  response, would change every response type with every vendor added and
  could not decide a collision either.
- **Text encodings are the exception.** A name in JSON or XML is converted to
  a number before any typed code runs, so reading names needs the vendor on
  the connection. It is limited to that.
- **The same tables and generator as the standard**
  ([decision 0005](0005-no-hardcoded-protocol-constants.md)): no number is
  written by hand, and each has a source.
- **`verified` is not `introduced`.** Documentation rarely says when an item
  appeared. Recording the oldest version checked, as such, avoids claiming
  that older versions lack it; the check before sending fails only for what
  the tables know.
- **Names KMIP uses stay with KMIP.** Vendors have used names the standard
  later adopted with another number; reading such a name as the vendor's
  would misread a standard message.

## Consequences

- Publishing a vendor's tables publishes them: documentation under a
  non-disclosure agreement needs permission, or stays in the application.
- Every vendor added is something to keep up to date.
- A response has one more field, and its `==` counts it.
- Decision 0005 said vendor tags are passed in by applications at run time.
  They still can be; those of the vendors in `vendors/` are now generated.

## Amendment, 2026-12-27: one YAML file for each vendor

The tables of a vendor were three CSV files, "in the same form as `spec/`". They are now
one, `vendors/<vendor>/vendor.yaml`, in the style of the server profiles
([decision 0031](0031-discovering-and-loading-server-profiles.md)) and read with the same
reader. The tables of the standard (`spec/`) stay in CSV: they are extracted from the
specification by a program, and people do not write them.

- **People write these.** A vendor's table is copied by hand from a page or from sources,
  and needs a comment here and there; CSV has none.
- **What is the same for every row is said once**: the version, and the source of a whole
  table. Each of 27 rows repeated both.
- **One file is one product**: what it adds is read, and reviewed, in one place.
- What is generated from it did not change.
- **A program reads the same file at run time** (`vendors::load_file`,
  `kmip_vendor_load_file` and one function of each binding), with the same reader and the
  same checks: for a product that is not here yet, or that may not be. A second way of
  describing a vendor, in structures of C, would have been one more format for the same
  thing. What is loaded is never freed nor replaced, as a loaded profile is not.

## Amendment, 2026-12-27: a file that a vendor writes alone

For 1.6.0. The file was written by us, from the sources of others, and it showed: it asked
every row for its `source`, which a vendor took for the place where the code should go; what was
wrong was said one thing at a time; and adding a product was a guide of seven steps, with a
compiler, a generator and ten changelogs.

- **The format has a number, `format: 1`, and is written once**: a table of its keys in the
  reader of the library (`crates/kmipkit/src/vendors/format.rs`), with what each is, what its value
  may be, what happens without it, a common mistake and an example. The errors of the reader, the JSON
  Schema of the editors, the example to fill in and the tables of the page are made from it.
- **`source` is `evidence`, and optional**: what shows that a value is so. It helps when whoever
  writes the file did not make the product. The word is that of the profiles. Nothing in the
  file says where code goes: the block and the type of a row do. `since` and `since_is` are
  optional too, and `description` goes in the documentation of the constant in every language.
- **The reader is the validator, and says everything at once.** What only the generator refused
  (a name that some language cannot write, two that some language writes the same) is refused by the
  reader, so that `kmipkit vendor check`, with no clone, says what our CI would.
- **A file of 1.5.0 is still loaded.** It has no `format`, and is read with the keys of then and with
  what was asked then. From 1.5.0 on only a MAJOR version breaks a program, and one that
  carries such a file is a program that would stop. The cost is a branch in a few places of the
  reader. The files of `vendors/` are of the format of now, and no other is taken there.
- **An enumeration of the vendor's own** has its values under the name of its tag: KMIP has a field for it
  (*Extension Enumeration*), and without it a tag of the type *Enumeration* had no names.
- **The fields of a structure are documentation.** A type with the fields by name, in eight
  languages, stays written by hand where many programs need it.

**A vendor's pull request has that file alone, and is not the one that is merged.** The generated code is
committed for every language (Go is taken from git, and no build runs a generator), and `main` is
green at every commit, so file and code go in together. The workflow `vendors.yml` checks the
file, makes the code and compiles it, with a token that only reads; the other workflows ignore such a pull
request, so the checks `main` requires stay pending and it cannot go in alone. A maintainer makes the
one that is merged with `cargo xtask vendor take`, which takes the file as data, with the generator of
`main`, and keeps the commits of the vendor with their author and their sign-off.

Weighed and not done:

- **`pull_request_target`, or a second workflow after the first**, to write the code into the pull
  request: GitHub says not to use them with what comes from a fork, and what they save is one
  command.
- **Pushing the code to the branch of the vendor**: GitHub allows it for the fork of a person and not for
  that of an organization, which is what a company has.
- **A button in GitHub** that runs the same command, with a token that can write: possible, and it would
  be the only standing workflow that can write to the code.
- **Not committing the code**: every build would need the generator, and Go could not be built.
