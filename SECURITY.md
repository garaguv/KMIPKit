# Security policy

KMIPKit carries cryptographic keys and credentials between an application
and a key management server. A defect in it can expose them.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately with GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):
on the repository's page, *Security*, then *Report a vulnerability*.

Say what you found, how to reproduce it (a message, a program, the input a
fuzzer found), which release or commit you used, and what you think an
attacker gains.

## What to expect

The project has one maintainer and makes no promise of response times.
The maintainer will acknowledge the report, keep you informed of what is
done with it, and credit you in the fix unless you prefer otherwise.

There is no bug bounty and no fixed disclosure timetable.

## Supported versions

| Package | Supported |
|---|---|
| Each of the seven (Rust, C, Java, C#, C++, Python, Go) | Its latest release: 1.4.0 |
| Node.js (`kmipkit` and `kmipkit-agility` of npm) | Its latest release: 1.4.0 |
| Crypto-agility (`kmipkit-agility`, in every language) | Its latest release: 1.4.0 of Java, C#, C++ and Python, 1.3.0 of Rust, C and Go |
| The profile probe (`kmipkit-probe`) | Its latest release: 1.1.1 |
| The command line (`kmipkit-cli`), the Spring Boot starter, `KmipKit.AspNetCore` and the plugins of the editors | Its latest release: 1.4.0 of the command line, 1.3.1 of the starter and of `KmipKit.AspNetCore`, 1.2.1 of the plugins |
| The Terraform provider | Its latest release: 1.3.1 |
| The image for Kubernetes | Its latest release: 1.3.1 |
| The PKCS#11 module | Its latest release: 1.4.0 |

Earlier releases, every 0.x among them, get no fixes: upgrade to the latest.

The latest release of each package gets security fixes, as a PATCH
released as soon as it is ready, from `main` or from a `hotfix/` branch
cut from the release's tag
([what is supported](docs/releases.md#what-is-supported),
[branching](docs/branching.md#fixing-a-released-version-a-hotfix-branch)).
The fix of a reported vulnerability is prepared in private, in the
temporary private fork of its draft security advisory, not in a public
pull request, until its release is out.

## Scope

In scope, in the code of this repository and in the files a release ships:

- anything a KMIP server, or anyone on the network, can send that makes
  the library crash, hang, read or write memory it should not, or
  misreport what the server answered;
- a secret (key material, a password, plaintext) shown in a trace, a
  preview, a line of the library's logs, an error message or `Debug` output, or left in memory where
  [docs/secrets.md](docs/secrets.md) says it is erased;
- a TLS connection accepted that should have been refused: a certificate
  or a host name not verified, a protocol older than TLS 1.2;
- a request sent twice that the library says it does not repeat;
- memory errors in the C ABI or in a binding, for a caller that keeps the
  rules of the header;
- anything in the build, the generated code or the workflows that would
  let someone else change what is built;
- a known vulnerability of OpenSSL in a file a release ships with OpenSSL
  built in: the macOS and Windows archives of the C libraries, of the probe
  and of the command line; the Python wheels, the jars, the NuGet and the npm
  packages; the Terraform provider, the PKCS#11 module and the image for
  Kubernetes. There the OpenSSL is the project's to update, with a new
  release of each package that carries it
  ([OpenSSL in the prebuilt libraries](docs/releases.md#openssl-in-the-prebuilt-libraries),
  [what is supported](docs/releases.md#what-is-supported)).

Not vulnerabilities of this project, though worth knowing:

- what a particular KMIP server does wrong: report it to its vendor (the
  differences this project has found are in
  [docs/interop/](docs/interop/README.md));
- vulnerabilities in OpenSSL where the library uses the system's: built
  from source, and the Linux archives of the C libraries, of the probe and of
  the command line. The system's updates
  fix them;
- the effects of options that say what they do: `insecure_skip_verification`,
  `insecure_accept_anyone`;
- the limits already listed under "What is not erased" in
  [docs/secrets.md](docs/secrets.md);
- the fake server of the tests (`kmipkit-test-server`), which is not meant
  to face a network.

## More information

The threat model, what is parsed from the network and how it is fuzzed,
where `unsafe` code is, and the checks that run on every change are in
[docs/evaluating/security.md](docs/evaluating/security.md).
