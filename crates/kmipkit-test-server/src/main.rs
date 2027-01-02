//! The fake servers of the Rust tests on the loopback interface, as a
//! program: what the tests of every binding (Java, C#, C++, Python, Go) run against.
//! KMIP 2.1 over TLS, and KMIP 3.0 (and 2.1) over HTTPS; the same ones
//! `crates/kmipkit-ffi/tests/c.rs` runs the C program of the C ABI against.
//! What they answer, and how (objects in memory, the rules of KMIP about the
//! states, the names and the parameters of a cipher, an Encrypt that is a XOR
//! with the key), is in the documentation of `crates/kmipkit/tests/fake/mod.rs`: Create,
//! Register, Get, Get Attributes, Locate, Activate, Revoke, Destroy, Add,
//! Set, Modify and Delete Attribute, Re-key, Encrypt, Decrypt, Discover
//! Versions and Query.
//!
//! `kmipkit-test-server <directory>` writes the certificates there (ca.pem,
//! client.pem, client.key, server.pem, server.key, and the client's key
//! encrypted with the passphrase `kmipkit test passphrase`,
//! client-encrypted.key, and the server's in server-encrypted.key and, with
//! its certificate, in server.p12; and two revocation lists of the authority,
//! ca.crl, with nothing in it, and revoked.crl, with the server's certificate
//! and the client's, which have the same number;
//! and of two more clients, other.pem, and ended.pem, which ended yesterday),
//! prints one line
//! `ready <tls port> <https port>`, and then answers each line it reads on
//! its standard input with `stored <n>`: how many objects the TLS server
//! holds (a test that cleans up after itself leaves none). It ends when its
//! standard input is closed.
//!
//! `kmipkit-test-server <directory> --echo` also starts the server that
//! answers each JSON or XML request straight over TLS with a failure whose
//! message is the request as it arrived (`servers::serve_echo`, KMIP 2.1,
//! which answers *Discover Versions* with a failure too: its clients name
//! one version), and prints its port on a second line, `echo <port>`, right
//! after the first: what the tests of the settings of every binding look at
//! to see what their client wrote on the wire. The first line is the same
//! with or without it.
//!
//! `kmipkit-test-server <directory> --unreadable` (with or without
//! `--echo`) also starts the server that answers every request straight
//! over TLS, in the encoding of the request, with a message that arrives
//! whole and cannot be read (`servers::serve_unreadable`: in JSON and XML a
//! tag KMIP does not have, `NoSuchTag`, with the value `hunter2`; in TTLV an
//! item of a type TTLV does not have), and prints its port on a line of its
//! own, `unreadable <port>`, after the others: what the tests of keeping
//! such an answer in the error (`keep_unread_answer`) send to.
//!
//! `kmipkit-test-server <directory> --other-identifier` (with or without the
//! others) also starts a server like the first, over TLS, whose answers name
//! another object than their request did: a *Unique Identifier* `id` the
//! request named comes back as `id-other` (`fake::about_another_object`;
//! Create and Register are answered as they are). It prints its port on a
//! line of its own, `other-identifier <port>`, last: what the tests of
//! `identifier_check` send to.
//!
//! `kmipkit-test-server <directory> --identity 'VENDOR|NAME|VERSION'`
//! (with or without the others, as many times as wanted) also starts, for
//! each, a server like the first, over TLS, whose answer to *Query* says it
//! is `VENDOR` (*Vendor Identification*), named `NAME` at `VERSION`
//! (*Server Name* and *Server Version* of *Server Information*); an empty
//! part is left out of the answer. It prints the port of each on a line of
//! its own, `identity <port>`, last, in the order they were given: what
//! the tests of detecting a server's profile send to. The first server
//! answers *Query* without saying who it is. These also answer Create Key
//! Pair, with keys that are not real ones, Sign and Signature Verify, which
//! the first refuses, and their Encrypt gives an IV and a tag: what the
//! tests of rotating and migrating a key, and of two signatures, send to.
//!
//! `kmipkit-test-server <directory> --forgets-output` (with or without the
//! others) also starts a server like those, which does not say who it is and
//! encrypts the name of the output of another request in place of it, and
//! takes a *Name* that another object has, as Cosmian KMS 5.30.0 does, and prints its port on a line of its own,
//! `forgets-output <port>`, last: what the tests of re-encrypting through
//! the client send to.
//!
//! The line `deep <levels>` on its standard input starts a server over
//! HTTPS whose every answer has `levels` levels of structures, in the
//! encoding of the request (`servers::serve_deep`), and is answered with
//! `deep <port>`: what the tests of the stack of the caller's thread ask.
//!
//! The line `garbles <tag>...` has the servers of `--identity` and
//! `--forgets-output` answer *Get Attributes* with a value of another type in
//! those attributes, by their names in XML (`ObjectType`), until the next such
//! line (none after the space: as they were), and is answered with `garbles`:
//! what the tests of the secrets in the configuration ask.
//!
//! The line `refuses <operation>...` has the server of `signing`, which it starts
//! if it was not, refuse those operations (*Permission Denied*), by their names in
//! XML (`Deactivate`), until the next such line, and is answered with
//! `refuses <port>`: what the tests of the Terraform provider ask.
//!
//! The line `asks <user> <password> <operation>...` starts, each time, a server like
//! the first that asks for that user and password (*Authentication Not Successful*
//! otherwise, but to *Discover Versions*, which it answers to anybody) and refuses
//! those operations (*Permission Denied*), if any, and is answered with `asks <port>`:
//! what the tests of the health checks ask.
//!
//! The line `script <steps>` starts, each time, a server that fails as the steps say
//! (`fake::line::Line::script`): `Create:Defers:2,Poll:LostAfter` answers a Create
//! later, after two Polls that say that it is not done, the first of them lost. It is
//! answered with `script <port>`, and `sent <port> <operation>` with `sent <n>`, how
//! many requests of that operation it was sent: what the tests of waiting ask.
//!
//! The line `shortcuts <words>` starts, each time, a server with what the calls that
//! programs use most need, done well or as the words say, separated by commas
//! (`fake::daily::server`), and is answered with `shortcuts <port>`; with 0 if it has to
//! be `post-quantum` and this machine has no `openssl` that can do it.
//!
//! The line `first-alone` starts, each time, a server like the first whose *Locate*
//! gives one object at most and says how many there are, and which takes a *Name* that
//! another object has, and is answered with `first-alone <port>`: what the tests of the
//! secrets in the configuration ask.
//!
//! The line `endless` starts, each time, a server like the first whose *Locate* gives, in
//! each page, one object that it had not given, and is answered with `endless <port>`: what
//! the tests of the time limit of an inventory ask.
//!
//! The line `any-name <milliseconds>` starts, each time, a server like the first whose
//! *Locate* gives every object, whatever *Name* it is asked for, and which takes so long to
//! answer each *Get Attributes*, and is answered with `any-name <port>`: what the tests of
//! the secrets in the configuration ask.
//!
//! The line `common-name` starts, each time, a server like the first whose certificate
//! has its name, `kms.example.com`, in the *Common Name* alone, and is answered with
//! `common-name <port>`.
//!
//! The line `post-quantum` starts, the first time, a server like the first
//! but of KMIP 3.0, which makes ML-DSA-65 and ML-KEM-768 key pairs, signs,
//! verifies, encapsulates, decapsulates, derives a key with *HMAC* and
//! encrypts with AES-GCM, all of it for real (`fake/post_quantum.rs`), and is
//! answered with `post-quantum <port> <n>`, `n` being how many objects it
//! holds: what the tests of the example of post-quantum keys run it against.
//! The port is 0, and there is no server, if the program `openssl` of this
//! machine is older than 3.5: those tests are then skipped.
//!
//! The line `signing` starts, the first time, a server like the first but of
//! KMIP 3.0 and 2.1, whose key pairs (RSA, P-256, P-384, P-521, Ed25519,
//! Ed448, and ML-DSA-65 where `post-quantum` works) and signatures are real
//! (`fake/jose.rs`), and is answered with `signing <port> <n>`, `n` being how
//! many objects it holds: what the tests of signing tokens send to.
//! `receive <jwks> <token>` is answered with `receive <sub>`, whose the token
//! is, or `receive refused` if no key of the JWK Set signed it: josekit says
//! it (`receiver/mod.rs`), for the languages with no JOSE library of their
//! own, C and C++. Neither the set nor the token has a space.
//! `verify <hash> <padding> <public key> <message> <signature>`, the last three
//! in hexadecimal, is answered with `verify yes` or `verify no`, as OpenSSL
//! says, for the languages that have no cryptography of their own. `digests`
//! is answered with `digests <n>`: how many *Digested Data* the server of
//! `signing` has signed.
//!
//! The line `wraps <how>` starts a new server each time, like the first, and
//! writes in the directory `wrapping-key.pem`, the public key of a cloud. `<how>`
//! is `well`, `in-clear` or `only-with-aes` (`fake/wrapping.rs`): how it answers a
//! Get that asks for the key wrapped. It is answered with `wraps <port>`.
//! `opens <port> <cloud> <id> <wrapped>`, the last in hexadecimal, is answered
//! with `opens yes <n>` or `opens no <n>`: whether `<cloud>` (`aws`, `azure` or
//! `google`) finds in `<wrapped>` the key `<id>` of the server of `<port>`, as
//! OpenSSL says, and how many objects that server holds.
//!
//! The line `transfer <how>` starts two new servers each time, of KMIP 2.1, for
//! the tests of moving the objects of one to the other (`fake/moving.rs`). `<how>`
//! is `import`, if both have *Export* and *Import*, or `register`, if they have not.
//! It is answered with `transfer <source port> <target port>`. The source has `kek-source`, an AES key that
//! wraps, `aes`, `aes-old`, `aes-leaked`, `rsa-private`, `rsa-public`, `password`, `opaque`
//! and `hsm-only`, which does not leave it. The target has the same wrapping key,
//! `kek-target`, and nothing else. `holds <port>` is answered with `holds <n>`: how
//! many objects one of them has.
//!
//! The line `suites` starts two new servers each time, of every version of
//! KMIP, that do as much as this one can (`servers::serve_suites`), and is
//! answered with `suites <port> <port of the second>`: what the programs of
//! `verifications/` run against, the second one for `--to-host`. Both have the
//! certificate of an authority that signs, for `--issuer authority`. The client of
//! other.pem has objects of its own, and no other sees them: for `--other-cert`.
//! With `suites spoiled`, the public keys that the first one makes are no keys.
//!
//! The line `certificates` starts a new server each time, like the first,
//! that is a certificate authority and has some certificates: `web`,
//! which ends in 10 days, `shop`, in 200, and `broken`, which is none
//! (`fake/authority.rs`). It is answered with `certificates <port>`: what the
//! tests of the expiry and the renewal of certificates send to.
//!
//! The line `envelope` starts a new server each time, like the first, whose
//! *Encrypt* and *Decrypt* are AES-GCM for real and that has the key
//! `vector-kms-key` of `docs/envelope/vectors/suite-2`. It is answered with
//! `envelope <port>`: what every language opens those vectors through.
//!
//! The line `references` starts a new server each time, of KMIP 3.0, that names
//! every object by a *Reference* and wants it back so
//! (`servers::serve_references`). It is answered with `references <port>`: what
//! the tests of the crypto-agility packages, which send what the library says,
//! send to.
//!
//! The line `links-by-name` starts a new server each time, like that one, whose
//! links say the *Name* of the object they lead to, if it has one (a *Name
//! Reference*). It is answered with `links-by-name <port>`: what the tests of
//! renewing a certificate send to.
//!
//! The line `refers <port>` has the server at `<port>`, one of those this program
//! started, be of KMIP 3.0 alone and name every object by a *Reference* from then
//! on, as that of `references`, and ask AES-GCM for its *IV Length*, as KMIP 2.1
//! §4.16 does. It is answered with `refers <n>`: how many objects
//! it holds. It is what `verifications/tests/examples/check-examples.sh` runs the examples of every
//! language against.
//!
//! The line `settings <what>` starts a new server each time, like the first,
//! that has *Set Constraints*, *Get Constraints* and *Set Defaults*. `<what>` is
//! `some`, if it has constraints and defaults from the start, `constraints` or
//! `defaults`, if it has only those, or `none`. `fails` is as `some`, but it answers
//! that a change failed after making it, unless it is to what there was; `refuses`
//! does not let anybody read them; and `drifts` loses its constraints once they were
//! read, as if somebody else took them away. It is answered with `settings <port>`. `settings-of <port>` is
//! answered with `settings-of <changes> kept`, or `changed`: how many times
//! they were changed, and whether they are now those of the start. It is what
//! `verifications/tests/check-settings.sh` runs every verification program against.
//!
//! The line `resumes` starts a new server each time, like the first, that gives TLS
//! sessions and takes them up, and is answered with `resumes <port>`. `resumed <port>`
//! is answered with `resumed <port> <n>`: how many of its connections took one up. It is what
//! the tests of `disable_tls_session_reuse` ask.
//!
//! The line `watch <how>` starts a new server each time that keeps what it saw of
//! each connection (`watching/mod.rs`), and is answered with `watch <port>`. It speaks
//! KMIP 2.1 and 2.0 in the encoding of the request, over TLS or HTTPS, and has one
//! object, the policy `orders`. `<how>` is `plain`, or what it does wrong
//! (`watching::How`): `silent`, `closes-2`... `seen <port> <what>` is answered with
//! `seen <answer>`: how many `connections` or `requests` it has had; whether a request
//! was `asked <hex>`, that is, has those bytes, as they came out of TLS (`yes` or `no`);
//! and, of what the last connection offered in its *ClientHello*, the `versions` of TLS,
//! the `suites` of TLS 1.3, the `ciphers` of TLS 1.2, the `groups` and the `signatures`,
//! by their numbers in hexadecimal, the `name` of the server and whether it had a
//! `session` of TLS 1.3 to take up. It is what the tests of the settings of a connection
//! ask.
//!
//! The line `operations` starts a new server each time, over TLS in every version of KMIP
//! and in TTLV, JSON or XML, that has the whole answer of every operation, those of
//! `crates/kmipkit-ffi/tests/operations.txt`, and gives it to the request that is byte for byte
//! that of the same list (`servers::serve_operations`). It is answered with
//! `operations <port>`: what the tests of the classes of every operation send to.
//!
//! The line `posts <port> <what>` posts to the listener over HTTPS of a test,
//! at `<port>` of this machine, what cannot be read (`unreadable`, `head` or
//! `large`), or what comes after the header of a balancer (`balanced`, `cut` or
//! `slow`, `servers::post_to`), and is answered, once the listener has answered
//! or closed the connection, with `posts <status>:<Content-Type>...`. If `<what>` is
//! `ticket-1.3`, `ticket-1.2` or `id-1.2`, it posts a *Query* and comes back to post
//! another, and offers a TLS session of that kind (`returning::come_back`).
//!
//! Three more lines on its standard input are for the tests of the probe
//! (`kmipkit-probe`), in every language the same
//! (`crates/kmipkit-probe/tests/scenarios/README.md`). `probe <server>`
//! starts a server over TLS and HTTPS that departs from KMIP as `<server>`
//! says, the words after `server` in a scenario, and is answered with
//! `probe <tls port> <https port>`. `state <tls port>` is answered with
//! `state` and how that server is now (`deviant::Scenario::state`).
//! `replay <directory>` plays back the transcript of the probe's run against
//! a real Cosmian KMS and writes there the files that run must write,
//! `profile.yaml` and `report.md`, and is answered with `replayed`.
//!
//! A test builds it with `cargo build -p kmipkit-test-server` and runs
//! `target/debug/kmipkit-test-server`.

// The modules are the tests' own: they have more than this program uses.
#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/receiver/mod.rs"]
mod receiver;
#[path = "../../kmipkit/tests/returning/mod.rs"]
mod returning;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;
#[path = "../../kmipkit/tests/watching/mod.rs"]
mod watching;

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::{env, fs, io};

use fake::line::Line;
use fake::moving::Moves;
use fake::wrapping::{CLOUD_KEY, Wraps};
use kmipkit::Version;
use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit_probe::options;
use openssl::ssl::SslVersion;

fn main() {
    const USAGE: &str = "usage: kmipkit-test-server <directory> [--echo] [--unreadable] \
                         [--other-identifier] [--identity 'VENDOR|NAME|VERSION']... \
                         [--forgets-output]";
    let mut arguments = env::args().skip(1);
    let directory = PathBuf::from(arguments.next().expect(USAGE));
    let (mut echo, mut unreadable, mut other) = (false, false, false);
    let mut forgets = false;
    let mut identities: Vec<[String; 3]> = Vec::new();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--echo" => echo = true,
            "--unreadable" => unreadable = true,
            "--other-identifier" => other = true,
            "--forgets-output" => forgets = true,
            "--identity" => {
                let identity = arguments.next().expect(USAGE);
                let parts: Vec<String> = identity.split('|').map(str::to_string).collect();
                identities.push(parts.try_into().expect(USAGE));
            }
            _ => panic!("{USAGE}"),
        }
    }
    fs::create_dir_all(&directory).unwrap();
    let certificates = certificates::Certificates::new();
    // What is there already stays as it is: another test may be reading it.
    let write = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        if fs::read(&path).is_ok_and(|there| there == contents) {
            return;
        }
        fs::write(path, contents).unwrap();
    };
    write("ca.pem", certificates.authority.certificate_pem());
    write("client.pem", certificates.client.certificate_pem());
    write("client.key", certificates.client.key_pem());
    let second = certificates::identity(servers::OTHER_CLIENT, Some(&certificates.authority), None);
    write("other.pem", second.certificate_pem());
    write("other.key", second.key_pem());
    let ended = certificates::ended("ended", &certificates.authority);
    write("ended.pem", ended.certificate_pem());
    write("ended.key", ended.key_pem());
    write(
        "client-encrypted.key",
        certificates.client.encrypted_key_pem(),
    );
    write("server.pem", certificates.server.certificate_pem());
    let list =
        |revoked: &[&certificates::Identity]| certificates.authority.revocation_list(revoked, 7);
    write("ca.crl", list(&[]));
    write("revoked.crl", list(&[&certificates.server]));
    write("server.key", certificates.server.key_pem());
    write(
        "server-encrypted.key",
        certificates.server.encrypted_key_pem(),
    );
    let archive = openssl::pkcs12::Pkcs12::builder()
        .pkey(&certificates.server.key)
        .cert(&certificates.server.certificate)
        .build2(certificates::KEY_PASSPHRASE)
        .unwrap();
    write("server.p12", archive.to_der().unwrap());

    let server = servers::serve(&certificates, 0);
    let (https_port, _seen) = servers::serve_https(&certificates, servers::Reply::KeepAlive);
    let mut out = io::stdout().lock();
    writeln!(out, "ready {} {https_port}", server.port).unwrap();
    if echo {
        writeln!(out, "echo {}", servers::serve_echo(&certificates)).unwrap();
    }
    if unreadable {
        let port = servers::serve_unreadable(&certificates);
        writeln!(out, "unreadable {port}").unwrap();
    }
    // Kept until the end: its port is served for as long as this runs.
    let other = other.then(|| servers::serve_other_identifier(&certificates));
    if let Some(other) = &other {
        writeln!(out, "other-identifier {}", other.port).unwrap();
    }
    let complete = || {
        let server = servers::serve(&certificates, 0);
        let mut state = server.state.lock().unwrap();
        (state.certifies, state.signs, state.authenticates) = (true, true, true);
        drop(state);
        server
    };
    // Kept until the end, as above.
    let identified: Vec<servers::Server> = identities
        .iter()
        .map(|[vendor, name, version]| {
            let server = complete();
            let mut state = server.state.lock().unwrap();
            state.identity(vendor, name, version);
            drop(state);
            server
        })
        .collect();
    for server in &identified {
        writeln!(out, "identity {}", server.port).unwrap();
    }
    let forgetful = forgets.then(complete);
    if let Some(server) = &forgetful {
        let mut state = server.state.lock().unwrap();
        (state.encrypts_names, state.repeats_names) = (true, true);
        drop(state);
        writeln!(out, "forgets-output {}", server.port).unwrap();
    }
    let mut post_quantum = None;
    let mut signing = None;
    let mut wrapping: Vec<servers::Server> = Vec::new();
    let mut moving = Vec::new();
    let mut watched: Vec<watching::Watched> = Vec::new();
    let mut authorities: Vec<servers::Server> = Vec::new();
    let mut scenarios: Vec<deviant::Scenario> = Vec::new();
    out.flush().unwrap();
    let mut scripts = HashMap::new();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let answer = match line.split_once(' ') {
            Some(("probe", words)) => {
                let scenario = deviant::Deviant::scenario(&certificates, words)
                    .unwrap_or_else(|| panic!("not a server: {words}"));
                let server = &scenario.server;
                let ports = format!("probe {} {}", server.tls_port, server.https_port);
                scenarios.push(scenario);
                ports
            }
            Some(("state", port)) => {
                let scenario = scenarios
                    .iter()
                    .find(|scenario| scenario.server.tls_port.to_string() == port)
                    .unwrap_or_else(|| panic!("no server at {port}"));
                format!("state {}", scenario.state())
            }
            Some(("garbles", names)) => {
                let garbled: Vec<Tag> = names
                    .split_whitespace()
                    .map(|name| {
                        Tag::from_wire_name(name).unwrap_or_else(|| panic!("not a tag: {name}"))
                    })
                    .collect();
                for server in identified.iter().chain(&forgetful) {
                    server.state.lock().unwrap().garbles.clone_from(&garbled);
                }
                "garbles".to_string()
            }
            Some(("refuses", names)) => {
                let refused = names.split_whitespace().map(|name| {
                    Operation::from_wire_name(name)
                        .unwrap_or_else(|| panic!("not an operation: {name}"))
                });
                let server =
                    signing.get_or_insert_with(|| servers::serve_signing_tokens(&certificates));
                server.state.lock().unwrap().refuses = refused.collect();
                format!("refuses {}", server.port)
            }
            Some(("asks", words)) => {
                let mut words = words.split_whitespace();
                let mut word = || words.next().expect("a user and a password").to_string();
                let password = Some((word(), word()));
                let refused = words.map(|name| {
                    Operation::from_wire_name(name)
                        .unwrap_or_else(|| panic!("not an operation: {name}"))
                });
                let server = servers::serve(&certificates, 0);
                let mut state = server.state.lock().unwrap();
                (state.password, state.refuses) = (password, refused.collect());
                drop(state);
                let answer = format!("asks {}", server.port);
                authorities.push(server);
                answer
            }
            Some(("replay", directory)) => {
                replay(Path::new(directory));
                "replayed".to_string()
            }
            Some(("posts", given)) => {
                let (port, what) = given.split_once(' ').expect("posts <port> <what>");
                let port = port.parse().expect("posts <port> <what>");
                let answers = if returning::SESSIONS.contains(&what) {
                    returning::come_back(&certificates, port, what)
                } else {
                    servers::post_to(&certificates, port, what)
                };
                format!("posts {answers}")
            }
            Some(("deep", levels)) => {
                let levels = levels
                    .parse()
                    .unwrap_or_else(|_| panic!("not a number: {levels}"));
                format!("deep {}", servers::serve_deep(&certificates, levels))
            }
            _ if line == "post-quantum" => {
                let server = post_quantum
                    .get_or_insert_with(|| servers::serve_post_quantum(&certificates))
                    .as_ref();
                let (port, stored) = server.map_or((0, 0), |server| {
                    (server.port, server.state.lock().unwrap().stored())
                });
                format!("post-quantum {port} {stored}")
            }
            _ if line == "signing" => {
                let server =
                    signing.get_or_insert_with(|| servers::serve_signing_tokens(&certificates));
                let stored = server.state.lock().unwrap().stored();
                format!("signing {} {stored}", server.port)
            }
            _ if line == "suites" || line == "suites spoiled" => {
                let two = servers::serve_suites(&certificates);
                two[0].state.lock().unwrap().spoils_public_keys = line != "suites";
                let answer = format!("suites {} {}", two[0].port, two[1].port);
                moving.extend(two);
                answer
            }
            _ if line == "certificates" => {
                let server = servers::serve_certificates(&certificates);
                let answer = format!("certificates {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "envelope" => {
                let server = servers::serve_envelope_vectors(&certificates);
                let answer = format!("envelope {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "first-alone" => {
                let server = servers::serve(&certificates, 0);
                let mut state = server.state.lock().unwrap();
                (state.longest_page, state.repeats_names) = (1, true);
                drop(state);
                let answer = format!("first-alone {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "endless" => {
                let server = servers::serve(&certificates, 0);
                server.state.lock().unwrap().never_ends = true;
                let answer = format!("endless {}", server.port);
                authorities.push(server);
                answer
            }
            Some(("any-name", milliseconds)) => {
                let server = servers::serve(&certificates, 0);
                let mut state = server.state.lock().unwrap();
                state.locates_names = fake::NameSearch::Ignored;
                state.attributes_take = Duration::from_millis(milliseconds.parse().unwrap());
                drop(state);
                let answer = format!("any-name {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "resumes" => {
                let server = servers::serve_with_sessions(&certificates, SslVersion::TLS1_3);
                let answer = format!("resumes {}", server.port);
                authorities.push(server);
                answer
            }
            Some(("resumed", port)) => {
                let server = authorities
                    .iter()
                    .find(|server| server.port.to_string() == port)
                    .unwrap_or_else(|| panic!("no server at {port}"));
                format!("resumed {port} {}", server.resumed.load(Ordering::SeqCst))
            }
            _ if line == "common-name" => {
                let server = servers::serve(&certificates.with_only_a_common_name(), 0);
                let answer = format!("common-name {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "references" => {
                let server = servers::serve_references(&certificates);
                let answer = format!("references {}", server.port);
                authorities.push(server);
                answer
            }
            _ if line == "links-by-name" => {
                let server = servers::serve_links_by_name(&certificates);
                let answer = format!("links-by-name {}", server.port);
                authorities.push(server);
                answer
            }
            Some(("refers", port)) => {
                let all = [&server].into_iter().chain(&identified).chain(&forgetful);
                let all = all.chain(post_quantum.iter().flatten()).chain(&signing);
                let mut all = all.chain(&wrapping).chain(&moving).chain(&authorities);
                let found = all.find(|server| server.port.to_string() == port);
                let found = found.unwrap_or_else(|| panic!("no server at {port}"));
                let mut state = found.state.lock().unwrap();
                state.versions = vec![Version::V3_0];
                (state.refers, state.needs_iv_length) = (true, true);
                format!("refers {}", state.stored())
            }
            Some(("settings", what)) => {
                let mut settings = match what {
                    "none" => fake::Settings::default(),
                    "constraints" => fake::Settings::some().without(Operation::SetDefaults),
                    "defaults" => fake::Settings::some().without(Operation::SetConstraints),
                    "some" | "fails" | "refuses" | "drifts" => fake::Settings::some(),
                    _ => panic!("not something settings can be: {what}"),
                };
                settings.fails = what == "fails";
                settings.refuses = what == "refuses";
                settings.drifts = what == "drifts";
                let server = servers::serve(&certificates, 0);
                server.state.lock().unwrap().settings = Some(settings);
                let answer = format!("settings {}", server.port);
                authorities.push(server);
                answer
            }
            Some(("settings-of", port)) => {
                let server = authorities
                    .iter()
                    .find(|server| server.port.to_string() == port)
                    .unwrap_or_else(|| panic!("no server at {port}"));
                let state = server.state.lock().unwrap();
                let settings = state.settings.as_ref().expect("a server of `settings`");
                let now = if settings.kept() { "kept" } else { "changed" };
                format!("settings-of {} {now}", settings.changes)
            }
            Some(("script", steps)) => {
                let line = Line::script(steps);
                let port = servers::serve_line(&certificates, &line);
                write("wrapping-key.pem", CLOUD_KEY.public_key_to_pem().unwrap());
                scripts.insert(port.to_string(), line);
                format!("script {port}")
            }
            Some(("sent", words)) => {
                let (port, operation) = words.split_once(' ').expect("a port and an operation");
                let operation = Operation::from_wire_name(operation).expect("an operation");
                format!("sent {}", scripts[port].sent(operation))
            }
            Some(("shortcuts", words)) => {
                if words.contains("post-quantum") && !fake::post_quantum::available() {
                    "shortcuts 0".into()
                } else {
                    let server = servers::serve(&certificates, 0);
                    *server.state.lock().unwrap() = fake::daily::server(words);
                    let answer = format!("shortcuts {}", server.port);
                    authorities.push(server);
                    answer
                }
            }
            Some(("wraps", how)) => {
                let server = servers::serve(&certificates, 0);
                server.state.lock().unwrap().wraps = match how {
                    "well" => Wraps::Well,
                    "in-clear" => Wraps::InClear,
                    "only-with-aes" => Wraps::OnlyWithAes,
                    _ => panic!("wraps well, in-clear or only-with-aes, not {how}"),
                };
                write("wrapping-key.pem", CLOUD_KEY.public_key_to_pem().unwrap());
                let answer = format!("wraps {}", server.port);
                wrapping.push(server);
                answer
            }
            Some(("transfer", how)) => {
                let moves = match how {
                    "import" => Moves::ExportAndImport,
                    "register" => Moves::GetAndRegister,
                    _ => panic!("transfer import or register, not {how}"),
                };
                let (source, target) = servers::serve_transfer(&certificates, moves);
                let answer = format!("transfer {} {}", source.port, target.port);
                moving.extend([source, target]);
                answer
            }
            Some(("watch", how)) => {
                let server = watching::watch(&certificates, watching::How::named(how));
                let answer = format!("watch {}", server.port);
                watched.push(server);
                answer
            }
            Some(("seen", asked)) => {
                let (port, what) = asked.split_once(' ').expect("seen <port> <what>");
                let mut all = watched.iter();
                let server = all.find(|server| server.port.to_string() == port);
                let server = server.unwrap_or_else(|| panic!("no server at {port}"));
                format!("seen {}", server.seen(what))
            }
            Some(("holds", port)) => {
                let server = moving
                    .iter()
                    .find(|server| server.port.to_string() == port)
                    .unwrap_or_else(|| panic!("no server at {port}"));
                format!("holds {}", server.state.lock().unwrap().stored())
            }
            Some(("opens", given)) => {
                let words: Vec<&str> = given.split(' ').collect();
                let [port, cloud, id, wrapped] = words[..] else {
                    panic!("opens <port> <cloud> <id> <wrapped>");
                };
                let byte = |at| u8::from_str_radix(&wrapped[at..at + 2], 16).unwrap();
                let wrapped: Vec<u8> = (0..wrapped.len()).step_by(2).map(byte).collect();
                let server = wrapping
                    .iter()
                    .find(|server| server.port.to_string() == port)
                    .unwrap_or_else(|| panic!("no server at {port}"));
                let state = server.state.lock().unwrap();
                let opens = state.cloud_opens(cloud, id, &wrapped);
                let answer = if opens { "yes" } else { "no" };
                format!("opens {answer} {}", state.stored())
            }
            Some(("receive", given)) => {
                let (jwks, token) = given.split_once(' ').expect("receive <jwks> <token>");
                let subject = receiver::subject(jwks, token);
                format!("receive {}", subject.as_deref().unwrap_or("refused"))
            }
            Some(("verify", given)) => {
                let words: Vec<&str> = given.split(' ').collect();
                let [hash, padding, public, message, signature] = words[..] else {
                    panic!("verify <hash> <padding> <public key> <message> <signature>");
                };
                let [public, message, signature] = [public, message, signature].map(|text| {
                    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
                    (0..text.len()).step_by(2).map(byte).collect::<Vec<u8>>()
                });
                let valid = receiver::verifies(hash, padding, &public, &message, &signature);
                format!("verify {}", if valid { "yes" } else { "no" })
            }
            _ if line == "operations" => {
                format!("operations {}", servers::serve_operations(&certificates))
            }
            _ if line == "digests" => {
                let signed = signing.as_ref().map_or(0, |server| {
                    let state = server.state.lock().unwrap();
                    state.digests_signed
                });
                format!("digests {signed}")
            }
            _ => format!("stored {}", server.state.lock().unwrap().stored()),
        };
        writeln!(out, "{answer}").unwrap();
        out.flush().unwrap();
    }
}

/// Plays the transcript of the probe back, as `kmipkit-probe --replay` with
/// the options of that run, and writes its profile and its report in
/// `directory`.
fn replay(directory: &Path) {
    let transcript = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kmipkit-probe/tests/transcripts/cosmian-kms-5.30.0.jsonl"
    );
    let arguments = "--host localhost --vendor cosmian --run interop5300 --date 2026-12-16";
    let arguments = arguments.split(' ').map(str::to_string);
    let Ok(options::Command::Probe(cli)) = options::parse(arguments, |_| None) else {
        panic!("the options of a run");
    };
    let mut options = cli.options;
    let transcript = fs::read_to_string(transcript).unwrap();
    options.replay = Some(kmipkit_probe::Transcript::parse(&transcript).unwrap());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.replay_mismatch, None);
    fs::write(directory.join("profile.yaml"), probe.profile.unwrap()).unwrap();
    fs::write(directory.join("report.md"), probe.report).unwrap();
}
