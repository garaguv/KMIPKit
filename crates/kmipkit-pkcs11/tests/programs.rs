//! Real programs with the module, each as docs/pkcs11.md says to set it up: the
//! configurations of that page are the ones of here.
//!
//! A program that is not installed is skipped, and says so. With
//! `KMIPKIT_PKCS11_PROGRAMS=all`, as CI has it on Linux, that is a failure.

#![cfg(unix)]
#![allow(unsafe_code)] // `kill`

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use common::certificates::certified;
use common::register::register;
use common::{Kms, certificates, fake};
use kmipkit::spec::CryptographicAlgorithm;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod};

/// Whether there is what a test needs; what is missing is said, or fails.
fn there_is(what: &str, there: bool) -> bool {
    if !there {
        let all = std::env::var("KMIPKIT_PKCS11_PROGRAMS").is_ok_and(|value| value == "all");
        assert!(!all, "{what} is not here");
        eprintln!("SKIPPED: {what} is not here");
    }
    there
}

/// Where a program is: in the `PATH`, or where those of the system are.
fn program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut places: Vec<PathBuf> = std::env::split_paths(&path).collect();
    places.push("/usr/sbin".into());
    let mut found = places.into_iter().map(|place| place.join(name));
    let found = found.find(|file| file.is_file());
    there_is(name, found.is_some()).then_some(found?)
}

/// Runs a program with the module's configuration, and gives what it printed.
fn run(kms: &Kms, command: &mut Command) -> String {
    let output = command.env("KMIP_CONFIG", kms.config_file()).output();
    let output = output.unwrap_or_else(|why| panic!("{command:?}: {why}"));
    assert!(output.status.success(), "{command:?}: {}", told(&output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn told(output: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    format!(
        "{}\n{}{}",
        output.status,
        text(&output.stdout),
        text(&output.stderr)
    )
}

/// A key of RSA.
fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

/// A key of P-256.
fn curve() -> PKey<Private> {
    let group = openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
}

/// A KMS with the key `web`, and its certificate for `localhost`, which is
/// also in `web.pem`.
fn with_certificate(name: &str, key: PKey<Private>) -> Kms {
    let kms = Kms::new(name);
    let authority = &kms.certificates.authority;
    let web = certified(key, "web", Some(authority), Some("localhost"), false);
    let (key, certificate) = (web.key_pem(), web.certificate_pem());
    fs::write(kms.directory.join("web.pem"), &certificate).unwrap();
    register(&mut kms.client(), "web", &key, Some(&certificate)).unwrap();
    kms
}

/// A program that runs until the test ends.
struct Running(Child, PathBuf);

impl Drop for Running {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}", fs::read_to_string(&self.1).unwrap_or_default());
        }
        // Asked to end, so that one with workers ends them too.
        // SAFETY: a signal to a child that nobody has waited for.
        unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// Starts a server and waits until it takes connections on `port`.
fn start(kms: &Kms, command: &mut Command, port: u16) -> Running {
    let log = kms.directory.join("server.log");
    let output = fs::File::create(&log).unwrap();
    let child = command
        .env("KMIP_CONFIG", kms.config_file())
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let mut running = Running(child, log.clone());
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        let ended = running.0.try_wait().unwrap();
        if ended.is_some() || started.elapsed() > Duration::from_secs(20) {
            panic!(
                "{command:?} does not listen: {}",
                fs::read_to_string(&log).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    running
}

/// A port for a server that has to be told which. Not one the system gives,
/// which another test may get before the server starts: it gives none this low.
fn free_port() -> u16 {
    static LAST: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + (std::process::id() % 10_000) as u16;
    loop {
        let port = first + LAST.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Connects to a TLS server, which has to prove that it has the key of a
/// certificate of the authority, and gives what it answers to a request.
fn https(kms: &Kms, port: u16) -> String {
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_ca_file(kms.directory.join("ca.pem")).unwrap();
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let log = || fs::read_to_string(kms.directory.join("server.log")).unwrap();
    let mut stream = connector
        .build()
        .connect("localhost", stream)
        .unwrap_or_else(|why| panic!("{why}\n{}", log()));
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer
}

#[test]
fn pkcs11_tool() {
    let Some(tool) = program("pkcs11-tool") else {
        return;
    };
    let kms = with_certificate("pkcs11-tool", rsa());
    kms.aes("box", 256);
    let module = common::module();
    let tool = |arguments: &[&str]| {
        let mut command = Command::new(&tool);
        command.arg("--module").arg(&module).args(arguments);
        run(&kms, &mut command)
    };
    let listed = tool(&["--list-token-slots"]);
    assert!(listed.contains("default"), "{listed}");
    let listed = tool(&["--list-mechanisms"]);
    assert!(listed.contains("SHA256-RSA-PKCS"), "{listed}");
    let listed = tool(&["--list-objects"]);
    for kind in ["Private Key", "Public Key", "Certificate", "Secret Key"] {
        assert!(listed.contains(kind), "{kind}: {listed}");
    }

    // The tool chooses the key of an operation by its ID only, not by its label.
    let id = |kind: &str| {
        let listed = tool(&["--list-objects", "--type", kind]);
        let line = listed
            .lines()
            .find_map(|line| line.trim().strip_prefix("ID:"));
        line.unwrap_or_else(|| panic!("{listed}")).trim().to_owned()
    };
    let (web, sealing) = (id("privkey"), id("secrkey"));

    let file = |name: &str| kms.directory.join(name).display().to_string();
    fs::write(file("data"), "what is signed").unwrap();
    let key = certificates_key(&kms);
    for (mechanism, digest) in [("SHA256-RSA-PKCS", "SHA256"), ("SHA512-RSA-PKCS", "SHA512")] {
        tool(&[
            "--sign",
            "--mechanism",
            mechanism,
            "--id",
            &web,
            "--input-file",
            &file("data"),
            "--output-file",
            &file("signature"),
        ]);
        let digest = MessageDigest::from_name(digest).unwrap();
        let mut verifier = openssl::sign::Verifier::new(digest, &key).unwrap();
        verifier.update(b"what is signed").unwrap();
        assert!(
            verifier
                .verify(&fs::read(file("signature")).unwrap())
                .unwrap()
        );
    }
    let iv = "000102030405060708090a0b0c0d0e0f";
    for (what, from, to) in [
        ("--encrypt", "data", "sealed"),
        ("--decrypt", "sealed", "open"),
    ] {
        tool(&[
            what,
            "--mechanism",
            "AES-CBC-PAD",
            "--iv",
            iv,
            "--id",
            &sealing,
            "--input-file",
            &file(from),
            "--output-file",
            &file(to),
        ]);
    }
    assert_eq!(fs::read(file("sealed")).unwrap().len(), 16);
    assert_eq!(fs::read(file("open")).unwrap(), b"what is signed");
}

/// The public key of `web.pem`.
fn certificates_key(kms: &Kms) -> PKey<openssl::pkey::Public> {
    let pem = fs::read(kms.directory.join("web.pem")).unwrap();
    let certificate = openssl::x509::X509::from_pem(&pem).unwrap();
    certificate.public_key().unwrap()
}

/// The configuration of OpenSSL with its pkcs11 provider; `None` if it is not
/// installed.
fn openssl_with_provider(kms: &Kms) -> Option<(PathBuf, PathBuf)> {
    let openssl = program("openssl")?;
    let version = Command::new(&openssl).args(["version", "-m"]).output();
    let version = String::from_utf8(version.unwrap().stdout).unwrap();
    let modules = version.split('"').nth(1).unwrap_or_default();
    let provider = Path::new(modules).join("pkcs11.so");
    if !there_is("the pkcs11 provider of OpenSSL", provider.is_file()) {
        return None;
    }
    let file = kms.directory.join("openssl.cnf");
    let text = format!(
        "openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = {}
pkcs11-module-path = {}
activate = 1
",
        provider.display(),
        common::module().display()
    );
    fs::write(&file, text).unwrap();
    Some((openssl, file))
}

#[test]
fn openssl_provider() {
    for (name, key) in [("openssl-rsa", rsa()), ("openssl-curve", curve())] {
        let kms = with_certificate(name, key);
        let Some((openssl, config)) = openssl_with_provider(&kms) else {
            return;
        };
        let file = |name: &str| kms.directory.join(name).display().to_string();
        let uri = "pkcs11:token=default;object=web;type=private";
        fs::write(file("data"), "what is signed").unwrap();
        run(
            &kms,
            Command::new(&openssl)
                .env("OPENSSL_CONF", &config)
                .args(["dgst", "-sha256", "-sign", uri, "-out"])
                .args([file("signature"), file("data")]),
        );
        let key = certificates_key(&kms);
        let mut verifier = openssl::sign::Verifier::new(MessageDigest::sha256(), &key).unwrap();
        verifier.update(b"what is signed").unwrap();
        assert!(
            verifier
                .verify(&fs::read(file("signature")).unwrap())
                .unwrap()
        );

        let port = free_port();
        let _server = start(
            &kms,
            Command::new(&openssl)
                .env("OPENSSL_CONF", &config)
                .args(["s_server", "-www", "-key", uri, "-cert", &file("web.pem")])
                .args(["-accept", &port.to_string()]),
            port,
        );
        for _ in 0..3 {
            assert!(https(&kms, port).contains("200 ok"));
        }
    }
}

/// A file in PEM with the address of a key, for a program that takes the key
/// of a file and no address: made as docs/pkcs11.md says.
fn pem_of_uri(kms: &Kms, uri: &str, name: &str) {
    let file = |name: &str| kms.directory.join(name);
    let text = format!(
        "asn1 = SEQUENCE:key\n[key]\nkind = VISIBLESTRING:PKCS\\#11 Provider URI v1.0\nuri = UTF8String:{uri}\n"
    );
    fs::write(file("uri.cnf"), text).unwrap();
    let mut openssl = Command::new(program("openssl").unwrap());
    openssl.args(["asn1parse", "-noout", "-genconf"]);
    run(
        kms,
        openssl
            .arg(file("uri.cnf"))
            .arg("-out")
            .arg(file("uri.der")),
    );
    let der = fs::read(file("uri.der")).unwrap();
    let body = openssl::base64::encode_block(&der);
    let lines: Vec<_> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    let label = "PKCS#11 PROVIDER URI";
    let pem = format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    );
    fs::write(file(name), pem).unwrap();
}

#[test]
fn nginx() {
    nginx_with("nginx", |kms| Some(openssl_with_provider(kms)?.1));
}

/// The same file of the key, read by the provider that the module itself is.
#[test]
fn nginx_without_another_provider() {
    nginx_with("nginx-own", |kms| Some(common::provider_config(kms)));
}

fn nginx_with(name: &str, config: impl Fn(&Kms) -> Option<PathBuf>) {
    let Some(nginx) = program("nginx") else {
        return;
    };
    let kms = with_certificate(name, rsa());
    let settings = kms.settings(kms.server.port);
    kms.config(&format!("servers:\n  default:\n{settings}    timeout: 3\n"));
    let Some(openssl) = config(&kms) else {
        return;
    };
    let port = free_port();
    let directory = kms.directory.display();
    let file = kms.directory.join("nginx.conf");
    // `env` lets the workers have the two variables. The key is a file that
    // says where the key is, which only OpenSSL's provider reads.
    pem_of_uri(
        &kms,
        "pkcs11:token=default;object=web;type=private",
        "web.key",
    );
    let text = format!(
        "daemon off;
worker_processes 2;
pid {directory}/nginx.pid;
error_log stderr info;
env KMIP_CONFIG;
env OPENSSL_CONF;

events {{}}

http {{
    access_log off;
    client_body_temp_path {directory};
    proxy_temp_path {directory};
    fastcgi_temp_path {directory};
    uwsgi_temp_path {directory};
    scgi_temp_path {directory};

    server {{
        listen 127.0.0.1:{port} ssl;
        server_name localhost;
        ssl_certificate {directory}/web.pem;
        ssl_certificate_key {directory}/web.key;

        location / {{
            return 200 \"from nginx\";
        }}
    }}
}}
"
    );
    fs::write(&file, text).unwrap();
    let _server = start(
        &kms,
        Command::new(nginx)
            .env("OPENSSL_CONF", &openssl)
            .arg("-e")
            .arg("stderr")
            .arg("-c")
            .arg(&file),
        port,
    );
    for _ in 0..10 {
        assert!(https(&kms, port).contains("from nginx"));
    }
}

/// The TLS of a language, with a server of `tests/servers`: `server` gives how
/// it is started, but for its port, its certificate and `key`.
fn tls_of(language: &str, key: &str, server: impl Fn(&Kms, &Path) -> Option<Command>) {
    let uri = "pkcs11:token=default;object=web;type=private";
    for (name, pair) in [("rsa", rsa()), ("curve", curve())] {
        let kms = with_certificate(&format!("{language}-{name}"), pair);
        let Some((_, config)) = openssl_with_provider(&kms) else {
            return;
        };
        let Some(mut command) = server(&kms, &config) else {
            return;
        };
        pem_of_uri(&kms, uri, "web.key");
        let port = free_port();
        command
            .arg(port.to_string())
            .arg(kms.directory.join("web.pem"));
        match key {
            "file" => command.arg(kms.directory.join("web.key")),
            _ => command.arg(uri),
        };
        let _server = start(&kms, &mut command, port);
        for _ in 0..3 {
            assert!(https(&kms, port).contains(&format!("from {language}")));
        }
    }
}

fn server_of(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/servers")
        .join(name)
}

#[test]
fn python() {
    tls_of("python", "file", |_, config| {
        let mut command = Command::new(program("python3")?);
        command
            .env("OPENSSL_CONF", config)
            .arg(server_of("server.py"));
        Some(command)
    });
}

#[test]
fn node() {
    tls_of("node", "file", |_, config| {
        let mut command = Command::new(program("node")?);
        command
            .env("OPENSSL_CONF", config)
            .arg("--openssl-shared-config")
            .arg(server_of("server.mjs"));
        Some(command)
    });
}

/// From .NET 9 on: it is built here with the .NET 10 of the machine.
#[test]
fn dotnet() {
    let Some(dotnet) = program("dotnet") else {
        return;
    };
    let version = Command::new(&dotnet).arg("--version").output().unwrap();
    let major = String::from_utf8_lossy(&version.stdout);
    let major = major.split('.').next().unwrap().parse::<u32>();
    if !there_is(".NET 10", major.is_ok_and(|major| major >= 10)) {
        return;
    }
    tls_of("dotnet", "address", |kms, _| {
        let source = kms.directory.join("server");
        fs::create_dir(&source).unwrap();
        for file in ["server.cs", "server.csproj"] {
            fs::copy(server_of(file), source.join(file)).unwrap();
        }
        let mut build = Command::new(&dotnet);
        build
            .args(["build", "--nologo", "-v", "q", "-m:1", "-o"])
            .args([source.join("out"), source.join("server.csproj")]);
        run(kms, build.env("DOTNET_CLI_TELEMETRY_OPTOUT", "1"));
        let mut command = Command::new(&dotnet);
        // .NET opens the provider itself, without the configuration of OpenSSL.
        command
            .env("PKCS11_PROVIDER_MODULE", common::module())
            .arg(source.join("out/server.dll"));
        Some(command)
    });
}

/// The public keys that `ssh-keygen` reads from the module.
fn public_keys(kms: &Kms, keygen: &Path) -> String {
    run(kms, Command::new(keygen).arg("-D").arg(common::module()))
}

/// An agent with the keys of the module, given that PIN, and its socket.
fn agent_with_keys(kms: &Kms, agent: &Path, add: &Path, pin: &str) -> (Running, PathBuf) {
    // The path of a socket has to be short.
    let name = kms.directory.file_name().unwrap().display();
    let socket = std::env::temp_dir().join(format!("kmipkit-{name}-{}", std::process::id()));
    let _ = fs::remove_file(&socket);
    let module = common::module().canonicalize().unwrap();
    let child = Command::new(agent)
        .env("KMIP_CONFIG", kms.config_file())
        .args(["-D", "-a"])
        .arg(&socket)
        .arg("-P")
        .arg(&module)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running(child, kms.directory.join("server.log"));
    let started = Instant::now();
    while !socket.exists() {
        assert!(started.elapsed() < Duration::from_secs(10), "no agent");
        std::thread::sleep(Duration::from_millis(20));
    }
    let ask = kms.directory.join("pin");
    fs::write(&ask, format!("#!/bin/sh\necho {pin}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&ask, fs::Permissions::from_mode(0o755)).unwrap();
    run(
        kms,
        Command::new(add)
            .env("SSH_AUTH_SOCK", &socket)
            .env("SSH_ASKPASS", &ask)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .arg("-s")
            .arg(&module),
    );
    (running, socket)
}

/// With a token that asks for a PIN, the agent gives it. `ssh-keygen -D` has to
/// ask for it, and here there is no terminal.
#[test]
fn ssh_with_a_pin() {
    let (Some(keygen), Some(agent), Some(add)) = (
        program("ssh-keygen"),
        program("ssh-agent"),
        program("ssh-add"),
    ) else {
        return;
    };
    let kms = Kms::new("ssh-pin");
    kms.pair("signer", CryptographicAlgorithm::Rsa, 2048);
    let settings = kms.settings(kms.server.port);
    kms.config(&format!(
        "servers:\n  default:\n{settings}    username: me\n"
    ));
    let password = ("me".to_string(), "s3cret".to_string());
    kms.server.state.lock().unwrap().password = Some(password);
    let listed = Command::new(&keygen)
        .env("KMIP_CONFIG", kms.config_file())
        .arg("-D")
        .arg(common::module())
        .output()
        .unwrap();
    assert!(listed.stdout.is_empty(), "{listed:?}");
    let (_agent, socket) = agent_with_keys(&kms, &agent, &add, "s3cret");
    let mut add = Command::new(add);
    let listed = run(&kms, add.env("SSH_AUTH_SOCK", &socket).arg("-L"));
    assert!(listed.contains("ssh-rsa "), "{listed}");
}

#[test]
fn ssh_keygen_and_agent() {
    let (Some(keygen), Some(agent), Some(add)) = (
        program("ssh-keygen"),
        program("ssh-agent"),
        program("ssh-add"),
    ) else {
        return;
    };
    let kms = Kms::new("ssh-agent");
    kms.pair("signer-rsa", CryptographicAlgorithm::Rsa, 2048);
    kms.pair("signer-curve", CryptographicAlgorithm::Ec, 256);
    let keys = public_keys(&kms, &keygen);
    let file = |name: &str| kms.directory.join(name);
    // It asks for a PIN, which this token does not need.
    let (_agent, socket) = agent_with_keys(&kms, &agent, &add, "");
    for (kind, key) in [("ssh-rsa", "rsa.pub"), ("ecdsa-sha2-nistp256", "ec.pub")] {
        let line = keys.lines().find(|line| line.starts_with(kind)).unwrap();
        fs::write(file(key), format!("{line}\n")).unwrap();
        fs::write(file("allowed"), format!("me {line}\n")).unwrap();
        fs::write(file("message"), "what is signed").unwrap();
        let _ = fs::remove_file(file("message.sig"));
        run(
            &kms,
            Command::new(&keygen)
                .env("SSH_AUTH_SOCK", &socket)
                .args(["-Y", "sign", "-n", "file", "-f"])
                .args([file(key), file("message")]),
        );
        let verified = run(
            &kms,
            Command::new(&keygen)
                .args(["-Y", "verify", "-n", "file", "-I", "me", "-f"])
                .arg(file("allowed"))
                .arg("-s")
                .arg(file("message.sig"))
                .stdin(fs::File::open(file("message")).unwrap()),
        );
        assert!(verified.contains("Good"), "{verified}");
    }
}

#[test]
fn ssh() {
    let (Some(ssh), Some(keygen), Some(sshd)) =
        (program("ssh"), program("ssh-keygen"), program("sshd"))
    else {
        return;
    };
    let kms = Kms::new("ssh");
    kms.pair("login-rsa", CryptographicAlgorithm::Rsa, 2048);
    kms.pair("login-curve", CryptographicAlgorithm::Ec, 384);
    let keys = public_keys(&kms, &keygen);
    let directory = kms.directory.display();
    let host = kms.directory.join("host");
    run(
        &kms,
        Command::new(&keygen)
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&host),
    );
    let user = Command::new("id").arg("-un").output().unwrap().stdout;
    let user = String::from_utf8(user).unwrap();
    for key in keys.lines() {
        fs::write(kms.directory.join("authorized_keys"), key).unwrap();
        let port = free_port();
        let config = kms.directory.join("sshd_config");
        let text = format!(
            "ListenAddress 127.0.0.1:{port}
HostKey {directory}/host
PidFile none
AuthorizedKeysFile {directory}/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
"
        );
        fs::write(&config, text).unwrap();
        let _server = start(
            &kms,
            // Not what is tried: without the FIPS provider, if it is on.
            Command::new(&sshd)
                .env_remove("OPENSSL_CONF")
                .env_remove("LD_LIBRARY_PATH")
                .args(["-D", "-e", "-f"])
                .arg(&config),
            port,
        );
        let answer = run(
            &kms,
            Command::new(&ssh)
                .args(["-F", "none", "-p", &port.to_string()])
                .arg("-o")
                .arg(format!("PKCS11Provider={}", common::module().display()))
                .args(["-o", "IdentityAgent=none", "-o", "BatchMode=yes"])
                .args(["-o", "StrictHostKeyChecking=no"])
                .args(["-o", "UserKnownHostsFile=/dev/null"])
                // The one it prefers, ChaCha20, is not in the FIPS provider.
                .args(["-o", "Ciphers=aes256-gcm@openssh.com"])
                .arg(format!("{}@127.0.0.1", user.trim()))
                .arg("echo inside"),
        );
        assert!(answer.contains("inside"), "{answer}");
    }
}

/// The configuration of SunPKCS11.
fn java_config(kms: &Kms) -> PathBuf {
    let file = kms.directory.join("java.cfg");
    let text = format!(
        "name = KMS\nlibrary = {}\nslotListIndex = 0\n",
        common::module().canonicalize().unwrap().display()
    );
    fs::write(&file, text).unwrap();
    file
}

/// A program of the JDK that `JAVA_HOME` names, or of the `PATH`.
fn java(name: &str) -> Option<PathBuf> {
    let home = std::env::var_os("JAVA_HOME").map(PathBuf::from);
    let there = home.map(|home| home.join("bin").join(name));
    match there {
        Some(there) if there.is_file() => Some(there),
        _ => program(name),
    }
}

#[test]
fn java_keystore() {
    let Some(java) = java("java") else {
        return;
    };
    let kms = with_certificate("java", rsa());
    kms.aes("box", 256);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/Token.java");
    let printed = run(&kms, Command::new(java).arg(source).arg(java_config(&kms)));
    for expected in [
        "web: SHA256withRSA verified",
        "web: SHA512withRSA verified",
        "web: SHA256withRSA/PSS verified",
        "box: AES/CBC/PKCS5Padding opened",
        "box: AES/GCM/NoPadding opened",
    ] {
        assert!(printed.contains(expected), "{expected}: {printed}");
    }
}

#[test]
fn jarsigner() {
    let (Some(jarsigner), Some(jar)) = (java("jarsigner"), java("jar")) else {
        return;
    };
    let kms = with_certificate("jarsigner", rsa());
    let file = |name: &str| kms.directory.join(name);
    fs::write(file("data"), "what is signed").unwrap();
    run(
        &kms,
        Command::new(jar)
            .arg("--create")
            .arg("--file")
            .arg(file("signed.jar"))
            .arg("-C")
            .args([kms.directory.as_path(), Path::new("data")]),
    );
    run(
        &kms,
        Command::new(&jarsigner)
            .args(["-keystore", "NONE", "-storetype", "PKCS11"])
            .args(["-addprovider", "SunPKCS11", "-providerArg"])
            .arg(java_config(&kms))
            .args(["-storepass", "none"])
            .arg(file("signed.jar"))
            .arg("web-certificate"),
    );
    let verified = run(
        &kms,
        Command::new(&jarsigner)
            .arg("-verify")
            .arg(file("signed.jar")),
    );
    assert!(verified.contains("jar verified"), "{verified}");
}
