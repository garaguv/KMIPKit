//! What is measured against a server: the same key read, data encrypted,
//! keys created, over each transport, one connection or many, synchronous
//! or asynchronous, one request per message or a batch, with a profile or
//! without.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::client::{ClientBuilder, Connection};
use kmipkit::envelope::Envelope;
use kmipkit::profiles::Profile;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{CryptographicParameters, RevocationReason};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, RevocationReasonCode,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Version};

use crate::harness::{self, Measured, Plan, Window};

/// How the client talks to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// TTLV over TLS (port 5696).
    TtlvTls,
    /// TTLV over HTTPS.
    TtlvHttps,
    /// JSON over HTTPS.
    JsonHttps,
    /// XML over HTTPS.
    XmlHttps,
}

impl Wire {
    /// Every transport, in the order of the report.
    pub const ALL: [Wire; 4] = [
        Wire::TtlvTls,
        Wire::TtlvHttps,
        Wire::JsonHttps,
        Wire::XmlHttps,
    ];

    /// The name of the report and of `--wires`.
    pub fn name(self) -> &'static str {
        match self {
            Wire::TtlvTls => "TTLV/TLS",
            Wire::TtlvHttps => "TTLV/HTTPS",
            Wire::JsonHttps => "JSON/HTTPS",
            Wire::XmlHttps => "XML/HTTPS",
        }
    }

    /// The transport `--wires` names: `ttlv-tls`, `ttlv-https`...
    pub fn parse(text: &str) -> Option<Wire> {
        Wire::ALL
            .into_iter()
            .find(|wire| wire.name().replace('/', "-").eq_ignore_ascii_case(text))
    }
}

/// The server, and how to reach it.
#[derive(Clone)]
pub struct Target {
    /// Its host.
    pub host: String,
    /// The port of TTLV over TLS.
    pub tls_port: u16,
    /// The port of HTTPS.
    pub https_port: u16,
    /// The path of KMIP over HTTPS.
    pub https_path: String,
    /// How TLS is set: its authority, the client's certificate.
    pub tls: TlsConfig,
    /// The server's profile, used by every scenario but those that compare
    /// with and without one.
    pub profile: Option<Profile>,
    /// The profile the scenarios of profiles compare with none.
    pub compared_profile: Profile,
    /// The transports the server offers.
    pub wires: Vec<Wire>,
    /// How many connections, threads or tasks the scenarios of concurrency
    /// use.
    pub concurrency: Vec<usize>,
}

impl Target {
    /// A builder for `wire`, with `profile`, keeping or not the connection.
    fn builder(
        &self,
        wire: Wire,
        profile: Option<Profile>,
        connection: Connection,
    ) -> ClientBuilder {
        let mut builder = Client::builder(self.host.clone())
            .tls(self.tls.clone())
            .version(Version::V2_1)
            .connection(connection);
        builder = match wire {
            Wire::TtlvTls => builder.port(self.tls_port),
            Wire::TtlvHttps => builder
                .https_path(self.https_path.clone())
                .port(self.https_port),
            Wire::JsonHttps => builder
                .https_path(self.https_path.clone())
                .port(self.https_port)
                .encoding(Encoding::Json),
            Wire::XmlHttps => builder
                .https_path(self.https_path.clone())
                .port(self.https_port)
                .encoding(Encoding::Xml),
        };
        match profile {
            Some(profile) => builder.profile(profile),
            None => builder,
        }
    }

    /// The first transport: the one every scenario that is not about
    /// transports uses.
    fn main_wire(&self) -> Wire {
        self.wires.first().copied().unwrap_or(Wire::TtlvTls)
    }

    fn connect(&self, wire: Wire) -> Result<Client, String> {
        self.builder(wire, self.profile, Connection::Persistent)
            .connect()
            .map_err(text)
    }
}

/// One line of the report.
pub struct Row {
    /// The table it goes in.
    pub group: &'static str,
    /// What was done.
    pub scenario: String,
    /// Over what.
    pub wire: Wire,
    /// How many threads or tasks did it at once.
    pub workers: usize,
    /// What was measured, or why it could not be.
    pub result: Result<Measured, String>,
}

fn text(error: kmipkit::Error) -> String {
    error.to_string()
}

/// AES-GCM, with an IV the server makes.
fn gcm() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        random_iv: Some(true),
        tag_length: Some(16),
        ..CryptographicParameters::default()
    }
}

/// The key every scenario reads and encrypts with: AES-256, Active. It has
/// a name, which the keys of the scenario of Create do not: the instant
/// server tells their requests apart.
fn make_key(client: &mut Client) -> Result<Identifier, String> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let created = client
        .create_aes_key(256)
        .name(format!("kmipkit-bench-{}-{since}", std::process::id()))
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .map_err(text)?;
    client
        .activate(&created.unique_identifier)
        .send()
        .map_err(text)?;
    Ok(created.unique_identifier)
}

/// Runs every scenario whose name contains `only`, giving each row to
/// `progress` as it is measured.
pub fn run(target: &Target, plan: &Plan, only: Option<&str>, progress: &dyn Fn(&Row)) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut setup = match target.connect(target.main_wire()) {
        Ok(client) => client,
        Err(error) => {
            rows.push(Row {
                group: "Operations",
                scenario: "Connect".into(),
                wire: target.main_wire(),
                workers: 1,
                result: Err(error),
            });
            return rows;
        }
    };
    let key = match make_key(&mut setup) {
        Ok(key) => key,
        Err(error) => {
            rows.push(Row {
                group: "Operations",
                scenario: "Create the key of the scenarios".into(),
                wire: target.main_wire(),
                workers: 1,
                result: Err(error),
            });
            return rows;
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    let mut measure = |group: &'static str,
                       scenario: String,
                       wire: Wire,
                       workers: usize,
                       how: &dyn Fn() -> Result<Measured, String>| {
        let named = format!("{group} {scenario} {}", wire.name());
        if only.is_some_and(|only| !named.contains(only)) {
            return;
        }
        let row = Row {
            group,
            scenario,
            wire,
            workers,
            result: how(),
        };
        progress(&row);
        rows.push(row);
    };
    let main = target.main_wire();

    // One client, one request after another.
    measure("Operations", "Get (AES-256 key)".into(), main, 1, &|| {
        single(
            target,
            plan,
            main,
            target.profile,
            Connection::Persistent,
            &key,
        )
    });
    for (label, length) in [("64 bytes", 64), ("1 KiB", 1024), ("64 KiB", 65536)] {
        measure(
            "Operations",
            format!("Encrypt {label} (AES-GCM)"),
            main,
            1,
            &|| encrypt(target, plan, main, &key, length),
        );
    }
    measure(
        "Operations",
        "Create (AES-256 key)".into(),
        main,
        1,
        &|| create(target, plan, main),
    );

    // A small value of envelope encryption, with a call to the KMS for each
    // and with the data keys kept.
    for (how, keep) in [("a data key each", false), ("data keys kept", true)] {
        for (what, open) in [("Seal", false), ("Open", true)] {
            measure(
                "Envelope",
                format!("{what} 100 bytes, {how}"),
                main,
                1,
                &|| envelope(target, plan, main, &key, keep, open),
            );
        }
    }

    // The same Get over each transport.
    for &wire in &target.wires {
        measure("Transports", "Get".into(), wire, 1, &|| {
            single(
                target,
                plan,
                wire,
                target.profile,
                Connection::Persistent,
                &key,
            )
        });
    }

    // With and without a profile.
    for &wire in &target.wires {
        measure(
            "Profiles",
            "Get, standard KMIP (no profile)".into(),
            wire,
            1,
            &|| single(target, plan, wire, None, Connection::Persistent, &key),
        );
        let profile = target.compared_profile;
        let name = format!(
            "Get, profile {} {}",
            profile.product_name(),
            profile.version()
        );
        measure("Profiles", name, wire, 1, &|| {
            single(
                target,
                plan,
                wire,
                Some(profile),
                Connection::Persistent,
                &key,
            )
        });
    }

    // A connection kept open, or one per request.
    measure(
        "Connections",
        "Get, connection kept open".into(),
        main,
        1,
        &|| {
            single(
                target,
                plan,
                main,
                target.profile,
                Connection::Persistent,
                &key,
            )
        },
    );
    measure(
        "Connections",
        "Get, a new connection per request".into(),
        main,
        1,
        &|| {
            single(
                target,
                plan,
                main,
                target.profile,
                Connection::PerRequest,
                &key,
            )
        },
    );
    let mut whole = target.clone();
    whole.tls = whole.tls.disable_session_reuse();
    measure(
        "Connections",
        "Get, a new connection per request, whole TLS handshake".into(),
        main,
        1,
        &|| {
            single(
                &whole,
                plan,
                main,
                target.profile,
                Connection::PerRequest,
                &key,
            )
        },
    );

    // Several requests in one message.
    for size in [1, 10, 100] {
        measure("Batches", format!("Batch of {size} Get"), main, 1, &|| {
            batch(target, plan, main, &key, size)
        });
    }

    // Many at once: threads with the synchronous pool, tasks with the
    // asynchronous one, one connection each.
    for &workers in &target.concurrency {
        measure(
            "Concurrency",
            "Get, synchronous pool (threads)".into(),
            main,
            workers,
            &|| pooled(target, plan, main, &key, workers),
        );
        measure(
            "Concurrency",
            "Get, asynchronous pool (tokio tasks)".into(),
            main,
            workers,
            &|| pooled_async(target, plan, main, &key, workers, &runtime),
        );
    }

    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    if let Err(error) = setup.retire(&key, reason).send() {
        eprintln!("kmipkit-bench: could not destroy the key {key}: {error}");
    }
    rows
}

fn single(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    profile: Option<Profile>,
    connection: Connection,
    key: &Identifier,
) -> Result<Measured, String> {
    harness::threads(plan, 1, 1, |_| {
        let mut client = target
            .builder(wire, profile, connection)
            .connect()
            .map_err(text)?;
        let key = key.clone();
        Ok(move || client.get(&key).send().map(drop).map_err(text))
    })
}

fn encrypt(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    key: &Identifier,
    length: usize,
) -> Result<Measured, String> {
    harness::threads(plan, 1, 1, |_| {
        let mut client = target.connect(wire)?;
        let (key, data) = (key.clone(), vec![0x5a; length]);
        Ok(move || {
            client
                .encrypt(&key, data.clone())
                .parameters(gcm())
                .send()
                .map(drop)
                .map_err(text)
        })
    })
}

/// Seals a value, or opens one sealed before.
fn envelope(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    key: &Identifier,
    keep: bool,
    open: bool,
) -> Result<Measured, String> {
    harness::threads(plan, 1, 1, |_| {
        let mut client = target.connect(wire)?;
        let mut envelope = Envelope::new(key.to_string());
        if keep {
            let minutes = Duration::from_secs(300);
            envelope = envelope
                .reuse_data_key(1000, minutes)
                .cache_data_keys(100, minutes);
        }
        let data = [0x5a; 100];
        let sealed = envelope.seal(&mut client, &data, b"bench").map_err(text)?;
        Ok(move || match open {
            true => envelope
                .open(&mut client, &sealed, b"bench")
                .map(drop)
                .map_err(text),
            false => envelope
                .seal(&mut client, &data, b"bench")
                .map(drop)
                .map_err(text),
        })
    })
}

/// Creates keys, and destroys them once measured: a server that keeps them
/// would grow with every run.
fn create(target: &Target, plan: &Plan, wire: Wire) -> Result<Measured, String> {
    let made: Arc<Mutex<Vec<Identifier>>> = Arc::default();
    let measured = harness::threads(plan, 1, 1, |_| {
        let mut client = target.connect(wire)?;
        let made = Arc::clone(&made);
        Ok(move || {
            let created = client
                .create_aes_key(256)
                .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
                .send()
                .map_err(text)?;
            made.lock().unwrap().push(created.unique_identifier);
            Ok(())
        })
    });
    let mut made = std::mem::take(&mut *made.lock().unwrap());
    made.sort_by_key(|id| id.to_string());
    made.dedup();
    if let Ok(mut client) = target.connect(wire) {
        for id in &made {
            if let Err(error) = client.destroy(id).send() {
                eprintln!("kmipkit-bench: could not destroy {id}: {error}");
            }
        }
    }
    measured
}

fn batch(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    key: &Identifier,
    size: usize,
) -> Result<Measured, String> {
    harness::threads(plan, 1, size as u64, |_| {
        let mut client = target.connect(wire)?;
        let get = client.get(key).into_request();
        Ok(move || {
            let mut batch = client.batch();
            let receipts = (0..size)
                .map(|_| batch.add(&get))
                .collect::<Result<Vec<_>, _>>()
                .map_err(text)?;
            let results = batch.send().map_err(text)?;
            for receipt in &receipts {
                results.get(receipt).map_err(text)?;
            }
            Ok(())
        })
    })
}

fn pooled(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    key: &Identifier,
    workers: usize,
) -> Result<Measured, String> {
    let pool = target
        .builder(wire, target.profile, Connection::Persistent)
        .pool(workers)
        .map_err(text)?;
    harness::threads(plan, workers, 1, |_| {
        let (pool, key) = (pool.clone(), key.clone());
        Ok(move || {
            let mut client = pool.acquire().map_err(text)?;
            client.get(&key).send().map(drop).map_err(text)
        })
    })
}

fn pooled_async(
    target: &Target,
    plan: &Plan,
    wire: Wire,
    key: &Identifier,
    workers: usize,
    runtime: &tokio::runtime::Runtime,
) -> Result<Measured, String> {
    let builder = target.builder(wire, target.profile, Connection::Persistent);
    let pool = runtime
        .block_on(builder.pool_async(workers))
        .map_err(text)?;
    let window = Window::starting_now(plan);
    let tallies = runtime.block_on(async {
        let tasks: Vec<_> = (0..workers)
            .map(|_| {
                let (pool, key) = (pool.clone(), key.clone());
                tokio::spawn(async move {
                    harness::task(window, || {
                        let (pool, key) = (pool.clone(), key.clone());
                        async move {
                            let mut client = pool.acquire().await.map_err(text)?;
                            client.get(&key).send().await.map(drop).map_err(text)
                        }
                    })
                    .await
                })
            })
            .collect();
        let mut tallies = Vec::new();
        for task in tasks {
            tallies.push(task.await.map_err(|error| error.to_string())?);
        }
        Ok::<_, String>(tallies)
    })?;
    Ok(harness::together(tallies, plan, 1))
}
