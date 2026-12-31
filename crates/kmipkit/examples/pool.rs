//! Use the server from several threads with a pool of connections.
//!
//! A `Client` is one connection and serves one request at a time. A pool
//! opens connections as they are needed, up to a limit, and lends them to
//! whichever thread asks. This is what a web service does: one pool for the
//! process, a client per request being handled.
//!
//! ```text
//! cargo run --example pool
//! ```

mod common;

use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use kmipkit::Error;
use kmipkit::client::{Pool, Retry};
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::EncryptRequest;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask};

const THREADS: usize = 8;
const CONNECTIONS: usize = 3;
const MESSAGES: usize = 10;

fn main() -> ExitCode {
    match example() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example() -> Result<(), Error> {
    // Nothing is opened yet: connections are made when first needed.
    //
    // How the program reaches the server is said here, once, on the
    // builder: retries, the pool, and `.connection(Connection::PerRequest)`
    // to open and close a connection for each request instead of keeping
    // them open.
    //
    // Every client of the pool opens a new connection by itself if its own
    // is lost, and sends again a request that only reads. `retry` says how
    // many times and how long to wait: here three, after 100, 200 and 400
    // milliseconds.
    let pool: Pool = common::builder()
        .retry(Retry::times(3).delay(Duration::from_millis(100)))
        .pool(CONNECTIONS)?;

    let key = {
        let mut client = pool.acquire()?;
        let created = client
            .create_aes_key(256)
            .name(common::unique_name("pool"))
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()?;
        client.activate(&created.unique_identifier).send()?;
        created.unique_identifier
        // The client goes back to the pool here, when it is dropped.
    };

    let started = Instant::now();
    let workers: Vec<_> = (0..THREADS)
        .map(|worker| {
            // A clone of the pool is the same pool.
            let (pool, key) = (pool.clone(), key.clone());
            thread::spawn(move || -> Result<(), Error> {
                for message in 0..MESSAGES {
                    let text = format!("message {message} of worker {worker}");
                    // The pool takes a connection for one request and has it
                    // back at the end: `get` is for several in a row. Waits
                    // here if the three connections are in use.
                    pool.send(&EncryptRequest {
                        unique_identifier: Some(key.clone()),
                        cryptographic_parameters: Some(CryptographicParameters {
                            cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
                            block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
                            iv_length: Some(96),   // in bits
                            tag_length: Some(16),  // in bytes: GCM needs both
                            random_iv: Some(true), // the server makes the IV
                            ..CryptographicParameters::default()
                        }),
                        data: Some(text.into_bytes().into()),
                        ..EncryptRequest::default()
                    })?;
                }
                Ok(())
            })
        })
        .collect();
    let mut result = Ok(());
    for worker in workers {
        result = result.and(worker.join().expect("the thread ran"));
    }
    println!(
        "{} messages encrypted by {THREADS} threads over {} connections in {:?}",
        THREADS * MESSAGES,
        pool.idle(),
        started.elapsed()
    );

    let mut client = pool.acquire()?;
    common::retire(&mut client, &key);
    result
}
