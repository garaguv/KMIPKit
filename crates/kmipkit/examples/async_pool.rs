//! Use the server from asynchronous tasks (tokio), without blocking a
//! thread while a request is in flight.
//!
//! The asynchronous client is the client of the other examples with
//! `.await` after `send()`: the same builder, the same calls, the same
//! errors. It needs the feature `tokio`.
//!
//! ```text
//! cargo run -p kmipkit --example async_pool --features tokio
//! ```

mod common;

use std::process::ExitCode;
use std::time::{Duration, Instant};

use kmipkit::Error;
use kmipkit::aio::Pool;
use kmipkit::client::Retry;
use kmipkit::protocol::attributes::{CryptographicParameters, RevocationReason};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, RevocationReasonCode,
};

const TASKS: usize = 8;
const CONNECTIONS: usize = 3;
const MESSAGES: usize = 10;

#[tokio::main]
async fn main() -> ExitCode {
    match example().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

async fn example() -> Result<(), Error> {
    // The builder is the one of the synchronous client: what it says about
    // retries, connections per request, the trace or the encoding means the
    // same. `pool_async` instead of `pool`, and `connect_async` instead of
    // `connect` for a single client. The first connection is opened here, and
    // the others when they are first needed.
    let pool: Pool = common::builder()
        .retry(Retry::times(3).delay(Duration::from_millis(100)))
        .pool_async(CONNECTIONS)
        .await?;

    let key = {
        // Waiting for a connection does not block the thread either.
        let mut client = pool.acquire().await?;
        let created = client
            .create_aes_key(256)
            .name(common::unique_name("async"))
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()
            .await?;
        client.activate(&created.unique_identifier).send().await?;
        created.unique_identifier
        // The client goes back to the pool here, when it is dropped.
    };

    let started = Instant::now();
    let mut tasks = Vec::new();
    for task in 0..TASKS {
        // A clone of the pool is the same pool.
        let (pool, key) = (pool.clone(), key.clone());
        tasks.push(tokio::spawn(async move {
            for message in 0..MESSAGES {
                let mut client = pool.acquire().await?;
                let text = format!("message {message} of task {task}");
                client
                    .encrypt(&key, text.into_bytes())
                    .parameters(CryptographicParameters {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
                        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
                        iv_length: Some(96),   // in bits
                        tag_length: Some(16),  // in bytes: GCM needs both
                        random_iv: Some(true), // the server makes the IV
                        ..CryptographicParameters::default()
                    })
                    .send()
                    .await?;
            }
            Ok::<(), Error>(())
        }));
    }
    let mut result = Ok(());
    for task in tasks {
        result = result.and(task.await.expect("the task ran"));
    }
    println!(
        "{} messages encrypted by {TASKS} tasks over {} connections in {:?}",
        TASKS * MESSAGES,
        pool.idle(),
        started.elapsed()
    );

    // Remove the key, whatever happened.
    let mut client = pool.acquire().await?;
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.retire(&key, reason).send().await?;
    result
}
