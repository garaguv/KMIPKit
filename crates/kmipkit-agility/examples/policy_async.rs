//! One guard for a pool of asynchronous clients: the hook is given to the
//! builder, so every client of the pool goes through the same policy, and
//! keys are made by recipe without blocking the thread.
//!
//! ```text
//! cargo run -p kmipkit-agility --features tokio --example policy_async
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::Error;
use kmipkit::aio::Pool;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, RevocationReasonCode};
use kmipkit_agility::{Guard, Mode, Policy};

const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

#[tokio::main]
async fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every client the pool opens asks this guard.
    let builder = common::builder().request_hook(guard.hook());
    match example(&guard, builder.pool_async(2)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

async fn example(
    guard: &Guard,
    pool: impl Future<Output = Result<Pool, Error>>,
) -> Result<(), Error> {
    let pool = pool.await?;
    let mut client = pool.acquire().await?;
    let name = format!("payments-{}", common::unique_name("async-dek"));
    let key = guard
        .create_key_async(&mut client, "payments-dek", &name)
        .await?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // Another client of the pool: the same policy refuses a DES key.
    let mut other = pool.acquire().await?;
    match other
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)?
        .send()
        .await
    {
        Err(Error::Refused(reason)) => println!("refused: {reason}"),
        Err(error) => eprintln!("error: {error}"),
        Ok(created) => eprintln!("the policy did not refuse {}", created.unique_identifier),
    }

    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.retire(&key.unique_identifier, reason).send().await?;
    Ok(())
}
