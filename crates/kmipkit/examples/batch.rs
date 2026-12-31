//! Send several requests in one message: a batch.
//!
//! The server performs the requests of a batch in order and answers them
//! all in one message. A request may leave out the object it acts on: the
//! server then uses the object of the request before it (the *ID
//! Placeholder*), so a key can be created and read, or created and
//! activated, without a round trip in between.
//!
//! ```text
//! cargo run --example batch
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::BatchErrorContinuationOption;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(example)
}

fn example(client: &mut Client) -> Result<(), Error> {
    // 1. Two requests, one message. The calls build the requests as usual;
    //    `into_request` instead of `send` gives the request without sending
    //    it. The second names no object: it acts on the one the first made.
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .name(common::unique_name("batch"))
        .into_request();
    let get = client.get(Identifier::placeholder()).into_request();

    let mut batch = client.batch();
    let created = batch.add(&create)?;
    let fetched = batch.add(&get)?;
    let results = batch.send()?;

    // A receipt remembers the operation, so each answer has its own type.
    let key = results.get(&created)?.unique_identifier;
    let got = results.get(&fetched)?;
    let bytes = got.object.key_bytes().map_or(0, <[u8]>::len);
    println!("one message created {key} and returned its {bytes} bytes");

    // 2. Each request has its own outcome. `send` fails only if the message
    //    could not be exchanged; a request the server refuses is an error of
    //    that request alone. By default the server stops at the first
    //    failure; `Continue` asks it to go on.
    let destroy = client.destroy(&key).into_request();
    let get_again = client.get(&key).into_request();

    let mut batch = client
        .batch()
        .on_error(BatchErrorContinuationOption::Continue);
    let destroyed = batch.add(&destroy)?;
    let fetched = batch.add(&get_again)?;
    let results = batch.send()?;

    println!("destroy: {}", outcome(&results.get(&destroyed)));
    println!("get after destroy: {}", outcome(&results.get(&fetched)));
    // The key must be gone whatever the second request said.
    results.get(&destroyed)?;
    Ok(())
}

fn outcome<T>(result: &Result<T, Error>) -> String {
    match result {
        Ok(_) => "done".into(),
        Err(error) => format!("refused ({error})"),
    }
}
