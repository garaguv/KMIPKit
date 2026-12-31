//! Find out why something does not work: see the messages, check a request
//! before sending it, read where an error comes from and what it suggests,
//! and turn the library's logs on.
//!
//! ```text
//! cargo run --example diagnostics
//! KMIPKIT_LOG=debug cargo run --example diagnostics
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, Error, Origin};

/// The library writes its logs to the `log` facade; a program chooses
/// where they go with the logger of its choice (`env_logger`, `tracing`...).
/// This one writes them to the standard error, as small as a logger gets.
struct ToStderr;

impl log::Log for ToStderr {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        eprintln!(
            "{:<5} {}: {}",
            record.level(),
            record.target(),
            record.args()
        );
    }
    fn flush(&self) {}
}

fn main() -> ExitCode {
    // 0. The library's logs: off unless asked for. Here, as `KMIPKIT_LOG`
    //    says (`debug`, `trace`...), which every other language reads by
    //    itself.
    if let Some(level) = kmipkit::logging::env_level()
        && log::set_logger(&ToStderr).is_ok()
    {
        log::set_max_level(level);
    }

    // 1. A trace: every message, as it is exchanged. The text has no
    //    secrets in it (keys and data are shown as their size, a password as
    //    `(hidden)`), so it can go to a log.
    let builder = common::builder().trace(|event| eprintln!("{event}\n"));
    match builder
        .connect()
        .and_then(|mut client| example(&mut client))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example(client: &mut Client) -> Result<(), Error> {
    // 2. A request can be seen and checked before it is sent. `preview` is
    //    the message as it would travel; `validate` says whether it can be
    //    written in the KMIP version of the connection.
    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .name(common::unique_name("diagnostics"))
        .usage(CryptographicUsageMask::ENCRYPT);
    println!("--- what would be sent ---\n{}", call.preview()?);
    call.validate()?;
    let key = call.send()?.unique_identifier;

    // Something this version of KMIP does not have is found without the
    // server: before KMIP 3.0 an object cannot be fetched by its name.
    let by_name = client.get(Identifier::Name("backups".into()));
    if let Err(error) = by_name.validate() {
        println!("--- not valid in KMIP {} ---\n{error}\n", client.version());
    }

    // 3. An error says where it comes from and what happened; its hint,
    //    when there is one, what to try; its detail, what is technical. The
    //    trace has printed the message and the hint already.
    if let Err(error) = client.get("there is no such object").send() {
        println!("--- an error ---\n{error}");
        if let Some(hint) = error.hint() {
            println!("hint: {hint}");
        }
        if let Some(detail) = error.detail() {
            println!("detail: {detail}");
        }
        // The first question: did the server answer, or was there nothing
        // to act on?
        match error.origin() {
            Origin::Server => {
                // Errors are data, too: a program can tell them apart.
                if let Error::Server {
                    reason: Some(reason),
                    ..
                } = &error
                {
                    println!(
                        "the server refused; kind: {}, result reason: {reason}",
                        error.kind()
                    );
                }
            }
            _ => println!("the library's error; kind: {}", error.kind()),
        }
    }

    // 4. A response keeps the message it was read from, exactly as it
    //    arrived, for when even the trace is not enough.
    let got = client.get(&key).send()?;
    println!(
        "\n--- the raw response: {} bytes of TTLV ---",
        got.raw_ttlv.bytes().len()
    );

    common::retire(client, &key);
    Ok(())
}
