# Log (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

This writes a message in the log of the server.

```rust
client.log("the nightly backup started").send()?;
```

## Advanced example

Each message of a job has the number of the job, so that the lines of one run
can be found together. A server without *Log* must not stop the job, so the
error is only printed.

```rust
use kmipkit::protocol::operations::KeyPurpose;

fn log(client: &mut Client, job: u32, text: &str) {
    if let Err(error) = client.log(format!("backup job {job}: {text}")).send() {
        eprintln!("not in the log of the server: {error}");
    }
}

let job = std::process::id();
log(&mut client, job, "started");
let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.name(format!("backup-{job}")).send()?;
log(&mut client, job, &format!("uses key {}", created.unique_identifier));
```

Do not put secrets in a message: other people read the log.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `log_message` | `String` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
