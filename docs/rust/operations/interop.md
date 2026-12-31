# Interop (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

This tells a test server that a test case starts, and then that it ends.

```rust
use kmipkit::spec::InteropFunction;

client.interop(InteropFunction::Begin, "TC-PING-1-21").send()?;
client.ping().send()?;    // the test case
client.interop(InteropFunction::End, "TC-PING-1-21").send()?;
```

## Advanced example

This small runner puts the server in its first state before each case, and ends
the case also when it fails, so that the next one can run.

```rust
use kmipkit::Error;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::InteropFunction;

type Case = fn(&mut Client) -> Result<(), Error>;

fn run(client: &mut Client, name: &str, case: Case) -> Result<(), Error> {
    client.interop(InteropFunction::Reset, name).send()?;
    client.interop(InteropFunction::Begin, name).send()?;
    let result = case(client);
    let ended = client.interop(InteropFunction::End, name).send();
    result?;    // the failure of the case matters more than that of End
    ended?;
    Ok(())
}

let cases: [(&str, Case); 2] = [
    ("TC-PING-1-21", |client| client.ping().send().map(|_| ())),
    ("create-aes", |client| client.create_aes_key(256, KeyPurpose::Encrypt)?.send().map(|_| ())),
];
for (name, case) in cases {
    match run(&mut client, name, case) {
        Ok(()) => println!("pass  {name}"),
        Err(error) => println!("FAIL  {name}: {error}"),
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interop_function` | `Enumerated<InteropFunction>` | **Required.** *Interop Function*: begin, end or reset. |
| `interop_identifier` | `String` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
