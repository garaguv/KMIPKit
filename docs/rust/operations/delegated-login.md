# Delegated Login (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delegated_login` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

This gets a ticket for another program that may only encrypt, and only with one
key.

```rust
use kmipkit::protocol::operations::{Objects, Operations, Right, Rights};
use kmipkit::spec::Operation;

let rights = Rights::default().with(|made| made.rights = vec![Right::default().with(|made| {
        made.operations = Some(Operations::default().with(|made| made.operations = vec![Operation::Encrypt.into()]));
        made.objects = Some(Objects::default().with(|made| made.unique_identifiers = vec![key]));
    })]);
let ticket = client.delegated_login(rights).send()?.ticket;
println!("a ticket of {} bytes", ticket.ticket_value.len());
```

Give the ticket to the other program over a safe channel: whoever has it can
use it.

## Advanced example

This ticket has two rights: to encrypt up to 1 MB with one key, and to read the
attributes of any object. It ends after an hour. The second client uses it, and
any other operation is refused.

```rust
use kmipkit::protocol::attributes::UsageLimits;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{LeaseTime, Objects, Operations, Right, Rights};
use kmipkit::spec::{Operation, UsageLimitsUnit};
use kmipkit::{Client, ErrorKind};

let encrypt = Right::default().with(|made| {
    made.usage_limits = Some(UsageLimits::new(1_000_000, UsageLimitsUnit::Byte));
    made.operations = Some(Operations::default().with(|made| made.operations = vec![Operation::Encrypt.into()]));
    made.objects = Some(Objects::default().with(|made| made.unique_identifiers = vec![key.clone()]));
});
let read_attributes = Right::default().with(|made| made.operations = Some(Operations::default().with(|made| made.operations = vec![Operation::GetAttributes.into()])));
let ticket = client
    .delegated_login(Rights::default().with(|made| made.rights = vec![encrypt, read_attributes]))
    .lease_time(LeaseTime::Interval(60 * 60))
    .send()?
    .ticket;

let mut worker = Client::builder(host)
    .tls(tls)
    .credential(Credential::Ticket(ticket))
    .version(client.version())    // known: no Discover Versions with this ticket
    .connect()?;
let encrypted = worker.encrypt(&key, b"a record").send()?;
println!("{} bytes", encrypted.data.ok_or("no data")?.len());
match worker.get(&key).send() {
    Err(error) if error.kind() == ErrorKind::Server => println!("refused: {error}"),
    Err(error) => return Err(error.into()),
    Ok(_) => return Err("the ticket allows more than it should".into()),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `Option<LeaseTime>` | *Lease Time*: how long the ticket should last. |
| `request_count` | `Option<i32>` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `Option<UsageLimits>` | *Usage Limits* for the operations performed with the ticket. |
| `rights` | `Rights` | **Required.** *Rights* the ticket gives its holder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Ticket` | *Ticket*: the ticket. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
