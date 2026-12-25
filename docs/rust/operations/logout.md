# Logout (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

This ends a ticket before its time. The server does not accept it any more.

```rust
let ticket = client.login().send()?.ticket;
// ... use the ticket in other clients ...
client.logout(ticket).send()?;
```

## Advanced example

This guard ends the ticket when it goes out of scope, also when the function
returns early with an error. A ticket that already expired is not a problem: it
is what the program wanted.

```rust
use kmipkit::Error;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::spec::ResultReason;

struct Session<'a> {
    client: &'a mut Client,
    ticket: Ticket,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        match self.client.logout(self.ticket.clone()).send() {
            Ok(_) => {}
            Err(Error::Server {
                reason: Some(Enumerated::Known(ResultReason::InvalidTicket)),
                ..
            }) => {}    // already expired
            Err(error) => eprintln!("the ticket was not ended: {error}"),
        }
    }
}

let ticket = client.login().send()?.ticket;
let session = Session { client: &mut client, ticket };
let mut worker = Client::builder(host)
    .tls(tls)
    .credential(Credential::Ticket(session.ticket.clone()))
    .connect()?;
worker.get_attributes(&key).send()?;    // if it fails, the ticket ends too
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Ticket` | **Required.** *Ticket* to invalidate. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
