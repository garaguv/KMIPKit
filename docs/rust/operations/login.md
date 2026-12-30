# Login (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.login` |
| Request | `LoginRequest` |
| Response | `LoginResponse` |

<!-- /generated -->

## Basic example

This gets a ticket and uses it in the requests of another client, instead of
the credentials.

```rust
use kmipkit::Client;
use kmipkit::protocol::credential::Credential;

let ticket = client.login().send()?.ticket;

let mut session = Client::builder(host)
    .tls(tls)
    .credential(Credential::Ticket(ticket))
    .connect()?;
let found = session.locate().name("backups").send()?;
println!("{} keys", found.unique_identifiers.len());
```

A ticket works like a password while it lasts: do not print it or store it in
clear.

## Advanced example

This ticket lasts ten minutes or 100 requests, whichever comes first. The
client sends it with every request until it is removed, together with the
credentials it had. The work is in a closure, so that the ticket is removed and
ended both when the work finishes and when it fails.

```rust
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::LeaseTime;

let ticket = client
    .login()
    .lease_time(LeaseTime::Interval(10 * 60))
    .request_count(100)
    .send()?
    .ticket;

let credential = Credential::Ticket(ticket.clone());
client.add_credential(credential.clone());
let result = (|| -> Result<usize, kmipkit::Error> {
    let keys = client.locate().name("backups").send()?.unique_identifiers;
    for key in &keys {
        client.get_attributes(key).send()?;
    }
    Ok(keys.len())
})();
client.remove_credential(&credential);

if let Err(error) = client.logout(ticket).send() {
    eprintln!("the ticket was not ended: {error}");
}
println!("{} keys", result?);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `Option<LeaseTime>` | *Lease Time*: how long the ticket should last. |
| `request_count` | `Option<i32>` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `Option<UsageLimits>` | *Usage Limits* for the operations performed with the ticket. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Ticket` | *Ticket*: the ticket. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
