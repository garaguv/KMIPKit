# Server Profiles & Probe

Many real-world KMIP servers deviate slightly from the OASIS specification — for example, expecting bitmasks as integers instead of strings in JSON, sending non-standard attribute encodings, or requiring a specific version negotiation order.

KMIPKit solves this cleanly without compromising standard compliance:
- **By default**, KMIPKit speaks strict OASIS KMIP.
- **Server profiles** bundle the exact compatibility settings needed for a specific KMS product and version.
- **Precedence** has three levels: **per-call / per-batch** overrides **connection settings**, which override the **server profile**, which overrides **standard KMIP**.

## Using a built-in profile

Built-in profiles are included for tested products (such as Cosmian KMS and Utimaco ESKM):

<div class="code-tabs" data-tabs>

```rust
use kmipkit::{Client, profiles};

let profile = profiles::cosmian_kms("5.30.0")?; // or profiles::find("Cosmian KMS", "5.30.0")?
let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .profile(profile)
    .connect()?;
```

```python
from kmipkit import Client, Options, Profile

options = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    certificate_file="client.pem",
    key_file="client.key",
    profile=Profile.find("Cosmian KMS", "5.30.0"),
)
with Client(options) as client:
    ...
```

```go
profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
if err != nil {
    return err
}
options := &kmipkit.Options{
    Host:            "kms.example.com",
    CAFile:          "ca.pem",
    CertificateFile: "client.pem",
    KeyFile:         "client.key",
    Profile:         profile,
}
client, err := kmipkit.Connect(options)
```

```java
Profile profile = Profile.find("Cosmian KMS", "5.30.0");
ClientOptions options = ClientOptions.builder("kms.example.com")
    .caFile("ca.pem")
    .identityFiles("client.pem", "client.key")
    .profile(profile)
    .build();
try (Client client = Client.connect(options)) {
    // ...
}
```

```csharp
var profile = Profile.Find("Cosmian KMS", "5.30.0");
var options = new ClientOptions("kms.example.com")
    .WithCaFile("ca.pem")
    .WithIdentityFiles("client.pem", "client.key")
    .WithProfile(profile);
using var client = Client.Connect(options);
```

```ts
import { Client, Profile } from 'kmipkit';

const client = await Client.connect({
  host: 'kms.example.com',
  caFile: 'ca.pem',
  certificateFile: 'client.pem',
  keyFile: 'client.key',
  profile: Profile.find('Cosmian KMS', '5.30.0'),
});
```

</div>

## Detecting a server's profile automatically

When connecting to an unknown KMS, `detect_profile()` sends a read-only *Query* request and inspects the server's *Vendor Identification* and *Server Information* to suggest a matching built-in or loaded profile. It never applies the profile automatically — your application decides whether to adopt it:

```rust
let detected = client.detect_profile()?;
if let Some(profile) = detected.profile() {
    println!("Suggested profile: {} {}", profile.product_name(), profile.version());
}
```

## Loading a custom profile from YAML

If you run a KMIP server without a built-in profile, you can load a YAML profile file at runtime (in Rust, enable the `profile-files` feature; all other bindings include it by default):

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-profile.schema.json
format: 1
product: Acme KMS
version: "2.4"
settings:
  mask_names: number
  unreadable_attributes: skip
```

Load it via `Profile::from_file("acme.yaml")` (or `--profile-file acme.yaml` in the CLI).

## Discovering settings for a new server: `kmipkit-probe`

Don't guess which compatibility flags an unfamiliar KMS needs. **`kmipkit-probe`** automatically tests a live KMIP server across transports, encodings, tag/mask formats, and response quirks, cleans up the temporary test keys it creates, and writes a ready-to-use `profile.yaml` plus a Markdown report.

### Install & run

Download `kmipkit-probe` from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) or install with Cargo (`cargo install --locked kmipkit-probe`):

```bash
kmipkit-probe \
  --host kms.example.com \
  --ca ca.pem \
  --cert client.pem \
  --key client.key \
  --out ./probe-output
```

You can also invoke the probe directly via the `kmipkit` CLI (`kmipkit profile probe`) or programmatically from any of the eight languages.

> [!NOTE]
> `kmipkit-probe` creates short-lived test objects and destroys them when finished. Run it against a staging or test partition rather than a production HSM slot.

## Overriding individual settings

You can override individual compatibility settings on a connection, a single call, or a batch without creating a full profile:

```rust
use kmipkit::client::MaskNames;

let got = client.get(&id).mask_names(MaskNames::Number).send()?;
```
