# Secrets in a program's configuration

From 1.3.0 on. A database password, an API token or a certificate lives in the
KMS. The configuration of the program has its name, and the program reads its
settings as always:

```yaml
spring:
  datasource:
    username: app
    password: ${kmip@name=database-password}
```

| The program | How | Where |
|---|---|---|
| Spring Boot | `${kmip@name=...}` in any setting | [Spring Boot](java/spring-boot.md#secrets-from-the-kms) |
| Java, without Spring Boot | A function of a few lines, to copy | [Java](java/keys.md#a-secret-for-the-programs-settings) |
| ASP.NET Core, or any .NET host | `builder.Configuration.AddKmipSecrets(...)` | [ASP.NET Core](csharp/aspnetcore.md#secrets-from-the-kms) |
| Any other program in C# | A function of a few lines, to copy | [C#](csharp/keys.md#a-secret-for-the-programs-settings) |
| Python | A function of a few lines, to copy | [Python](python/keys.md#a-secret-for-the-programs-settings) |
| Go | A function of a few lines, to copy | [Go](go/keys.md#a-secret-for-the-programs-settings) |
| Node.js | A function of a few lines, to copy | [Node.js](node/keys.md#a-secret-for-the-programs-settings) |
| Rust | A function of a few lines, to copy | [Rust](rust/keys.md#a-secret-for-the-programs-settings) |
| C | A function of a few lines, to copy | [C](c/keys.md#a-secret-for-the-programs-settings) |
| C++ | A function of a few lines, to copy | [C++](cpp/keys.md#a-secret-for-the-programs-settings) |
| Any program, without code | `kmipkit run -- PROGRAM`, which gives it in an environment variable | [The command line](cli/run.md#kmipkit-run) |
| In Kubernetes | The operator or the CSI provider of KMIPKit give it as a Secret or as a file | [decision 0057](decisions/0057-secrets-in-configuration.md#kubernetes) |

Why it is so: [decision 0057](decisions/0057-secrets-in-configuration.md).

## How a secret is named

| | |
|---|---|
| `name=database-password` | The one object with that *Name*. It may be another object tomorrow: that is how a secret is [changed](#a-new-value) |
| `7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11` | The object with that *Unique Identifier*, always the same |

If two objects have the name, neither is taken: nothing says which one is right.

A server may give more objects than those with the name, and each is asked about. From
1.6.0 on, Spring Boot and ASP.NET Core go through them for as long as a request may take
(`kmipkit.exchange-timeout`, `KmipKit:ExchangeTimeout`: 120 seconds by default). After that it
is as if the KMS did not answer.

From 1.6.0 on it is an error too if the KMS may have more objects with the name than it gives: it
says so (*Located Items*), or it does not, and gives the same ones again when it is asked for the next
(*Offset Items*). Name the secret by its identifier then.

## What it may be

| Object | The setting gets |
|---|---|
| *Secret Data*, *Opaque Object* | Its bytes as text, in UTF-8. Bytes that are not UTF-8 are refused |
| *Certificate*, X.509 | The certificate in PEM |

- **Nothing is trimmed.** A password registered from a file with a line break at
  the end has that line break. An empty value is refused.
- **A revoked object is refused** (*Deactivated*, *Compromised*), and so is a
  destroyed one, by name and by identifier. One that is not active yet
  (*Pre-Active*) is accepted: it is how a server leaves what is registered, and
  KMIP limits what a key does in that state, not reading a secret. If the KMS writes
  the *State* in a way that cannot be read, or the *Name* of an object that is looked
  for by name, the object is refused too.
- **It is text, whatever it says.** Spring Boot has a case of its own, a text with `#{`:
  [what it does](java/spring-boot.md#secrets-from-the-kms).
- **Keys are refused.** A key is not text, and has no need to leave the KMS: the
  [library](../README.md) uses it there.

## When it cannot be read

**The program does not start**, and the error has the setting, the name of the
secret and why. That is so if the KMS does not answer, has no such object, or
has one of those that are refused above. A program that started without its
password would fail later and further from the cause.

A secret the program can do without is said to be optional, in the words of each
platform. Then the setting is missing, or has its default, when the KMS does not
answer or has no such object. The rest stays an error: a wrong certificate of the
connection, two objects with the name, a revoked one, one that is not text.

The two frameworks do not ask in the same way:

| | Spring Boot | ASP.NET Core |
|---|---|---|
| When the KMS is asked | For each secret, when its setting is first read | For all of them, when the configuration is built |
| What is optional | Each secret by itself, with its default in the setting | All those of a call of `AddKmipSecrets`; call it twice for two groups |

## A new value

KMIP lets nobody change the value of an object. A new password is a new object,
and the name moves to it:

1. register the new value, without the name yet;
2. take the name from the old object (*Delete Attribute*) and give it to the new
   one (*Add Attribute*). A program that starts between the two finds none and
   does not start; one that runs keeps the value it has;
3. have the programs read it again:

| | |
|---|---|
| Any | Restart it |
| Spring Boot with Spring Cloud | `/actuator/refresh`, as for any setting |
| .NET | `Reload()` of the configuration, and read it through `IOptionsMonitor` |

4. revoke the old one, and destroy it.

**Nothing asks the KMS by itself**: it is asked when the program starts and when
it is told to read again. If that second time fails, there is an error and every
value stays as it was; if the KMS does not answer and all are optional, they stay
as they were without an error.

**What already took the value keeps it.** The connections a pool has open go on,
and a pool or a client made at the start with the old password opens the next
one with it. Restart the program, or make them again. Where the database allows
it, let both passwords work for a while.

## Where the value is, and where it is not

It is in the memory of the program, as text that cannot be erased, and so in a
dump of that memory. It is where the program puts it.

KMIPKit writes it in no log and no error, and hides it where the frameworks show
the configuration: `/actuator/env` and `/actuator/configprops`, also with
`show-values: always`, and `GetDebugView()`
([not known with NativeAOT](csharp/aspnetcore.md#secrets-from-the-kms)). Two things are
out of its reach:

- a secret given to a setting that is not text, such as a port: the error of the
  framework may quote the value it could not convert;
- what the program itself writes with its settings.

## The first secret

The certificate and key that open the KMS cannot come from the KMS, and nor can
any other setting of the connection: it is an error that says so. Give them as
files only the program's user can read, from what your platform has for it: a
systemd credential, a volume of the orchestrator, a certificate the machine
renews by itself. What is gained is that there is one such secret instead of
many, it can be revoked in one place, and the logs of the KMS, where it keeps
them, say who read what.

In the KMS, let that client read its own secrets and nothing else.
