# 0057. Secrets in a program's configuration: named in it, read at the start, never by default without them

**Status:** Accepted · 2026-12-22. Adds to
[0044](0044-the-command-line.md) (a command that runs a program) and
[0045](0045-integrations-with-frameworks.md) (its point 4, nothing connects at
the start unless asked, stands: naming a secret is asking)

> **Changed on 2026-12-27.** Every language does the same: C, C++ and Rust have the
> function to copy too, in their pages of keys, as Python, Go and Node.js. `kmipkit run`
> stays, for a program one does not want to change. And `verifications/` does check
> secrets, since [0082](0082-the-verification-in-suites.md): the suite `data:secrets`.

> **Added on 2026-12-28, for 1.6.0.** In Spring, a value with `#{` is given to the Binder
> alone (`@ConfigurationProperties`, the settings of Spring Boot): it is how an expression of
> Spring starts, a secret is never one, and no way to escape it suits both the Binder and an
> `@Value`. As in point 7, only the stack tells who asks; when it does not say that it is the
> Binder, the value is refused, and there is no setting for it.
>
> Going through the objects that a server gives for a name has a limit, that of a request
> (`exchange-timeout`), and counts then as a KMS that does not answer.

## Context

A program has passwords and tokens that are not keys, and they end up in its
configuration. The KMS can keep them as KMIP objects, but each program had to
write the code that reads them, early enough for whatever uses them, and with the
cases that matter: two objects with the name, a revoked one, a KMS that is down.

What there was: the starter and `KmipKit.AspNetCore` read their own settings and
no secret; `kmipkit key export` writes one to a file; *Get* in every language; and
in this same release, the operator and the CSI provider for Kubernetes and a
Terraform provider that registers secrets.

## Decision

1. **One way to name a secret**: `name=NAME`, or a Unique Identifier alone. It is
   how the Terraform provider imports an object, and says the same as the `name`
   and `uniqueIdentifier` of Kubernetes.
2. **By platform**, where it has a place for it:

   | | | Why |
   |---|---|---|
   | Spring Boot | `${kmip@...}`, in the starter | A placeholder works in any setting, and is resolved before the first bean |
   | .NET | A configuration provider, in `KmipKit.AspNetCore` | It is what `IConfiguration` has for this |
   | Python, Go | An example to copy | There is no standard place: a function of twenty lines gives the text to pydantic-settings, Django, Viper or a plain structure alike |
   | C, C++, Rust | `kmipkit run` | They have no configuration of their own, and read the environment or a file |
   | Any program | `kmipkit run -- PROGRAM` | One function over what the command line had, and no new option |

3. **It fails by default.** A secret that cannot be read stops the start with the
   setting, the name and the reason. Optional is a word one writes:
   `kmip-optional@` in Spring, `optional: true` in .NET. A default alone
   (`${kmip@name=x:default}`) is not enough: with the KMS down, the program would
   start with it. Optional covers a KMS that does not answer and an object that is
   not there, no other error. `kmipkit run` has no optional.
4. **No polling, and no setting for it.** The KMS is asked at the start, and when
   the program is told to read again with what its platform has: Spring Cloud's
   refresh, .NET's `Reload()`. All the values change or none does, and a failure is
   an error for who asked. A program that wants a timer calls that from its own.
5. **What is accepted**: a Secret Data, an Opaque Object, an X.509 certificate (as
   PEM, since a setting is text). Not a key. Strict UTF-8, nothing trimmed, not
   empty.
6. **Revoked is refused, also by identifier.** Kubernetes gives a revoked object to
   who names its identifier, since it hands bytes on as they are. Here a program
   is about to use the value, and revoking a password must stop the next start.
7. **It is hidden from what prints the configuration.** In Spring, a
   `SanitizingFunction` that knows the values, so also under `show-values: always`.
   In .NET, `GetDebugView` asks a provider for a value as any reader does. The
   provider looks at the call stack to tell it apart, only for its own keys. Not
   listing the keys instead would leave a section that has only secrets unbound,
   and would show them all the same when another source has the key.
8. **The settings of the connection cannot come from the KMS**, none of them, and
   the error says so.

## Kubernetes

The guide of Kubernetes in this release (`docs/kubernetes.md`) has the two ways of
a cluster: a Secret kept in step and a file in the pod. A program there uses those
if it cannot read the KMS itself. What this decision adds is for a program that
has a certificate for the KMS, in a cluster or not.

## What was considered and left out

- **A function of the library in every language** that gives the text of a secret.
  It would be one implementation instead of three (Java, C#, Rust), at the price of
  the C ABI, five bindings, both clients of each and their pages, for some fifty
  lines. If a fourth platform needs it, this is the time to do it.
- **`spring.config.import=kmip:`.** One more line for the user, and the settings of
  the connection of a profile (`application-prod.yml`) may not be read yet.
- **Any value of the .NET configuration that starts with `kmip@`.** Without the
  provider, the program would use the reference as the password. In a section of
  its own, the setting is missing.
- **A package for pydantic-settings or Viper**: a dependency and a release for a
  function.
- **`kmipkit run` that hides the secrets in the output of the program.** It would
  have to stay in the middle of its output and signals. It becomes the program
  instead.

## Consequences

- The starter has two more optional dependencies, `spring-boot-actuator` and
  `spring-cloud-context`: a program without them does not get them.
- A generic host that is not a web application needs the shared framework
  `Microsoft.AspNetCore.App`, as for the rest of the package.
- Each secret of Spring is a connection to the KMS at the start, since they are
  resolved one by one; .NET and the command line use one for all.
- An environment variable is seen by more than a setting in memory. The page of
  [the command line](../cli/run.md#kmipkit-run) says by whom.
- `verifications/` gets no check: the KMS sees *Locate*, *Get Attributes* and *Get*,
  whose checks are there.
