# Connecting

Part of the [C guide](../c-abi.md). Everything about a connection is said
in one structure, `kmip_options`, before connecting. This page is the
settings a program meets first; [every option](options.md) lists them all
with their defaults, and [connections.md](../connections.md) says what the
library does when a connection is lost.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#connect -->
```c
kmip_options options = KMIP_OPTIONS_INIT;
options.host = "localhost";
options.port = where;                    /* 0 is 5696, the port of KMIP */
options.ca_file = ca;                    /* who signed the server's certificate */
options.certificate_file = certificate;  /* who this client is... */
options.key_file = key;                  /* ...and the key that proves it */

kmip_client *client = NULL;
kmip_error *error = NULL;
kmip_status status = kmip_connect(&options, &client, &error);
if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    if (kmip_error_hint(error) != NULL) {
        fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
    }
    kmip_error_free(error);
}
```

`kmip_connect` opens the connection, does the TLS handshake and, unless
the options name one KMIP version, agrees with the server on a version
both speak: the first of the server's list, which is usually the newest.
`client` receives the connection, to close with `kmip_client_free`. The whole program is
[`connect.c`](../../crates/kmipkit-ffi/examples/connect.c).

Only `host` is required. The library reads no configuration
file, and no environment variable but the two of
[its logs](diagnostics.md#the-librarys-logs): what is not in the options
is the default. OpenSSL reads `SSL_CERT_FILE` and `SSL_CERT_DIR` to find the
system's authorities, which it trusts when there is no `ca_file`, and
[`kmip_probe_command`](probe.md#the-command) reads its `KMIPKIT_PROBE_*`.

## The server's certificate

| Field | Default | Meaning |
|---|---|---|
| `ca_file` | The system's authorities | A PEM file with the authorities that may have signed the server's certificate. |
| `ca_files` | None | A list of more such files: the authorities of all of them are trusted. |
| `ca_pem` | | The same, in memory: a `kmip_bytes` with the PEM text. |
| `server_name` | `host` | The name the server's certificate must have, when it is not the host: connecting by IP address, or through a tunnel. |
| `insecure_skip_verification` | `false` | Do not verify the server's certificate at all. For a test with throwaway certificates, and nothing else. |
| `require_subject_alt_name` | `false` | Look for the name of the server only in the *Subject Alternative Name* of its certificate ([decision 0090](../decisions/0090-the-name-of-the-server.md)). Without it, a certificate with no host name there is taken by its *Common Name*. From 1.6.0 on. |

A KMIP server almost always has a certificate from a private authority,
so `ca_file` is almost always needed.

## Client certificates: mutual TLS

Most KMIP servers identify the client by its certificate. It is given in
one of three ways:

| Fields | Form |
|---|---|
| `certificate_file` and `key_file` | Two PEM files: the certificate (with its chain) and its private key. |
| `certificate_pem` and `key_pem` | The same two, in memory. |
| `pkcs12` and `pkcs12_password` | A PKCS #12 archive in memory, and its password. |

```c
static void identity_from_archive(kmip_options *options, const uint8_t *archive, size_t len)
{
    options->pkcs12.data = archive; /* the bytes of client.p12, read by the program */
    options->pkcs12.len = len;
    options->pkcs12_password = "the password of the archive";
}
```

The two fields of a pair go together: one without the other is
`KMIP_STATUS_INVALID_ARGUMENT`. A PEM key that is encrypted needs its
passphrase in `key_passphrase`:

```c
static void encrypted_key(kmip_options *options, const char *passphrase)
{
    options->certificate_file = "client.pem";
    options->key_file = "client-encrypted.key"; /* BEGIN ENCRYPTED PRIVATE KEY */
    options->key_passphrase = passphrase;     /* from where the program keeps secrets */
}
```

Without it, connecting fails at once with `KMIP_STATUS_CONFIGURATION`
and a hint that names the field; nothing asks for the passphrase on the
terminal ([troubleshooting](troubleshooting.md#the-certificate-or-key-files-cannot-be-read)).
A key that is not encrypted ignores it.

### When the files are read

A client reads the files of the authorities and of its certificate and key
once, when it opens its first connection, and makes OpenSSL's context from
them; the connections it opens after (again after one is lost, one for
each request, the others of a pool) use that context, without reading the
files or the system's authorities again
([performance](../performance.md#connections)). A certificate renewed on
disk is used by the clients and pools connected after.
With [`crl_file`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

| Field | Default | Meaning |
|---|---|---|
| `minimum_tls_version` | TLS 1.2 | `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. KMIP allows nothing older, so nothing older is offered. |
| `maximum_tls_version` | the newest | The newest TLS offered: `KMIP_TLS_1_2` to see whether a server accepts TLS 1.2. Older than `minimum_tls_version` is `KMIP_STATUS_CONFIGURATION`. |
| `cipher_list` | OpenSSL's | The cipher suites of TLS 1.2, in OpenSSL's syntax. |
| `cipher_suites` | OpenSSL's | The cipher suites of TLS 1.3, in OpenSSL's syntax. |

```c
options.minimum_tls_version = KMIP_TLS_1_3;
options.cipher_suites = "TLS_AES_256_GCM_SHA384";
```

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe
even if a quantum computer can later break the curve. The library offers
the groups OpenSSL offers by default (with OpenSSL 3.5 or later, that
includes `X25519MLKEM768`). Telling it which groups to offer, and checking
which one was agreed on, is a setting:

| Field or function | Default | Meaning |
|---|---|---|
| `groups` | OpenSSL's | The groups to offer, in OpenSSL's syntax. |
| `kmip_client_copy_tls_detail(client, detail)` | | What was agreed on, as text to free with `kmip_string_free`: `KMIP_TLS_DETAIL_VERSION` (`"TLSv1.3"`), `KMIP_TLS_DETAIL_CIPHER_SUITE` (`"TLS_AES_256_GCM_SHA384"`) or `KMIP_TLS_DETAIL_GROUP` (`"X25519MLKEM768"`). Null when no connection is open, or there is no group. With `KMIP_CONNECTION_PER_REQUEST`, that of the last connection closed after its request. |
| `kmip_client_copy_tls_details(client, &version, &cipher_suite, &group)` | | The three at once, all of one connection: asked for one by one, a transport of the program that connects again meanwhile may answer of two. `false` when no connection is open or the transport is not TLS. A place that is null is not written. From 1.6.0 on. |
| `kmip_async_pool_copy_tls_details(pool, &version, &cipher_suite, &group)` | | The three of an asynchronous pool at once, all of the connection used last: `false` when the transport is not TLS. A place that is null is not written. It answers from the moment the pool is made, also while all its connections are in use. From 1.4.0 on. |

```c
options.groups = "X25519MLKEM768:x25519";  /* hybrid first, x25519 if not */
char *group = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_GROUP);
if (group != NULL) {                       /* "X25519MLKEM768" */
    kmip_string_free(group);
}
```

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or
  OpenSSL's aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have is an
  error of the kind `KMIP_STATUS_CONFIGURATION` when connecting. With only
  hybrid groups, a server that has none of them refuses TLS 1.3; but TLS
  1.2, allowed by default, can still agree on a key exchange without any
  group (RSA, finite-field Diffie-Hellman), which is not post-quantum. To
  require a hybrid group, set the minimum to TLS 1.3 as well
  (`minimum_tls_version = KMIP_TLS_1_3`), and check the group agreed on
  (`kmip_client_copy_tls_detail`).
- **The group agreed on** is read from the connection, with the version and
  the cipher suite. It has the same names, and a group with none is its
  number (`0x11ee`). There is no group when TLS 1.2 used RSA key transport
  or finite-field Diffie-Hellman. Over HTTPS, the details are those of the
  last connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

### Signature algorithms

`signature_algorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```c
options.signature_algorithms = "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256";
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `KMIP_STATUS_CONFIGURATION` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crl_file` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```c
options.crl_file = "ca.crl";
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`KMIP_STATUS_TLS`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `insecure_skip_verification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`crl_pem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `crl_file`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `disable_tls_session_reuse` makes a whole handshake for every connection:

```c
options.disable_tls_session_reuse = true;
```

From 1.6.0 on.

### Check the settings before connecting

`kmip_options_check_tls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```c
kmip_error *error = NULL;
if (kmip_options_check_tls(&options, &error) != KMIP_STATUS_OK) {
    const kmip_error_values *values = kmip_error_get_values(error);
    /* key_file: KMIPKit: a setting cannot be used: cannot read the file ... */
    fprintf(stderr, "%s: %s\n", values != NULL && values->setting != NULL ? values->setting : "",
            kmip_error_message(error));
    kmip_error_free(error);
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

KMIP travels in two ways, each usually on its own port of the server:
straight over TLS (the default) or as HTTPS `POST` requests. The port is 5696 if it
is not said, for both; Eviden KMS (formerly Cosmian KMS) has HTTPS on 9998.
And in three encodings: TTLV (the default, which every KMIP server has),
JSON or XML.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#https -->
```c
kmip_options options = KMIP_OPTIONS_INIT;
options.host = "localhost";
options.port = https_port;              /* the server's port for HTTPS */
options.ca_file = ca;
options.certificate_file = certificate;
options.key_file = key;
options.https = true;                   /* each message in an HTTPS POST request */
options.https_path = "/kmip";           /* the default; say it if the server has another */
options.encoding = KMIP_ENCODING_JSON;  /* or KMIP_ENCODING_XML; TTLV if not said */
```

Nothing else in the program changes: the operations and their structures
are the same whatever carries them.

## A server's profile

The library writes what KMIP says unless told otherwise. What a known
server needs beyond that is its **profile**: the settings that one product
at one version needs, each with its reason
([profiles.md](../profiles.md#profiles)). It is chosen per connection, by
the product and its version (`profile_product` and `profile_version` of
`kmip_options`); a field of the options comes before it, and a field of
`kmip_call` before both ([every setting](options.md#server-compatibility)).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

A program that talks to several servers makes one client for each, each
with its server's profile, and the same calls go to all of them: it never
asks which server it is talking to. `profiles.c` does it with two servers,
one as KMIP says and one with the profile of Eviden KMS 5.30.0, and one
request with a setting of its own:

<!-- c-example: crates/kmipkit-ffi/examples/profiles.c -->
```c
/*
 * Talk to two servers that need different things, with the same code.
 *
 * Each server gets its own kmip_options; one of them a server profile, the
 * settings the library keeps for a product at a version (masks written as
 * numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0).
 * The code that uses them never asks which server it talks to. One request
 * then says something of its own, before what its connection says. Each
 * server is also asked which product it is, and which profile there is for
 * it: only a suggestion, which the program prints.
 *
 *   KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
 *       ./profiles
 *
 * The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
 * that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
 * (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
 * JSON), with the profile KMIP_PROFILE names: the product and its version
 * (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
 * first (docs/profiles/format.md), which KMIP_PROFILE can then name.
 */

#include "common.h"

/*
 * The profile KMIP_PROFILE names. A profile the library does not have, or
 * a version it was not prepared for, is an error here, before anything is
 * sent: its message names the versions the library knows. The profile
 * lives as long as the program.
 */
static kmip_status find_profile(const kmip_profile **profile, kmip_error **error)
{
    /* A profile the library does not have, from a file. */
    const char *file = common_variable("KMIP_PROFILE_FILE");
    if (file != NULL) {
        kmip_status status = kmip_profile_load_file(file, NULL, NULL, error);
        if (status != KMIP_STATUS_OK) {
            return status;
        }
    }
    const char *named = common_variable("KMIP_PROFILE");
    char product[128];
    snprintf(product, sizeof product, "%s", named != NULL ? named : "Cosmian KMS 5.30.0");
    /* The version is the last word. */
    char *space = strrchr(product, ' ');
    const char *version = "";
    if (space != NULL) {
        *space = '\0';
        version = space + 1;
    }
    return kmip_profile_find(product, version, profile, error);
}

/* The same work, whatever the server: create a key, read it back, destroy it. */
static kmip_status use(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "profiles");
    kmip_id key = {0};
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        &key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /*
     * One request may say more than its connection: this one keeps apart
     * the attributes of the answer it cannot read, instead of failing
     * (KMIP_UNREADABLE_ATTRIBUTES_KEEP), whatever the server's profile says.
     */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = key;
    get.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
    kmip_call call = KMIP_CALL_INIT;
    call.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_buffer bytes = KMIP_BUFFER_INIT;
        status = kmip_object_key_bytes(got.object, kmip_client_version(client), &bytes, error);
        if (status == KMIP_STATUS_OK) {
            printf("  created a key of %zu bits and read it back\n", 8 * bytes.len);
        }
        kmip_buffer_free(&bytes);
        kmip_response_free(&got);
    }
    common_retire(client, key);
    common_free_id(key);
    return status;
}

int main(void)
{
    kmip_error *error = NULL;
    const kmip_profile *profile = NULL;
    kmip_status status = find_profile(&profile, &error);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }

    /* Each server, by what the program calls it, with its options. */
    kmip_options standard = common_standard_options();
    kmip_options profiled = common_standard_options();
    profiled.profile_product = kmip_profile_product(profile);
    profiled.profile_version = kmip_profile_version(profile);
    const char *port = common_variable("KMIP_PROFILE_PORT");
    if (port != NULL) {
        char *end = NULL;
        unsigned long number = strtoul(port, &end, 10);
        if (*end != '\0' || number == 0 || number > 65535) {
            fprintf(stderr, "KMIP_PROFILE_PORT is not a port number: %s\n", port);
            return EXIT_FAILURE;
        }
        profiled.port = (uint16_t)number;
    }
    if (common_variable("KMIP_PROFILE_HTTPS") != NULL) {
        profiled.https = true;
        profiled.encoding = KMIP_ENCODING_JSON;
    }
    char profiled_name[160];
    snprintf(profiled_name, sizeof profiled_name, "%s %s", kmip_profile_product(profile),
             kmip_profile_version(profile));
    struct {
        const char *name;
        const kmip_options *options;
    } servers[] = {{"the standard", &standard}, {profiled_name, &profiled}};

    for (size_t i = 0; i < sizeof servers / sizeof servers[0]; i++) {
        printf("%s:\n", servers[i].name);
        kmip_client *client = NULL;
        status = kmip_connect(servers[i].options, &client, &error);
        /* What the server says it is, and its profile: the program decides
         * whether to use it. */
        kmip_detected *detected = NULL;
        if (status == KMIP_STATUS_OK) {
            status = kmip_profile_detect(client, &detected, &error);
        }
        if (status == KMIP_STATUS_OK) {
            printf("  %s\n", kmip_detected_text(detected));
            kmip_detected_free(detected);
            status = use(client, &error);
        }
        kmip_client_free(client);
        if (status != KMIP_STATUS_OK) {
            return common_report(status, error);
        }
    }
    return EXIT_SUCCESS;
}
```

Against the test server of the repository, its HTTPS port as the second
server (`KMIP_PROFILE_PORT=<HTTPS port> KMIP_PROFILE_HTTPS=1`), it prints:

<!-- c-output: profiles -->
```text
the standard:
  the server does not say which product it is
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  the server does not say which product it is
  created a key of 256 bits and read it back
```

That is what the test server says (`kmipkit-test-server`), which does not
say which product it is. Eviden KMS 5.30.0 says it, and the line is
`the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0`
([detecting the profile of a server](../profiles.md#detecting-the-profile-of-a-server)).

`kmip_profile_find` knows only the versions the profile was prepared for:
any other is `KMIP_STATUS_INVALID_ARGUMENT`, whose message names the ones
it knows, for the program to choose one explicitly. The profiles the
library has, what each sets and why, are
[listed in options](options.md#the-profiles-the-library-has-kmip_profile).

## User names, passwords and other credentials

```c
options.username = "alice";
options.password = "the password";
```

sends a KMIP *Credential* of type *Username and Password* with every
request, besides or instead of the client certificate. `password` needs
`username`.

Any other credential (device, attestation, one-time password, hashed
password, ticket and, in KMIP 3.0, password and certificate) is a
*Credential* structure built as an item
([items](messages.md#items-any-structure-of-kmip)) and given in
`credentials`, as many as needed (from 1.4.0 on). Every connection made with the options
sends them: each one of a pool, synchronous or asynchronous, and those
opened again after a failure.

```c
kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
bool built = kmip_item_add(value, kmip_item_text(KMIP_TAG_DEVICE_SERIAL_NUMBER, "SN-0042"));
built &= kmip_item_add(value, kmip_item_text(KMIP_TAG_PASSWORD, "the device's password"));

kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
built &= kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                         KMIP_CREDENTIAL_TYPE_DEVICE));
built &= kmip_item_add(credential, value);

const kmip_item *credentials[] = {credential};
options.credentials.items = credentials;
options.credentials.count = 1;
if (built) {
    kmip_status status = kmip_connect(&options, &client, &error);
    /* Sent with every request. The question about the versions while
     * connecting (Discover Versions) carries no credentials. */
}
kmip_item_free(credential); /* the client has its own copy */
```

A credential the program gets later, such as the ticket of a *Login*, is
added to the client with `kmip_client_add_credential`, or to an asynchronous
pool with `kmip_async_pool_add_credential`. On a client taken from a pool it
lasts until the client is given back.

`kmip_client_remove_credential` stops sending it: it removes every
credential equal to the item given, added this way or given in the
options, and says whether there was one. A program does this with the
ticket of a *Login* after its *Logout*, or with a credential that changed.

## The KMIP version

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#version -->
```c
/* One number: the major in the high byte, the minor in the low. */
uint32_t version = kmip_client_version(client);
printf("speaking KMIP %s\n", kmip_version_name(version)); /* "2.1": not freed */
if (version >= KMIP_VERSION_2_1) {
    /* What only exists since 2.1 (Ping, for one) can be used. */
}
```

<!-- c-output: guide#version -->
```text
speaking KMIP 2.1
```

A version is one number, `KMIP_VERSION_2_0`, `KMIP_VERSION_2_1` or
`KMIP_VERSION_3_0`, so versions compare with `<` and `>=`;
`kmip_version_name` gives it as text, `"2.1"`: a string owned by the
library, which the program must not free.
`kmip_async_pool_version` is the same for an asynchronous pool.

By default the client accepts the three and speaks the one the server
prefers. `versions` narrows that, and `version` speaks one without asking the
server:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#versions -->
```c
/* Only these, the one of them the server prefers: KMIP 3.0 is still a draft. */
static const uint32_t versions[] = {KMIP_VERSION_2_1, KMIP_VERSION_2_0};
options.versions.items = versions;
options.versions.count = 2;
```

With the two blocks above, against a test server that speaks 3.0 and 2.1
over HTTPS, the program prints the version before and after narrowing:

<!-- c-output: guide#https -->
```text
speaking KMIP 3.0
speaking KMIP 2.1
```

| `versions` | What happens |
|---|---|
| Not set | The client asks the server (*Discover Versions*) and speaks the first version of the server's answer that is 3.0, 2.1 or 2.0: the one the server prefers, usually the newest. |
| Several | The same, among those. |
| One | That one, without asking: for a server that does not answer *Discover Versions*. |

If the server has none of them, `kmip_connect` fails with
`KMIP_STATUS_NO_COMMON_VERSION`. A request that uses something the agreed
version does not have is refused before it is sent
([errors](errors.md#the-request-is-not-of-the-connections-version)). How a
version is agreed, and what differs between them, is in
[versioning.md](../versioning.md).

## What the server supports

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#discover -->
```c
kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
if (kmip_discover_versions(client, &request, &response, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < response.protocol_versions.count; i++) {
        /* A Protocol Version is an item, read as one number: 2.1 is 0x0201. */
        uint32_t version = 0;
        if (kmip_item_get_protocol_version(response.protocol_versions.items[i], &version)) {
            printf("the server speaks KMIP %s\n", kmip_version_name(version));
        }
    }
}
kmip_response_free(&response);
```

<!-- c-output: guide#discover -->
```text
the server speaks KMIP 2.1
```

*Query* says which operations and object types the server has:

```c
static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
                                     KMIP_QUERY_FUNCTION_QUERY_OBJECTS};
kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
request.query_functions.items = functions;
request.query_functions.count = 2;

kmip_query_response response = KMIP_QUERY_RESPONSE_INIT;
if (kmip_query(client, &request, &response, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < response.operations.count; i++) {
        const char *name = kmip_value_name(KMIP_TAG_OPERATION, response.operations.items[i]);
        printf("%s\n", name != NULL ? name : "an operation of the vendor");
    }
}
kmip_response_free(&response);
```

[`connect.c`](../../crates/kmipkit-ffi/examples/connect.c) prints both.

## Timeouts, retries and reconnection

| Field | Default | Meaning |
|---|---|---|
| `timeout_ms` | 30 seconds | The wait for each read and each write. Negative: forever. |
| `connect_timeout_ms` | As `timeout_ms` | The wait for the connection to open. |
| `exchange_timeout_ms` | 0: 120 seconds (negative: no bound beyond `timeout_ms`) | The wait for a whole exchange: writing a request and reading all of its response. Opening the connection is not part of it. |
| `pool_wait_ms` | 0: until 30 seconds pass without any coming back (negative: for as long as it takes) | How long `kmip_pool_get` waits for a free connection ([pools](pools.md)). |
| `retry` | Once, for the operations that only read | When a request is sent again after the connection failed: a `kmip_retry`. |
| `connect_retry` | Null: one attempt | How `kmip_connect` tries again to open the first connection: a `kmip_retry`. For a server that is starting or restarting, which may accept the TCP connection before its TLS is ready. |
| `connection` | `KMIP_CONNECTION_PERSISTENT` | Or `KMIP_CONNECTION_PER_REQUEST`: a connection opened and closed for each request. |

```c
static const uint32_t also[] = {KMIP_OPERATION_ENCRYPT};
kmip_retry retry = KMIP_RETRY_INIT;
retry.attempts = 4;
retry.delay_ms = 100;
retry.max_delay_ms = 2000;
retry.also.items = also; /* repeating Encrypt is harmless for this program */
retry.also.count = 1;

options.timeout_ms = 10000;
options.connect_timeout_ms = 2000;
options.retry = &retry;
```

A lost connection is opened again by the next request, without the
program doing anything. `retry` covers those requests, not `kmip_connect`
itself: by default a failure to connect is its error at once. A program
that may start before its server, or connect while it restarts, says how
long to keep trying:

```c
kmip_retry patience = KMIP_RETRY_INIT;
patience.attempts = 5;
patience.delay_ms = 500; /* then 1, 2, 4 and 8 seconds */
options.connect_retry = &patience;
```

Each attempt is a `KMIP_EVENT_RETRYING` of the trace. A handshake refused
for a certificate fails the same way every time, so a long
`connect_retry` only delays that error. What is sent again and what is not, and why, is in
[connections.md](../connections.md#what-is-sent-again-and-what-is-not);
[every option](options.md#retries-kmip_retry) has the fields of
`kmip_retry`.

## Closing

`kmip_client_free` closes the connection. There is nothing else to shut
down: the library has nothing to initialise before the
first call and nothing to clean up after the last.

A client is for one thread at a time. For several threads, see
[pools](pools.md).

## Changing a connected client

| Function | What it changes |
|---|---|
| `kmip_client_add_credential` | Adds a credential sent with every request from now on. |
| `kmip_client_remove_credential` | Stops sending a credential: every one equal to the item given is removed, and `removed` says whether there was one. |
| `kmip_client_add_vendor` | Tells the client one more product the server is, and from then on uses its names in JSON and XML ([vendors](vendors.md)). |
| `kmip_client_set_unreadable_attributes` | What is done with attributes the library cannot read: `KMIP_UNREADABLE_ATTRIBUTES_FAIL` or `KMIP_UNREADABLE_ATTRIBUTES_KEEP`. |
| `kmip_client_set_settings` | Every setting of how messages are written and read, as one `kmip_settings` ([options](options.md#later-on-a-connected-client-kmip_settings)): a field that is 0 stays as it was. `kmip_client_settings` reads them back. |
| `kmip_client_set_trace` | Sets, or with a null function removes, the function told what the client does ([diagnostics](diagnostics.md#tracing-every-exchange)). |
| `kmip_client_set_request_hook` | Sets, or with a null function removes, the function asked about every request before it leaves ([checking requests](request-hook.md)). |

Each applies to the requests that start after it returns. Like every
function that takes a client, none is called while another thread uses
that client. On a client lent by a pool they last until the client goes
back to the pool, which lends it again with its own options. A `kmip_pool`
has nothing to change once made: its threads share its options, and a
request that needs other settings says so in its `kmip_call`. An
asynchronous pool has the same functions, `kmip_async_pool_add_credential`
and the others, which any thread may call
([changing the pool](pools.md#changing-the-pool)).

## Custom transports

`kmip_client_over` makes a client that carries its messages through a
function of yours instead of a TLS connection: a tunnel, a device, a test
double. The function receives one request message and leaves the response
message, both in TTLV unless `encoding` says otherwise.

```c
struct tunnel {
    int descriptor;
    uint8_t response[65536]; /* one for each client: two threads may be in `exchange` */
};

/* Sends `len` bytes and reads one whole response; written by the program. */
int tunnel_exchange(struct tunnel *tunnel, const uint8_t *request, size_t len,
                    uint8_t *response, size_t *response_len);

static void exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct tunnel *tunnel = user;
    size_t response_len = sizeof tunnel->response;
    if (tunnel_exchange(tunnel, request, len, tunnel->response, &response_len) == 0) {
        kmip_reply_set(reply, tunnel->response, response_len); /* copied before this returns */
    } else {
        kmip_reply_fail(reply, "the tunnel is down");  /* becomes KMIP_STATUS_CONNECTION */
    }
}

static void close_tunnel(void *user)
{
    struct tunnel *tunnel = user;
    /* It held keys. `volatile`: the compiler cannot leave the zeros out. */
    volatile uint8_t *held = tunnel->response;
    for (size_t i = 0; i < sizeof tunnel->response; i++) {
        held[i] = 0;
    }
    free(tunnel);
}

static kmip_status connect_over(struct tunnel *tunnel, kmip_client **client, kmip_error **error)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = tunnel;
    transport.exchange = exchange;
    transport.close = close_tunnel;
    /* A version, or 0 to ask the server which. */
    return kmip_client_over(&transport, KMIP_VERSION_2_1, client, error);
}
```

An answer that does not fit in `response` has to fail (`tunnel_exchange` returns
another number), never be cut.

| | |
|---|---|
| `exchange` | Called by the thread that uses the client, once for each message. It calls `kmip_reply_set`, `kmip_reply_fail`, `kmip_reply_fail_with` or `kmip_reply_fail_unsent` before returning. |
| `close` | Called once: when the client is freed; when an exchange fails (`kmip_reply_fail`, or no reply), so that a late answer is never read as the answer to the next request; or by `kmip_client_over` itself if it fails after taking the transport (agreeing the version, for one). Not called if the structure is refused (a `size` not set, no `exchange`): the program still owns `user` then. May be null. |
| `user` | Given to all of them. It must stay valid until `close` has been called. |
| `encoding` | `KMIP_ENCODING_JSON` or `KMIP_ENCODING_XML`: `exchange` is given that text, and the reply is read as it. The library translates, with the names and settings of the client. 0: TTLV. |
| `tls_version`, `tls_cipher_suite`, `tls_group` | What TLS agreed on for the connection the program opened, for `kmip_client_copy_tls_detail`. Copied by `kmip_client_over`. May be null. |
| `tls_details` | The same, for a connection that changes: called each time `kmip_client_copy_tls_detail` asks, it says the three in the `kmip_tls_details` it is given, with `kmip_tls_details_set`. The three texts are then not looked at. From 1.5.0 on. |
| `limit_next_exchange` | Called before `exchange` for a call with `kmip_call.exchange_timeout_ms`, with the milliseconds that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `exchange`, and returns true. False, or null: such a call fails with `KMIP_STATUS_CONFIGURATION`, nothing sent. |
| `receive`, `reply` | For [`kmip_client_serve`](server-requests.md): `receive` waits for the next request of the server and gives it with `kmip_reply_set`, or nothing if the server closed the connection; `reply` sends the response to it. Either says that it failed with `kmip_reply_fail`. Null: `kmip_client_serve` fails with `KMIP_STATUS_CONFIGURATION`, nothing sent. |
| `max_message_size`, `max_depth` | The largest request `receive` may give, and its deepest nesting. A larger one ends `kmip_client_serve`. 0: 16 MiB and 64 levels. From 1.5.0 on. |
| `max_message_items` | The most items of such a request, counting each structure and each field. 0: 262,144, or one for each 64 bytes of `max_message_size` if that is more. From 1.6.0 on. |
| The `kmip_transport` structure | Started from `KMIP_TRANSPORT_INIT`, which sets its `size`. Read during `kmip_client_over`; it can be a local variable. |

A transport that finds, before it writes anything, that it cannot send (a
message too large for the tunnel, a tunnel that is not up yet) says so with
`kmip_reply_fail_unsent(reply, why)`. The call fails with
`KMIP_STATUS_CONFIGURATION`, `kmip_error_nothing_was_sent` is true, and the
transport is not closed: the next call uses it. From 1.5.0 on.

After any other failure the transport is closed. The call fails with
`KMIP_STATUS_CONNECTION`, or with the kind that
`kmip_reply_fail_with(reply, status, why)` says, from 1.6.0 on, as a connection
of the library's own does: `KMIP_STATUS_TIMEOUT` (the time of
`limit_next_exchange` was over), `KMIP_STATUS_TLS` (the handshake failed, so that
nothing was sent), `KMIP_STATUS_HTTP` or `KMIP_STATUS_INVALID_RESPONSE`.

Such a client is not a TLS connection, so the settings of `kmip_options`
do not apply to it; the transport does its own waiting. The client cannot
open the transport again and repeats nothing: once an exchange has failed
and `close` has been called, every later call fails with
`KMIP_STATUS_CONNECTION` without sending anything. Free it and make a new
client over a new transport. A reply given with `kmip_reply_set` keeps the
transport even when it cannot be read: the call fails with
`KMIP_STATUS_INVALID_RESPONSE`, and the next one uses the same transport.

From `encoding` on, the fields are of 1.4.0, but those that say 1.5.0.

A transport over a stream reads the first 8 bytes of the answer, asks `kmip_message_length`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

A transport that does not block a thread while it waits, for an
asynchronous pool, is a `kmip_async_transport`
([pools](pools.md#a-transport-of-your-own)).
