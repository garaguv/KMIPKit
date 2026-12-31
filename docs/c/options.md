# Every option and its default

Part of the [C guide](../c-abi.md). Every setting the header has, with
its default. What each setting decides, and when to change it, is said
once for every language in [configuration.md](../configuration.md); this
page says how each is written in C and links there.

Four rules hold for every structure on this page:

- It starts from its `_INIT` macro, where it has one.
- **Zero or null is the default.** A program sets only what it wants
  different.
- Times are in milliseconds. In the fields that are an `int64_t`, 0 is
  the default and a negative number means "forever", but for one:
  `KMIP_NO_WAIT` (from 1.5.0 on) is not to wait at all, in the fields whose
  row says so. The other exception is `keep_unread_answer`, a number of bytes, where a negative number keeps
  nothing ([below](#keeping-an-answer-that-cannot-be-read)).
- The library copies what it needs during the call
  ([memory](memory.md#what-you-give)). The exceptions are `trace` and
  `trace_user`, and `request_hook` and `request_hook_user`.

The library reads no file of its own, and no environment variable but
`KMIPKIT_LOG` and `KMIPKIT_LOG_FILE`, which turn
[its logs](diagnostics.md#the-librarys-logs) on. Unless they are on, it
writes nothing anywhere by itself, except the message of a panic (a
defect), on standard error ([safety](safety.md#what-a-program-can-make-the-library-do)). OpenSSL reads `SSL_CERT_FILE` and
`SSL_CERT_DIR` to find the system's authorities, and `kmip_probe_command` reads
its options in the variables [`KMIPKIT_PROBE_*`](probe.md#the-command).

## A connection: `kmip_options`

Given to `kmip_connect`, `kmip_pool_new` and `kmip_async_pool_new`. With
only the host and the certificates set, a program gets: port 5696, TTLV
straight over TLS 1.2 or later, the KMIP version the server prefers of
those both speak, a connection that stays open and is opened again when lost, a
30-second timeout, and one retry of read-only requests.

```c
static const uint32_t versions[] = {KMIP_VERSION_2_1, KMIP_VERSION_2_0};
/* An element of a static array cannot start from KMIP_VENDOR_INIT: it sets the size as it does. */
static const kmip_vendor vendors[] = {{.size = sizeof(kmip_vendor), .product = "Cosmian KMS"}};
kmip_retry retry = KMIP_RETRY_INIT;
retry.attempts = 3;
retry.delay_ms = 100;

kmip_options settings = KMIP_OPTIONS_INIT;
settings.host = "kms.example.com";
settings.port = 9998;
settings.https = true;                    /* KMIP in HTTPS POST requests */
settings.encoding = KMIP_ENCODING_JSON;
settings.versions.items = versions;
settings.versions.count = 2;
settings.timeout_ms = 5000;
settings.retry = &retry;
settings.vendors.items = vendors;
settings.vendors.count = 1;
settings.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
```

### Server address and client identity

| Field | Default | In [configuration.md](../configuration.md#server-address-and-client-identity) |
|---|---|---|
| `host` | none: required | `Client::builder(host)`: a name, an IPv4 address or an IPv6 address without brackets, never with a port (`KMIP_STATUS_CONFIGURATION` otherwise) |
| `port` | 5696 | `.port` |
| `ca_file`, `ca_files` (a list of more files), `ca_pem` (several authorities go in one PEM, one after another) | The system's authorities | `TlsConfig::ca_file`, `ca_pem` |
| `certificate_file` and `key_file` | No client certificate | `TlsConfig::identity_files` |
| `certificate_pem` and `key_pem` | | `TlsConfig::identity_pem` |
| `pkcs12` and `pkcs12_password` | | `TlsConfig::identity_pkcs12` |
| `key_passphrase` | Null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` | `TlsConfig::key_passphrase` |
| `server_name` | `host`, an IPv6 address without its zone | `TlsConfig::server_name` |
| `insecure_skip_verification` | `false`: verify | `TlsConfig::insecure_skip_verification` |
| `allow_common_name` | `false`: the name of the server is looked for only in the *Subject Alternative Name* | `TlsConfig::allow_common_name` |
| `username` and `password` | No credential | `.credential`, for a user name and password |
| `credentials` | None | `.credential`, for any other: *Credential* items, sent after that of `username`; from 1.4.0 on ([how](connecting.md#user-names-passwords-and-other-credentials)). One that is not a *Credential* is `KMIP_STATUS_INVALID_ARGUMENT` |

Guide: [connecting](connecting.md).

### Timeouts

| Field | Default | In [configuration.md](../configuration.md#timeouts) |
|---|---|---|
| `timeout_ms` | 30 seconds | `.timeout` |
| `connect_timeout_ms` | As `timeout_ms` | `.connect_timeout` |
| `exchange_timeout_ms` | 0: 120 seconds; negative: no bound beyond `timeout_ms` | `.exchange_timeout` |
| `pool_wait_ms` | 0: until 30 seconds pass without any coming back; negative: for as long as it takes; `KMIP_NO_WAIT` does not wait | `.pool_wait` |

`timeout_ms` bounds each read and each write (writing a request, each part of
reading its response), the TLS handshake as a whole and, unless
`connect_timeout_ms` is set, opening the connection; `connect_timeout_ms`
bounds only opening the TCP connection, for each address of the host. Each
is a limit on one wait, not on a whole call
([timeouts](../connections.md#timeouts)). `exchange_timeout_ms` is the one
that bounds a whole exchange: writing a request and reading all of its
response. A server that answers a few bytes at a time keeps every read
within `timeout_ms`; with it, the call fails with `KMIP_STATUS_TIMEOUT`
once it has passed, and is sent again only as `retry` says. One request
can have a limit of its own: `exchange_timeout_ms` of its `kmip_call`
([one request](#one-request-kmip_call)).

### Retries: `kmip_retry`

| Field | Default | In [configuration.md](../configuration.md#retries) |
|---|---|---|
| `retry` of `kmip_options` | Null: once, for the operations that only read | `.retry`. A pointer to a `kmip_retry`, read during the call. |
| `attempts` | 0: never. With another field given, connecting refuses the retry, `KMIP_STATUS_INVALID_ARGUMENT` | `Retry::times` |
| `delay_ms` | 0: no wait | `Retry::delay` |
| `backoff` | 0: the default, 2 | `Retry::backoff` |
| `max_delay_ms` | 0: the default, 30 seconds | `Retry::max_delay` |
| `also` | None | `Retry::also`: a list of `KMIP_OPERATION_*` |

`kmip_retry` starts from `KMIP_RETRY_INIT`, which sets its `size`; a
`size` of 0 is `KMIP_STATUS_INVALID_ARGUMENT`. A `kmip_retry` with every
other field zero means "never try again", which is not the default: the
default is a null `retry`.

`connect_retry` of `kmip_options` is a `kmip_retry` too, for connecting
rather than for requests: how many more times `kmip_connect` (and a pool,
when it opens a connection) tries to open the first connection, and the
waits, when nothing listens yet, the TLS handshake fails or the connection
is lost while the version is agreed. Its `also` means nothing. Null, the
default: one attempt, and its failure is the error of `kmip_connect`. In
[configuration.md](../configuration.md#retries):
`ClientBuilder::connect_retry`.

What is sent again and what is not:
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

### Connections

| Field | Default | In [configuration.md](../configuration.md#connections) |
|---|---|---|
| `connection` | `KMIP_CONNECTION_PERSISTENT` | `.connection`. The other is `KMIP_CONNECTION_PER_REQUEST`. |
| `https` | `false`: straight over TLS | `.https` |
| `https_path` | `/kmip` | `.https_path`. It turns `https` on by itself. |
| `encoding` | `KMIP_ENCODING_TTLV` | `.encoding`. The others are `KMIP_ENCODING_JSON` and `KMIP_ENCODING_XML`. |
| The size of a pool | No pool | The second argument of `kmip_pool_new` and `kmip_async_pool_new` ([pools](pools.md)). |

### What is accepted

| Field | Default | In [configuration.md](../configuration.md#what-is-accepted) |
|---|---|---|
| `versions` | 2.0, 2.1 and 3.0 | `.versions`: the server is asked which of them it has, also if there is one. A list of `KMIP_VERSION_*`. |
| `version` | 0: one of `versions` is agreed on | `.version`: this one is spoken, without asking the server; `versions` does nothing then. |
| `max_message_size` | 16 MiB | `.limits`: the largest response read, in bytes |
| `max_depth` | 64 levels | `.limits`: the deepest nesting read; at most 128, more is taken as 128 (the stack of the thread that reads) |
| `max_message_items` | 262,144, or one for each 64 bytes of `max_message_size` if that is more | `.limits`: the most items a response may have, counting each structure and each field. From 1.6.0 on. |
| `minimum_tls_version` | `KMIP_TLS_1_2` | `TlsConfig::minimum_version`. The other is `KMIP_TLS_1_3`. |
| `maximum_tls_version` | the newest | `TlsConfig::maximum_version` |
| `cipher_list`, `cipher_suites` | OpenSSL's | `TlsConfig::cipher_list`, `cipher_suites` |
| `groups` | OpenSSL's | `TlsConfig::groups` |
| `signature_algorithms` | OpenSSL's | `TlsConfig::signature_algorithms` |
| `crl_file`, `crl_files` (a list of more files; from 1.6.0 on) | nothing is checked | `TlsConfig::crl_file` |
| `crl_pem` | nothing is checked | `TlsConfig::crl_pem` |
| `disable_tls_session_reuse` | `false`: a later connection offers the TLS session of an earlier one | `TlsConfig::disable_session_reuse` |

### Server compatibility

The default is what KMIP says. What a known server needs is its profile,
named by product and version; a field set here comes before the profile,
and a field of `kmip_call` before both
([profiles.md](../profiles.md)):

```c
kmip_options cosmian = KMIP_OPTIONS_INIT;
cosmian.host = "kms.example.com";
cosmian.encoding = KMIP_ENCODING_JSON;
cosmian.profile_product = "Cosmian KMS";       /* what that server needs */
cosmian.profile_version = "5.30.0";
cosmian.mask_names = KMIP_MASK_NAMES_BY_NAME;  /* before the profile */
```

| Field | Default | In [configuration.md](../configuration.md#server-compatibility) |
|---|---|---|
| `profile_product` and `profile_version` | Null: no profile | `.profile`: `"Cosmian KMS"` and `"5.30.0"`. A version the profile was not prepared for is `KMIP_STATUS_INVALID_ARGUMENT`, whose message names the known ones; `kmip_profile_check` says it before connecting. |
| `enumeration_names` | `KMIP_ENUMERATION_NAMES_BY_NAME` | `.enumeration_names`. The other is `KMIP_ENUMERATION_NAMES_HEXADECIMAL`. |
| `mask_names` | `KMIP_MASK_NAMES_BY_NAME` | `.mask_names`. The other is `KMIP_MASK_NAMES_NUMBER`. |
| `tag_names` | `KMIP_TAG_NAMES_BY_NAME` | `.tag_names`. The other is `KMIP_TAG_NAMES_HEXADECIMAL`. |
| `json_numbers` | `KMIP_JSON_NUMBERS_NUMBER` | `.json_numbers`. The other is `KMIP_JSON_NUMBERS_HEXADECIMAL`. |
| `json_date_times` | `KMIP_JSON_DATE_TIMES_TEXT` | `.json_date_times`. The other is `KMIP_JSON_DATE_TIMES_HEXADECIMAL`. |
| `structure_types` | `KMIP_STRUCTURE_TYPES_OMITTED` | `.structure_types`. The other is `KMIP_STRUCTURE_TYPES_WRITTEN`. |
| `xml_namespace` | `KMIP_XML_NAMESPACE_OMITTED` | `.xml_namespace`. The other is `KMIP_XML_NAMESPACE_WRITTEN`. |
| `text_reading` | `KMIP_TEXT_READING_LENIENT` | `.text_reading`. The other is `KMIP_TEXT_READING_STRICT`. |
| `unreadable_attributes` | `KMIP_UNREADABLE_ATTRIBUTES_FAIL` | `.unreadable_attributes`. With `KMIP_UNREADABLE_ATTRIBUTES_KEEP` they are in `unread_attributes` of the response. Also in `kmip_client_set_settings`. |
| `negotiation` | `KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL` | `.negotiation`. The other is `KMIP_NEGOTIATION_ONLY_REFUSALS`. The connection's only. |
| `vendors` | None, or the profile's product | `.vendor`: a list of `kmip_vendor` ([vendors](vendors.md#declaring-the-servers-product)). Also `kmip_client_add_vendor`. |
| `extension_names` | `KMIP_EXTENSION_NAMES_HEXADECIMAL` | `.extension_names`. The other is `KMIP_EXTENSION_NAMES_BY_NAME`. |
| `keep_unread_answer` | 0: nothing is kept | `.keep_unread_answer`: an `int64_t`, [below](#keeping-an-answer-that-cannot-be-read). |
| `identifier_check` | `KMIP_IDENTIFIER_CHECK_MATCH` | `.identifier_check`: whether a response must be about the object its request named. The other is `KMIP_IDENTIFIER_CHECK_OFF`. No profile sets it; [below](#a-response-about-another-object). |

0 in any of them leaves it unset: the profile decides, or the standard.

#### Keeping an answer that cannot be read

`keep_unread_answer` of `kmip_options`, `kmip_call` and `kmip_settings`
keeps the start of an answer that arrived whole and cannot be read (TTLV
that is not valid, JSON or XML that is not KMIP) in the error, where
`kmip_error_unread_answer` and `kmip_error_unread_answer_text` give it
([errors](errors.md#an-answer-that-cannot-be-read)).

| Value | Means |
|---|---|
| 0 | Leaves it unset: a call leaves it to the connection, and the connection keeps nothing. No profile sets it. |
| negative | Keeps nothing: for a call, or `kmip_client_set_settings`, to turn it off over the connection. `kmip_client_settings` reads it back as -1. |
| positive | Keeps up to that many bytes; an answer longer is kept truncated, and says so. Never more than `KMIP_UNREAD_ANSWER_MAX` (1048576, 1 MiB): a larger number keeps that many. |

It is off by default because the answer can hold secrets (keys,
passwords): turn it on to diagnose a server whose answers are not read,
not in production. [configuration.md](../configuration.md#tracing-and-diagnostics)
says the same for every language.

#### A response about another object

KMIP says the response to an operation on one object (Get, Activate,
Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes...) names that
object: its *Unique Identifier* is the one of the request. With
`identifier_check` at `KMIP_IDENTIFIER_CHECK_MATCH`, the default, a
response that names another fails with `KMIP_STATUS_INVALID_RESPONSE`,
whose message names both; the request was sent, and the server may have
done it to either object. A request of a batch that names its object by
the *ID Placeholder* or by the index of an earlier request must be
answered about an object an earlier request of the batch was answered
with. A request with no identifier that goes on with a multi-part
operation (it has a *Correlation Value*) is not compared: its key is the
one of the operation it continues. Nothing changes in what is sent.

It also asks, in a batch of KMIP 2.0 or 2.1, that each answer returns the
*Unique Batch Item ID* of its request, as KMIP requires: the batch fails
with `KMIP_STATUS_INVALID_RESPONSE` if one that is not a failure does not.

`KMIP_IDENTIFIER_CHECK_OFF` stops the comparison, for a server known to
write identifiers in a form of its own, and takes the answers of a batch in
the order of the requests, unless the batch let the server choose it
([batches](batches.md#requests-that-do-not-depend-on-one-another)): in `kmip_options` for the
connection, in `kmip_call` or a batch's call for one request or batch, or
later with `kmip_settings`. The call comes first.
[Decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)
says why.

```c
kmip_call any_id = KMIP_CALL_INIT;
any_id.identifier_check = KMIP_IDENTIFIER_CHECK_OFF;   /* this request only */
```

#### Later, on a connected client: `kmip_settings`

The same settings as one structure, for a client already connected and to
read back what one uses. Its fields are those of the table above of the
same names, with the same constants; 0 leaves a field unset. The agreement on the
version (`negotiation`) is not in it: it is made once, when the connection
opens.

| Function | What it does |
|---|---|
| `kmip_client_set_settings` | What the structure says, over what the client had; a field that is 0 stays as it was. A `kmip_call` still comes first. For the requests that start after it, and the connections the client opens again ([connecting](connecting.md#changing-a-connected-client) says who may call it, and what a pool does). |
| `kmip_client_settings` | Fills the structure with what the client uses: what it was told, and its profile's where it was told nothing; 0 where neither says anything, which is the standard. |
| `kmip_async_pool_set_settings`, `kmip_async_pool_settings` | The same for an asynchronous pool ([changing the pool](pools.md#changing-the-pool)). |
| `kmip_profile_settings` | Fills it with what a profile sets (below). |

```c
kmip_settings settings = KMIP_SETTINGS_INIT;   /* the size, and nothing said */
settings.mask_names = KMIP_MASK_NAMES_NUMBER;  /* from now on, masks as numbers */
if (kmip_client_set_settings(client, &settings, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error)); /* nothing changed */
}
```

A structure the library fills starts from `KMIP_SETTINGS_INIT` too: its
`size` says how much room there is, so that a program built with an older
header gets the fields it knows.

#### The profiles the library has: `kmip_profile`

A `kmip_profile` is one product at one version: built into the library,
or loaded from a file ([below](#loading-a-profile-and-detecting-the-servers)).
A pointer to one lives as long as the program, from any thread, and is
never freed.

| Function | Gives |
|---|---|
| `kmip_profile_count`, `kmip_profile_at` | Every profile, one per product and version: those built in, then those loaded, in the order they were loaded. |
| `kmip_profile_find` | The profile of a product (`"Cosmian KMS"`, in any case, or `"cosmian_kms"`) at a version, or an error that names those the library knows. `kmip_profile_check` says the same without the profile. |
| `kmip_profile_product`, `kmip_profile_version` | `"Cosmian KMS"`, `"5.30.0"`: what `profile_product` and `profile_version` take. |
| `kmip_profile_name` | The product in lower case with `_` between its words, which `kmip_profile_find` also takes, and the name of its function in Rust if it is built in: `"cosmian_kms"`. |
| `kmip_profile_built_in`, `kmip_profile_source` | Whether it is built in (false: loaded), and where what it sets was measured (the `source` of its file). |
| `kmip_profile_identifies` | How the server says it is the product, in its answer to *Query*: fills a `kmip_profile_identity` (from `KMIP_PROFILE_IDENTITY_INIT`) with its `vendor_identification`, `server_name`, `product_name` (null when the profile does not compare it) and `version_from` (`KMIP_VERSION_FROM_SERVER_VERSION`). False if the profile does not say. |
| `kmip_profile_vendor` | The product whose extensions a connection with the profile is told (what `kmip_vendor.product` takes), or null. |
| `kmip_profile_settings`, `kmip_profile_negotiation` | What it sets, as a `kmip_settings`, and its `KMIP_NEGOTIATION_*` (0 if it says nothing). |
| `kmip_profile_entry_count`, `kmip_profile_entry_at` | Each setting it sets, with why: a `kmip_profile_entry`. |

| Field of `kmip_profile_entry` | What it is |
|---|---|
| `size` | `sizeof(kmip_profile_entry)` of the library that made it, set by the library: a field added in a later release is there only if `size` reaches it. |
| `setting` | The setting, as the fields above name it: `"mask_names"`, `"negotiation"`. |
| `value`, `value_name` | The value: its constant (`KMIP_MASK_NAMES_NUMBER`), and its name as [profiles.md](../profiles.md#profiles) writes it (`"Number"`). |
| `since`, `until` | The versions of the product that need it; `until` is null if the later ones the profile knows need it too. |
| `date`, `change`, `reason`, `standard`, `tested` | The note of the setting: when the server was seen doing it, what the setting changes, what the server does, what KMIP says, and the test ([interop.md](../interop.md#marking-code-written-for-a-server)). |

```c
const kmip_profile *profile = NULL;
if (kmip_profile_find("Cosmian KMS", "5.30.0", &profile, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < kmip_profile_entry_count(profile); i++) {
        const kmip_profile_entry *entry = kmip_profile_entry_at(profile, i);
        printf("%s: %s, because %s\n", entry->setting, entry->value_name, entry->reason);
    }
}
```

The entry, and every text in it, lives as long as the program too; a
later release may add fields at the end of the structure.

#### Loading a profile, and detecting the server's

A program can load the profile of a server the library has none for,
written in [the format of a profile](../profiles/format.md), and ask the
server which profile it needs ([profiles](../profiles.md#detecting-the-profile-of-a-server)).
Nothing is applied by itself: a profile is used by naming it in
`profile_product` and `profile_version`.

| Function | Does |
|---|---|
| `kmip_profile_load_file(path, version, &profile, &error)` | Loads the profile in the file for the rest of the program; with a `version`, `profile` receives it at that version (with null, it is only loaded). From then on `kmip_profile_find`, `profile_product`, the detection and the hints know it. The same profile loaded again is the first one. A `version` with `profile` null, or not UTF-8, is `KMIP_STATUS_INVALID_ARGUMENT` before anything is loaded. |
| `kmip_profile_load_text(text, version, &profile, &error)` | The same, from the text of a file. |
| `kmip_profile_validate(text, &error)` | Checks the text as loading would, without loading it, and without comparing it with the profiles the library has. |
| `kmip_profile_detect(client, &detected, &error)` | Asks the server what it is (*Query Server Information*) and which profile there is for it: a `kmip_detected`, freed with `kmip_detected_free`. |
| `kmip_profile_identify(&answer, &detected, &error)` | The same from an answer of `kmip_query` the program has. |
| `kmip_async_detect_profile(pool, completion, user, &error)` | `kmip_profile_detect` through an asynchronous pool, without waiting: the completion's `response` is the `const kmip_detected *`, lent for the call ([pools](pools.md#without-waiting-the-asynchronous-pool)). |

A file is refused with `KMIP_STATUS_INVALID_ARGUMENT`, and a message that
names the file and, for what is wrong in its text, the line, the column
and the key: if it cannot be read, if it is not in the format, if it
sets what a profile never sets (TLS, credentials, the server's address,
`identifier_check`, `keep_unread_answer`), if it says something else than
a profile the library has of the same product and version (but for a
built-in one that sets nothing, from 1.6.1 on), or after the
256th file. With a `version` the file does not have, the call fails with
the same status, and the profile stays loaded at the versions it has.
Loading is safe from any thread.

| Function of `kmip_detected` | Gives |
|---|---|
| `kmip_detected_vendor_identification`, `kmip_detected_server_name`, `kmip_detected_product_name`, `kmip_detected_server_version` | What the server said, or null: its *Vendor Identification* and the fields of its *Server Information*. |
| `kmip_detected_version` | Its version, when its *Server Version* is `major.minor.patch`. |
| `kmip_detected_product` | The product, as a profile names it, when a profile identifies the server; null when none does. |
| `kmip_detected_profile_count`, `kmip_detected_profile_at` | The profiles prepared for that product at that version, loaded ones first: the first is the one to use. |
| `kmip_detected_nearest` | When there is none for that version, the profile of the nearest older one: not a profile for this server, only what the program may decide to try. |
| `kmip_detected_text` | All of it in one sentence, for people. |

The texts live as long as the `kmip_detected`; the profiles, as long as
the program.

```c
const kmip_profile *acme = NULL;
if (kmip_profile_load_file("acme-kms.yaml", "2.4.1", &acme, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error)); /* line, column, key */
    kmip_error_free(error);
    error = NULL;
}

kmip_detected *detected = NULL;
if (kmip_profile_detect(client, &detected, &error) == KMIP_STATUS_OK) {
    printf("%s\n", kmip_detected_text(detected));
    const kmip_profile *profile = kmip_detected_profile_at(detected, 0);
    if (profile != NULL) {
        options.profile_product = kmip_profile_product(profile);
        options.profile_version = kmip_profile_version(profile);
        /* kmip_connect(&options, ...) with it: the program decides. */
    }
    kmip_detected_free(detected);
}
```

### Tracing and diagnostics

| Field | Default | In [configuration.md](../configuration.md#tracing-and-diagnostics) |
|---|---|---|
| `trace` | Null: nothing | `.trace`: a `kmip_trace_function` ([diagnostics](diagnostics.md#tracing-every-exchange)). Also `kmip_client_set_trace` and `kmip_async_pool_set_trace`. |
| `trace_user` | Null | What that function is given as its first argument. It must stay valid as long as the client or the pool. |
| `request_hook` | Null: nothing | A `kmip_request_hook` asked about every request before it leaves: send it, refuse it (`KMIP_STATUS_REFUSED`) or send it with fields added ([checking requests](request-hook.md)). Also `kmip_client_set_request_hook` and `kmip_async_pool_set_request_hook`. |
| `request_hook_user` | Null | What that function is given as its first argument. It must stay valid as long as the client or the pool. |
| `keep_unread_answer` | 0: nothing is kept | The start of an answer that cannot be read, kept in the error for `kmip_error_unread_answer` ([above](#keeping-an-answer-that-cannot-be-read)). Never in a trace. |

### A product: `kmip_vendor`

| Field | Default | Meaning |
|---|---|---|
| `size` | `KMIP_VENDOR_INIT` sets it | `sizeof(kmip_vendor)`. In a list, every element has it, the same: the library steps through the array by it. |
| `product` | none: required | The product, by full name or first word. |
| `versioned` | `false`: any version | Whether the version below is given. |
| `major`, `minor`, `patch` | | The version of the product. |

## One request: `kmip_call`

Given to `kmip_send_with` and the functions like it; null is the same as
`KMIP_CALL_INIT` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)).

| Field | Default | Meaning |
|---|---|---|
| `asynchronous` | 0: nothing is said | The *Asynchronous Indicator*: a `KMIP_ASYNCHRONOUS_INDICATOR_*` ([batches](batches.md#asynchronous-operations)). |
| `extensions` | None | Fields of a vendor after those of the request ([vendors](vendors.md#sending)). |
| `values_as_given` | `false` | Enumeration values sent as given, unchecked ([vendors](vendors.md#what-a-server-accepts-and-kmip-does-not-say)). |
| `tag_names`, `enumeration_names`, `mask_names`, `extension_names`, `json_numbers`, `json_date_times`, `structure_types`, `xml_namespace`, `text_reading`, `unreadable_attributes`, `keep_unread_answer`, `identifier_check` | 0: what the connection says | The settings of `kmip_options` of the same names, with the same constants, for this request only: they come before the connection's and its profile's. |
| `exchange_timeout_ms` | 0: what the connection says | The longest the exchange of this request may take, in milliseconds, instead of `kmip_options.exchange_timeout_ms`; negative: no limit. When it passes, the call fails with `KMIP_STATUS_TIMEOUT` and the connection is closed; the server may still do what was asked. A transport of the program's own (`kmip_client_over`) limits it only with `limit_next_exchange`: without it the call fails before anything is sent. |
| `client_correlation_value` | null: none is sent | The *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on. |
| `header_fields` | null: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `message_extensions` | none | What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `kmip_batch_set_message_extensions` gives them to one request. From 1.5.0 on. |

```c
kmip_call numbers = KMIP_CALL_INIT;
numbers.mask_names = KMIP_MASK_NAMES_NUMBER;   /* this request only */
numbers.exchange_timeout_ms = 2000;           /* an answer in two seconds */
```

A batch has its settings as functions:
`kmip_batch_set_error_continuation`, `kmip_batch_set_asynchronous`, and
`kmip_batch_set_call`, which takes the `asynchronous` and the settings of a
`kmip_call` (and its `exchange_timeout_ms` and
`client_correlation_value`) for the message of the batch, and its
`values_as_given`, from 1.5.0 on, for the requests added after. Its `extensions` must
be empty: they belong to each request, and `kmip_batch_set_extensions` gives them
to one ([batches](batches.md)).

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`header_fields` of `kmip_options`), for a call (`header_fields` of `kmip_call`)
or for a batch (the `kmip_call` of `kmip_batch_set_call`); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximum_response_size` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`KMIP_RESULT_REASON_RESPONSE_TOO_LARGE`). It is never taken from `max_message_size`, which is what the library reads. 0 is not given. |
| `attestation_capable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestation_types` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `server_correlation_value` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `time_stamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `KMIP_TIME_STAMP_OMITTED`, `KMIP_TIME_STAMP_NOW`, or `KMIP_TIME_STAMP_AT` with `time_stamp_at`. |

```c
/* A server that would answer with more than 64 KiB refuses instead. */
kmip_header_fields fields = KMIP_HEADER_FIELDS_INIT;
fields.maximum_response_size = 65536;
kmip_call call = KMIP_CALL_INIT;
call.header_fields = &fields;
```

## Names in JSON and XML: `kmip_naming`

Given to `kmip_item_encode`, and to `kmip_item_decode` in a `kmip_reading`; null is
the names of the specification only ([vendors](vendors.md#json-and-xml)).

| Field | Default | Meaning |
|---|---|---|
| `vendors` | None | The products whose names are understood when reading: a list of texts. |
| `vendor_names` | `false`: hexadecimal | Whether their items are written by name. |
| `hexadecimal_enumerations` | `false`: by name | Whether the enumeration values of KMIP are written as numbers. |
| `hexadecimal_tags` | `false`: by name | Whether the tags of KMIP are written as numbers. |
| `mask_numbers` | `false`: the names of the bits | Whether masks are written as numbers. |
| `hexadecimal_numbers` | `false`: JSON numbers | JSON only: whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are hexadecimal strings. |
| `hexadecimal_date_times` | `false`: text | JSON only: whether Date-Time values are hexadecimal. |
| `structure_types` | `false` | Whether structures are written with their type. |
| `xml_namespace` | `false` | XML only: whether the root element is in KMIP's namespace. |
| `strict_reading` | `false`: lenient | Whether only the forms of the Profiles are read ([profiles.md](../profiles.md#how-a-response-is-read)). |

`kmip_settings_naming(&settings, &naming, &error)` fills all of them but `vendors` from the settings of a
client (`kmip_client_settings`), for an item or a listener that should do as the client does. From 1.6.0 on.

## A listener: `kmip_listener_options`

Given to `kmip_listener_bind`
([what the listener accepts](server-requests.md#what-the-listener-accepts)).

| Field | Default |
|---|---|
| `address` | none: required |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | none: one of the three is required |
| `key_passphrase` | null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` |
| `ca_file`, `ca_files` (a list of more files), `ca_pem` | none: required, unless `insecure_accept_anyone` |
| `insecure_accept_anyone` | `false` |
| `encoding` | `KMIP_ENCODING_TTLV` |
| `https`, `https_path` | `false`; `/kmip`. A path turns `https` on by itself |
| `timeout_ms` | 30 seconds |
| `accept_timeout_ms` | 0: `kmip_listener_accept` waits 5 minutes, then returns `KMIP_STATUS_TIMEOUT` (accept again); `KMIP_NO_WAIT` (from 1.5.0 on): it does not wait, and takes a server that has already connected; another negative: for as long as it takes. `kmip_listener_close` interrupts it either way |
| `handshake_timeout_ms` | 0: the whole TLS handshake with a server may take `timeout_ms`; negative: no bound beyond `timeout_ms` for each read and write |
| `message_timeout_ms` | 0: a whole message may take 120 seconds on a connection, from its first byte to its last, or `timeout_ms` if that is longer or for ever; negative: no bound beyond `timeout_ms` for each read and write |
| `minimum_tls_version` | 0: TLS 1.2. `KMIP_TLS_1_3`: whoever offers only TLS 1.2 fails the handshake |
| `cipher_list`, `cipher_suites` | null: the TLS 1.2 list of Mozilla's "intermediate" configuration for servers, and `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` for TLS 1.3 |
| `hand_over_unreadable` | false: a request over HTTPS whose JSON or XML cannot be read is answered `400 Bad Request`, and the program does not hear of it. True: it is told, and answers ([one message at a time](server-requests.md#carrying-the-messages-yourself)). From 1.5.0 on |
| `max_message_size`, `max_depth` | 16 MiB, 64 levels; the depth is at most 128 |
| `naming` | null: the forms of the standard, KMIP's names only. A `kmip_naming`: how the answers are written, how the requests are read |

## The structures of functions

Three structures hold functions of the program instead of settings, and a
fourth, `kmip_event`, is what a trace function is given. Each starts with its `size`, as every other structure does: a transport and a
handler start from `KMIP_TRANSPORT_INIT` (`KMIP_ASYNC_TRANSPORT_INIT`) and `KMIP_HANDLER_INIT`, and the
functions are set after; the library makes and lends `kmip_event`, with
its `size` set.

| Structure | Fields | Guide |
|---|---|---|
| `kmip_transport` | `size`, `user`, `exchange`, `close` | [Custom transports](connecting.md#custom-transports) |
| `kmip_async_transport` | `size`, `user`, `exchange`, `close` | [A transport of your own](pools.md#a-transport-of-your-own) |
| `kmip_handler` | `size`, `user`, `on_put`, `on_notify`, `on_query`, `on_message`, `on_message_extensions` | [The handler](server-requests.md#the-handler) |
| `kmip_event` | `size`, `kind`, `text`, `message`, `elapsed_us`, `host`, `port`, `attempt`, `attempts`, `error`, `hint` and, from 1.2.0 on, `operation`, `duration_us`, `error_kind`, `result_reason` (what [metrics](telemetry.md) need): filled by the library, read by a trace function | [Tracing every exchange](diagnostics.md#tracing-every-exchange) |

## Envelopes and transfers

The settings of an envelope are functions, `kmip_envelope_set_*` and
`kmip_envelope_accept`: [each with its default](envelope.md#settings). Those of
a transfer to another server are `kmip_transfer_options`, from
`KMIP_TRANSFER_OPTIONS_INIT`: [its fields and their defaults](transfer.md).

## The probe

`kmip_probe_options`, from `KMIP_PROBE_OPTIONS_INIT`, is what a run of the
probe is asked: [its fields and their defaults](probe.md#the-options).

## What is not a setting

The same things as in every language
([what is not a setting](../configuration.md#what-is-not-a-setting)). One
more is the header's:

- **The thread of an asynchronous pool.** There is one, and the library
  starts it; its name, priority and affinity are not settings.
