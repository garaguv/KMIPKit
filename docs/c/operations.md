# Every operation and its function

Part of the [C guide](../c-abi.md). KMIP 2.0, 2.1 and 3.0 have 66
operations between them, and each one is a function. A call fills a request,
sends it, reads the response if the status is `KMIP_STATUS_OK`, and frees
the response in every case:

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
if (kmip_get(client, &request, &got, &error) == KMIP_STATUS_OK) {
    printf("%s is here\n", got.unique_identifier.text);
} else {
    fprintf(stderr, "%s\n", kmip_error_message(error));
    kmip_error_free(error);
    error = NULL;
}
kmip_response_free(&got);
```

Each operation below has a page with a basic and an advanced example, its
fields and what can go wrong. In the examples:

- `client` is a connection that is open ([connecting](connecting.md)).
- `error` is a `kmip_error *` that starts as `NULL`. After a failure, print
  it and free it as above: the examples do not repeat that part.
- `key`, `private_key`, `public_key` and `id` are identifiers of objects that
  exist.
- A function that returns a `kmip_status` gives its caller the status and, if a
  call of the library failed, its error ([errors](errors.md)). When the example
  itself finds the problem, `error` stays `NULL`, and `kmip_error_message(NULL)`
  is `NULL`: print `kmip_status_name(status)` then.

<!-- generated: index -->

## Making and storing objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create](operations/create.md) | `kmip_create` | all | Makes a symmetric key, or a secret, on the server. |
| [Create Key Pair](operations/create-key-pair.md) | `kmip_create_key_pair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `kmip_register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `kmip_import` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
| [Derive Key](operations/derive-key.md) | `kmip_derive_key` | all | Makes a key or a secret from others the server has. |
| [Create Split Key](operations/create-split-key.md) | `kmip_create_split_key` | all | Makes a key in parts, or splits one the server has. |
| [Join Split Key](operations/join-split-key.md) | `kmip_join_split_key` | all | Rebuilds a key or a secret from its parts. |

## Reading and finding objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get](operations/get.md) | `kmip_get` | all | Returns an object, with its key, in the clear or wrapped. |
| [Export](operations/export.md) | `kmip_export` | all | Returns an object with all its attributes, to move it to another server. |
| [Locate](operations/locate.md) | `kmip_locate` | all | Finds the objects whose attributes match. |
| [Check](operations/check.md) | `kmip_check` | all | Asks whether an object may be used in a given way, without using it. |

## Life of an object

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Activate](operations/activate.md) | `kmip_activate` | all | Lets an object be used. |
| [Revoke](operations/revoke.md) | `kmip_revoke` | all | Takes an object out of use, with the reason. |
| [Deactivate](operations/deactivate.md) | `kmip_deactivate` | 3.0 | Ends the use of an object that is not compromised. |
| [Destroy](operations/destroy.md) | `kmip_destroy` | all | Destroys the key of an object; its attributes stay. |
| [Obliterate](operations/obliterate.md) | `kmip_obliterate` | 3.0 | Removes an object and everything the server knew of it. |
| [Archive](operations/archive.md) | `kmip_archive` | all | Tells the server that an object may be moved to slower storage. |
| [Recover](operations/recover.md) | `kmip_recover` | all | Brings an archived object back. |
| [Re-key](operations/re-key.md) | `kmip_re_key` | all | Replaces a symmetric key with a new one that has its attributes. |
| [Re-key Key Pair](operations/re-key-key-pair.md) | `kmip_re_key_key_pair` | all | Replaces a key pair with a new one that has its attributes. |
| [Obtain Lease](operations/obtain-lease.md) | `kmip_obtain_lease` | all | Asks for how long a copy of an object may be used. |
| [Get Usage Allocation](operations/get-usage-allocation.md) | `kmip_get_usage_allocation` | all | Reserves part of what a key may still be used for. |

## Attributes

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get Attributes](operations/get-attributes.md) | `kmip_get_attributes` | all | Returns attributes of an object. |
| [Get Attribute List](operations/get-attribute-list.md) | `kmip_get_attribute_list` | all | Returns which attributes an object has, without their values. |
| [Add Attribute](operations/add-attribute.md) | `kmip_add_attribute` | all | Gives an object an attribute it does not have, or one more value. |
| [Set Attribute](operations/set-attribute.md) | `kmip_set_attribute` | all | Sets an attribute that has one value, whether or not it had one. |
| [Modify Attribute](operations/modify-attribute.md) | `kmip_modify_attribute` | all | Changes one value of an attribute. |
| [Delete Attribute](operations/delete-attribute.md) | `kmip_delete_attribute` | all | Removes an attribute, or one of its values. |
| [Adjust Attribute](operations/adjust-attribute.md) | `kmip_adjust_attribute` | all | Adds to, subtracts from or negates an attribute, without reading it. |

## Cryptography on the server

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Encrypt](operations/encrypt.md) | `kmip_encrypt` | all | Encrypts data with a key that stays on the server. |
| [Decrypt](operations/decrypt.md) | `kmip_decrypt` | all | Decrypts data with a key that stays on the server. |
| [Sign](operations/sign.md) | `kmip_sign` | all | Signs data with a private key that stays on the server. |
| [Signature Verify](operations/signature-verify.md) | `kmip_signature_verify` | all | Checks a signature with a public key of the server. |
| [MAC](operations/mac.md) | `kmip_mac` | all | Computes a message authentication code with a key of the server. |
| [MAC Verify](operations/mac-verify.md) | `kmip_mac_verify` | all | Checks a message authentication code with a key of the server. |
| [Hash](operations/hash.md) | `kmip_hash` | all | Computes a digest on the server. |
| [Encapsulate](operations/encapsulate.md) | `kmip_encapsulate` | 3.0 | Makes a secret that only the holder of a private key can recover. |
| [Decapsulate](operations/decapsulate.md) | `kmip_decapsulate` | 3.0 | Recovers a secret that was encapsulated for a private key. |
| [RNG Retrieve](operations/rng-retrieve.md) | `kmip_rng_retrieve` | all | Returns random bytes of the server. |
| [RNG Seed](operations/rng-seed.md) | `kmip_rng_seed` | all | Gives the server's random generator more seed. |

## Certificates

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Certify](operations/certify.md) | `kmip_certify` | all | Issues a certificate for a public key. |
| [Re-certify](operations/re-certify.md) | `kmip_re_certify` | all | Renews a certificate, for the same key. |
| [Validate](operations/validate.md) | `kmip_validate` | all | Checks a chain of certificates. |
| [Re-Provision](operations/re-provision.md) | `kmip_re_provision` | all | Replaces the certificate this client authenticates with. |

## The server and the session

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Discover Versions](operations/discover-versions.md) | `kmip_discover_versions` | all | Asks which KMIP versions the server speaks. |
| [Query](operations/query.md) | `kmip_query` | all | Asks what the server supports and who it is. |
| [Ping](operations/ping.md) | `kmip_ping` | 2.1, 3.0 | Checks that the server answers. |
| [Log](operations/log.md) | `kmip_log` | all | Writes a message in the server's log. |
| [Login](operations/login.md) | `kmip_login` | all | Gets a ticket to authenticate later requests with. |
| [Delegated Login](operations/delegated-login.md) | `kmip_delegated_login` | all | Gets a ticket for somebody else, for only some operations. |
| [Logout](operations/logout.md) | `kmip_logout` | all | Ends a ticket. |
| [Set Endpoint Role](operations/set-endpoint-role.md) | `kmip_set_endpoint_role` | all | Exchanges the roles of client and server on this connection. |
| [Get Constraints](operations/get-constraints.md) | `kmip_get_constraints` | 2.1, 3.0 | Asks what limits the server puts on the attributes of new objects. |
| [Set Constraints](operations/set-constraints.md) | `kmip_set_constraints` | 2.1, 3.0 | Replaces the limits on the attributes of new objects. |
| [Set Defaults](operations/set-defaults.md) | `kmip_set_defaults` | 2.1, 3.0 | Replaces the attributes new objects get when the client gives none. |
| [PKCS#11](operations/pkcs11.md) | `kmip_pkcs11` | all | Calls a function of PKCS#11 on the server. |
| [Interop](operations/interop.md) | `kmip_interop` | all | Tells a server under test where a test case begins and ends. |

## Requests answered later

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Poll](operations/poll.md) | `kmip_poll` | all | Asks for the result of a request the server is still doing. |
| [Cancel](operations/cancel.md) | `kmip_cancel` | all | Asks the server to stop a request it is still doing. |
| [Process](operations/process.md) | `kmip_process` | 2.1, 3.0 | Asks the server to finish a pending request now. |
| [Query Asynchronous Requests](operations/query-asynchronous-requests.md) | `kmip_query_asynchronous_requests` | 2.1, 3.0 | Lists the requests the server has not finished, or nobody has collected. |

## Users, groups and credentials

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create User](operations/create-user.md) | `kmip_create_user` | 3.0 | Makes a user of the server. |
| [Create Group](operations/create-group.md) | `kmip_create_group` | 3.0 | Makes a group. |
| [Create Credential](operations/create-credential.md) | `kmip_create_credential` | 3.0 | Stores what a user authenticates with. |

## Sent by the server

The client answers these ([how](server-requests.md)).

| Operation | KMIP | What it does |
|---|---|---|
| [Put](operations/server/put.md) | all | The server gives the client an object. |
| [Notify](operations/server/notify.md) | all | The server says that attributes of an object changed. |
| [Query](operations/server/query.md) | all | The server asks what the client supports. |
| [Discover Versions](operations/server/discover-versions.md) | all | The server asks which KMIP versions the client speaks. |
| [Set Endpoint Role](operations/server/set-endpoint-role.md) | all | The server gives the client back its role. |

<!-- /generated -->

## Names

The header has the same set of names for each operation. For *Create Key
Pair*:

| | Name |
|---|---|
| The request, and how it starts | `kmip_create_key_pair_request`, `KMIP_CREATE_KEY_PAIR_REQUEST_INIT` |
| The response | `kmip_create_key_pair_response` |
| Send it and wait | `kmip_create_key_pair(client, &request, &response, &error)` |
| Add it to a batch, and read its result | `kmip_batch_add_create_key_pair`, `kmip_batch_get_create_key_pair` ([batches](batches.md)) |
| Send it without waiting | `kmip_async_create_key_pair` ([the asynchronous pool](pools.md#without-waiting-the-asynchronous-pool)) |
| Its number, for `kmip_send` and the like | `KMIP_OPERATION_CREATE_KEY_PAIR` |

The name is the specification's in lower case, with `_` for a space or a
hyphen: *Re-key Key Pair* is `kmip_re_key_key_pair`. One is irregular:
*PKCS#11* is `kmip_pkcs11` (and `KMIP_PKCS11_REQUEST_INIT`), while its
number is `KMIP_OPERATION_PKCS_11`.

The fields of each request and response, with what each means, are in
[`kmipkit_operations.h`](../../crates/kmipkit-ffi/include/kmipkit_operations.h);
how each kind of field is written is in
[how KMIP looks in C](messages.md#the-fields).

An operation the connection's KMIP version does not have is refused before
anything is sent (`KMIP_STATUS_INVALID_REQUEST`;
[versioning.md](../versioning.md)). An operation the server does not have
is refused by the server (`KMIP_STATUS_SERVER`, with the *Result Reason*
*Operation Not Supported*).

Three operations have a function that fills their request for the usual
case: *Create* (`kmip_create_request_set_aes_key`,
`kmip_create_request_set_symmetric_key`), *Create Key Pair*
(`kmip_create_key_pair_request_set_algorithm`) and *Register*
(`kmip_register_request_set_object`). For the others, fill the fields of the
request ([shortcuts](shortcuts.md)).

A client receives *Put* and *Notify*, and does not send them. `kmip_put` and
`kmip_notify` exist because the structures do: the library's own tests use
them to play the server's part.

This page is complete by construction: `cargo test -p kmipkit-ffi` fails
if a `kmip_<operation>` function of the header is missing from the guide.

## Not operations

| | How |
|---|---|
| Several requests in one message | `kmip_batch_new` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `kmip_retire`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless the reason is a compromise), *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object-kmip_retire)) |
| A request with an *Asynchronous Indicator*, or with fields of a vendor | `kmip_send_with` and a `kmip_call` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)) |
| A check or a preview without sending | `kmip_request_validate`, `kmip_request_preview` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The answer of *Poll*, read as the response of the operation polled | `kmip_<operation>_from_poll` ([poll](operations/poll.md#basic-example)) |
| The response as the server wrote it, unread | `kmip_send_raw`, or `kmip_async_send_raw` through an asynchronous pool ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)) |
| An operation of a vendor, which has no structure in the header | `kmip_send_operation`, `kmip_batch_add_operation`, or `kmip_async_send_operation` through an asynchronous pool ([vendors](vendors.md#operations-of-a-vendor)). What a vendor adds *to* a standard operation is sent with `kmip_call.extensions` |

## More on each group

- [Keys, certificates and attributes](keys.md)
- [Cryptography on the server](cryptography.md)
- [What the server supports](connecting.md#what-the-server-supports)
- [Asynchronous operations](batches.md#asynchronous-operations)
- [Answering the server](server-requests.md)
