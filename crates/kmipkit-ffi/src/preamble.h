/*
 * KMIPKit for C: a client of the Key Management Interoperability Protocol
 * (KMIP 2.0, 2.1 and 3.0), every operation, over TLS or HTTPS, in TTLV, JSON
 * or XML.
 *
 * This header is the reference: every function, structure and field is
 * documented here. The guide is docs/c-abi.md with the pages of docs/c
 * (docs/c/memory.md is the one about who frees what); the examples are in
 * crates/kmipkit-ffi/examples, and quickstart.c there is a whole first
 * program.
 *
 * THE SHAPE
 *
 *   One function per operation: kmip_<operation>(client, &request, &response,
 *   &error). The request is a structure the caller fills; the response is a
 *   structure the library fills.
 *
 *       kmip_error *error = NULL;
 *       kmip_get_request request = KMIP_GET_REQUEST_INIT;
 *       kmip_get_response response = KMIP_GET_RESPONSE_INIT;
 *       request.unique_identifier.text = "a-key";
 *       if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
 *           ... response.object ...
 *       } else {
 *           ... kmip_error_message(error) ...
 *       }
 *       kmip_response_free(&response);
 *       kmip_error_free(error);
 *
 *   A handle only where a structure cannot do: a connection (kmip_client), a
 *   pool of them (kmip_pool), a list of attributes (kmip_attributes), a batch
 *   (kmip_batch) and an item of a message (kmip_item), with which any
 *   structure of KMIP that the header does not spell out is built and read.
 *   The structures almost every program builds have a function that makes
 *   the item from named fields: kmip_item_name, kmip_item_revocation_reason,
 *   kmip_item_cryptographic_parameters, kmip_item_cryptographic_domain_parameters,
 *   kmip_item_key_block with kmip_item_symmetric_key and the other objects
 *   of Register, kmip_item_cosmian_certificate_attributes for Cosmian KMS.
 *
 * THE RULES
 *
 *   Every structure the caller allocates starts with its size, so that the
 *   library can grow it: those the caller fills (requests, options,
 *   kmip_retry, kmip_header_fields, kmip_vendor, kmip_transport,
 *   kmip_async_transport, kmip_handler) and those the library fills (responses, kmip_settings,
 *   kmip_buffer). Always start from the _INIT macro, which sets it and leaves
 *   the rest at zero; each element of an array of kmip_vendor has it too.
 *   Only the values held inside another structure (kmip_bytes, kmip_id,
 *   kmip_data, the lists) have none: they are part of the layout of the
 *   structure that holds them, and do not change within one KMIP_ABI_VERSION.
 *   The library reads, and writes, only as many bytes as `size` says: a
 *   field a structure of an older header does not have is taken as zero
 *   when read, and is not written. A size that is not set (0, as {0}
 *   leaves it) is refused with KMIP_STATUS_INVALID_ARGUMENT. Zero or null
 *   means "not given": the library's default, or an optional field that is
 *   absent. For an optional number or boolean, which has no spare value,
 *   the field is a pointer: null if absent. The structures the library
 *   makes and lends (kmip_event, kmip_profile_entry, a response given to a
 *   completion) have their size set by it, which says which fields they
 *   have.
 *
 *   What the caller gives is only read during the call. Nothing given is
 *   kept, except where a function says it takes ownership (kmip_item_add,
 *   kmip_attributes_add_item, kmip_attributes_add_raw, the key block given
 *   to kmip_item_symmetric_key and the like) and the functions of
 *   a trace, a completion, a transport or a handler, which must stay valid,
 *   with the `user` given with them, as long as what uses them.
 *
 *   What the library gives belongs to an object the caller frees:
 *     - the fields of a response, to the response: kmip_response_free. A
 *       response starts from its _INIT macro, so that freeing it is right
 *       whether the call filled it or not;
 *     - a kmip_buffer: kmip_buffer_free; a char *: kmip_string_free;
 *     - a const pointer returned by a getter, to the object it was got from.
 *   What a function of the caller is called with (an event, a response, an
 *   error, a request of a server) is lent: it lives only during that call.
 *   Every _free accepts null. Secrets are erased when freed.
 *
 *   Text is UTF-8 and ends with a zero byte. Times are in milliseconds
 *   unless the name says otherwise.
 *
 * ERRORS
 *
 *   A function that can fail returns a kmip_status: KMIP_STATUS_OK, or what
 *   kind of failure it was. Its last parameter, which may be null, receives
 *   an object with the details (message, hint, the server's Result Reason),
 *   to free with kmip_error_free. Nothing is written to the other outputs of
 *   a call that fails.
 *
 *   The place for the error starts null. It is written only when a call
 *   fails, over whatever was there: an error is freed before its place is
 *   given to another call.
 *
 * THREADS
 *
 *   A client, a batch, a connection and the items and lists of attributes
 *   are for one thread at a time. A pool, an asynchronous pool and a
 *   listener can be shared. There is nothing to initialise and nothing to
 *   clean up at the end. Two things are the whole program's: the logs
 *   (kmip_log_set), and the server profiles and the vendors it loads
 *   (kmip_profile_load_file, kmip_vendor_load_file).
 *
 * This file is generated from the Rust source of crates/kmipkit-ffi by
 * `cargo xtask ffi`: it is always what the library exports.
 */

#ifndef KMIPKIT_H
#define KMIPKIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmipkit_constants.h"

#ifdef __cplusplus
extern "C" {
#endif
