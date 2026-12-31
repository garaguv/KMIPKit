#pragma once

// What the parts of both clients need of each operation.

#include "kmipkit/parts.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"

// The operations whose data goes in parts: X(its name in C, its name here, the
// class of its parts; that of an AsyncClient is the same with Async before).
#define KMIPKIT_PARTS(X) \
    X(encrypt, Encrypt, EncryptParts) \
    X(decrypt, Decrypt, DecryptParts) \
    X(sign, Sign, Parts<SignResponse>) \
    X(signature_verify, SignatureVerify, Parts<SignatureVerifyResponse>) \
    X(mac, MAC, Parts<MACResponse>) \
    X(mac_verify, MACVerify, Parts<MACVerifyResponse>) \
    X(hash, Hash, Parts<HashResponse>)

namespace kmipkit::detail {

template <typename Response>
struct ResponseOf;

// `to_c` and `from_c` are generated, in src/generated/operations.cpp.
#define KMIPKIT_DECLARED(name, Name, Made)                                             \
    kmip_##name##_request* to_c(const Name##Request& value, Arena& arena);        \
    Name##Response from_c(const kmip_##name##_response& c);                       \
    template <>                                                                   \
    struct ResponseOf<Name##Response> {                                           \
        using type = kmip_##name##_response;                                      \
    };
KMIPKIT_PARTS(KMIPKIT_DECLARED)
#undef KMIPKIT_DECLARED

} // namespace kmipkit::detail
