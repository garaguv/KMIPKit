#include "detail/kem.hpp"

#include "detail/convert.hpp"
#include "kmipkit/client.hpp"

namespace kmipkit {
namespace detail {

SharedKey get_shared(const kmip_shared_key& c) {
    return {get_id(c.key), get_bytes(c.encapsulated), get_id(c.kem_key), get_left(c.left)};
}

std::uint32_t usage_of(const SharedKeyOptions& how) {
    if (!how.usage) {
        return 0;
    }
    const std::uint32_t usage = spec::to_raw(*how.usage);
    if (usage == 0) {
        throw InvalidArgumentError("usage says what the key may be used for");
    }
    return usage;
}

}  // namespace detail
}  // namespace kmipkit
