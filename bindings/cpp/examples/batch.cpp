// Send several requests in one message: a batch.
//
// The server performs the requests of a batch in order and answers them all in one message. A request
// may leave out the object it acts on: the server then uses the object of the request before it (the
// *ID Placeholder*), so a key can be created and read, or created and activated, without a round trip
// in between.
//
//     example_batch
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <iostream>
#include <string>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// What happened to one request of a batch, in a few words.
template <typename Response>
std::string outcome(const BatchResults& results, Receipt<Response> receipt) {
    try {
        (void)results.get(receipt);
        return "done";
    } catch (const Error& error) {
        return "refused (" + error.message() + ")";
    }
}

void destroy(Client& client, examples::Made& key) {
    // 2. Each request has its own outcome. `send` fails only if the message could not be exchanged; a
    //    request the server refuses is an error of that request alone. By default the server stops at
    //    the first failure; Continue asks it to go on.
    auto batch = client.batch();
    batch.error_continuation(spec::BatchErrorContinuationOption::Continue);
    const auto destroyed = batch.add_destroy({.unique_identifier = Id::of(key.id())});
    const auto fetched_again = batch.add_get({.unique_identifier = Id::of(key.id())});
    const auto results = batch.send();

    std::cout << "destroy: " << outcome(results, destroyed) << '\n';
    std::cout << "get after destroy: " << outcome(results, fetched_again) << '\n';
    // The key must be gone whatever the second request said: `get` throws the error of the request
    // if it had one.
    (void)results.get(destroyed);
    key.gone();
}

void example(Client& client) {
    // 1. Two requests, one message. A shortcut of the client builds the request of the first; the
    //    batch gives a receipt for each. The second names no object: it acts on the one the first
    //    made.
    auto batch = client.batch();
    const auto created = batch.add(client.create_aes_key(256)
                                       .name(examples::unique_name("batch"))
                                       .usage(Mask::Encrypt | Mask::Decrypt)
                                       .into_request());
    const auto fetched = batch.add_get({.unique_identifier = Batch::id_placeholder()});
    const auto results = batch.send();

    // A receipt remembers the operation, so each answer has its own type.
    examples::Made key(client, results.get(created).unique_identifier.text);
    const Secret material = client.key_bytes(results.get(fetched).object);
    std::cout << "one message created " << examples::escaped(key.id()) << " and returned its "
              << material.size() << " bytes\n";
    destroy(client, key);
}

} // namespace

int main() { return examples::run(example); }
