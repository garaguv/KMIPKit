// Use the server without waiting for each answer: many requests in flight, over a few connections,
// from one thread.
//
// The asynchronous pool takes the same options and the same requests as the client of the other
// examples, and its methods give a std::future. The pool has a thread of its own that sends the
// requests over its connections.
//
//     example_async_pool
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <chrono>
#include <exception>
#include <future>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace kmipkit;
using Clock = std::chrono::steady_clock;
using Mask = spec::CryptographicUsageMask;

constexpr int kTasks = 8;
constexpr std::size_t kConnections = 3;
constexpr int kMessages = 10;

void encrypt_all(AsyncPool& pool, const Id& key) {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.iv_length = 96; // in bits
    parameters.tag_length = 16; // in bytes: GCM needs both
    parameters.random_iv = true; // the server makes the IV
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;

    const auto started = Clock::now();
    std::exception_ptr failure;
    // A message of each task at once: they are all in flight over the connections of the pool, and
    // this thread is free until it asks for an answer.
    for (int message = 0; message < kMessages; ++message) {
        std::vector<std::future<EncryptResponse>> in_flight;
        for (int task = 0; task < kTasks; ++task) {
            const std::string data =
                "message " + std::to_string(message) + " of task " + std::to_string(task);
            in_flight.push_back(pool.encrypt(key, examples::bytes(data))
                                    .cryptographic_parameters(parameters)
                                    .send());
        }
        for (auto& each : in_flight) {
            try {
                (void)each.get();
            } catch (...) {
                failure = std::current_exception();
            }
        }
        // Looked at once all have ended: none uses the key when it goes.
        if (failure) {
            std::rethrow_exception(failure);
        }
    }
    const std::chrono::duration<double, std::milli> took = Clock::now() - started;
    std::cout << kTasks * kMessages << " messages encrypted by " << kTasks << " tasks over "
              << pool.idle() << " connections in " << took.count() << " ms\n";
}

void example() {
    // The options are the ones of the synchronous client: what they say about retries, connections
    // per request, the trace or the encoding means the same. The first connection is opened now, to
    // agree with the server on the version of KMIP.
    auto options = examples::options_from_env();
    options.retry = RetryPolicy{.attempts = 3, .delay = std::chrono::milliseconds(100)};
    auto pool = AsyncPool::open(options, kConnections);

    // The methods of the pool are those of the client; `get` waits for the answer.
    const Id key = pool.create_aes_key(256)
                                .name(examples::unique_name("async"))
                                .usage(Mask::Encrypt | Mask::Decrypt)
                                .send()
                                .get()
                                .unique_identifier;
    try {
        (void)pool.activate(key).send().get();
        encrypt_all(pool, key);
    } catch (...) {
        // Remove the key, whatever happened and whatever state it is in.
        pool.retire(key, examples::revocation_reason()).wait();
        throw;
    }
    (void)pool.retire(key, examples::revocation_reason()).get();
    // When the pool goes it waits for everything in flight, then stops its thread.
}

} // namespace

int main() { return examples::guarded(example); }
