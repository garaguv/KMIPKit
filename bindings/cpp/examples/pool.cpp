// Use the server from several threads with a pool of connections.
//
// A client is one connection and serves one request at a time. A pool opens connections as they are
// needed, up to a limit, and lends them to whichever thread asks. This is what a web service does:
// one pool for the process, a client per request being handled.
//
//     example_pool
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <chrono>
#include <future>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace kmipkit;
using Clock = std::chrono::steady_clock;
using Mask = spec::CryptographicUsageMask;

constexpr int kThreads = 8;
constexpr std::size_t kConnections = 3;
constexpr int kMessages = 10;

void work(const Pool& pool, const Id& key, int worker) {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.iv_length = 96; // in bits
    parameters.tag_length = 16; // in bytes: GCM needs both
    parameters.random_iv = true; // the server makes the IV
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    for (int message = 0; message < kMessages; ++message) {
        const std::string data =
            "message " + std::to_string(message) + " of worker " + std::to_string(worker);
        EncryptRequest request{};
        request.unique_identifier = key;
        request.cryptographic_parameters = parameters.to_item();
        request.data = OperationData::of(examples::bytes(data));
        // The pool takes a connection for one request and has it back at the end: get() is for
        // several in a row. Waits here if the three connections are in use.
        (void)pool.send(request);
    }
}

void example() {
    // Nothing is opened yet: connections are made when first needed.
    //
    // How the program reaches the server is said here, once, in the options: retries, the pool, and
    // `connection = ConnectionMode::PerRequest` to open and close a connection for each request
    // instead of keeping them open.
    //
    // Every client of the pool opens a new connection by itself if its own is lost, and sends again
    // a request that only reads. `retry` says how many times and how long to wait: here three, after
    // 100, 200 and 400 ms.
    auto options = examples::options_from_env();
    options.retry = RetryPolicy{.attempts = 3, .delay = std::chrono::milliseconds(100)};
    const auto pool = Pool::open(options, kConnections);

    Id key;
    {
        auto client = pool.acquire();
        key = examples::create_aes_key(
            client, examples::unique_name("pool"), Mask::Encrypt | Mask::Decrypt);
    }
    try {
        (void)pool.acquire().activate(key).send();

        const auto started = Clock::now();
        // The pool is the one thing of the library threads may share.
        std::vector<std::future<void>> threads;
        for (int i = 0; i < kThreads; ++i) {
            threads.push_back(std::async(std::launch::async, [&pool, &key, i] { work(pool, key, i); }));
        }
        for (auto& each : threads) {
            each.wait(); // all of them: none uses the key when it goes
        }
        for (auto& each : threads) {
            each.get(); // the first failure of a thread is thrown here
        }
        const std::chrono::duration<double, std::milli> took = Clock::now() - started;
        std::cout << kThreads * kMessages << " messages encrypted by " << kThreads
                  << " threads over " << pool.idle() << " connections in " << took.count()
                  << " ms\n";
    } catch (...) {
        auto client = pool.acquire();
        const examples::Made removed(client, key); // also if something failed
        throw;
    }
    auto client = pool.acquire();
    client.retire(key, examples::revocation_reason());
}

} // namespace

int main() { return examples::guarded(example); }
