// Measure what a server needs beyond the standard, from a program's own code: what the probe found
// for each setting, the profile it wrote and what became of the objects it made. The command
// `kmipkit-probe` is the same as a program.
//
//     KMIP_HTTPS_PORT=9998 example_probe
//
// The server is the one KMIP_HOST, KMIP_PORT... name, and the same over HTTPS at KMIP_HTTPS_PORT
// (9998 if not set). KMIP_PROBE_VENDOR names the vendor tables of the product (cosmian),
// KMIP_PROBE_READ_ONLY makes it send nothing that creates an object. KMIP_PROBE_PRODUCT,
// KMIP_PROBE_PRODUCT_VERSION and KMIP_PROBE_PRODUCT_VENDOR say what a server does not say of itself:
// without them such a run fails. It writes profile.yaml and report.md here, and while it runs the
// ledger kmipkit-probe.ledger, which it removes when nothing is left; if the program is killed,
// `Probe::cleanup` reads it.
#include "common.hpp"

#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>

namespace {

using namespace kmipkit;
using examples::env_or;
using examples::escaped;

constexpr const char* kLedger = "kmipkit-probe.ledger";

volatile std::sig_atomic_t interrupted = 0;

std::optional<std::string> variable(const char* name) {
    const std::string value = env_or(name);
    return value.empty() ? std::nullopt : std::optional(value);
}

/// What the server needs, and what became of the objects.
void show(const ProbeReport& result) {
    std::cout << (result.server_name.empty() ? "a server without a name"
                                             : escaped(result.server_name))
              << ' ' << escaped(result.server_version) << '\n';
    for (const auto& found : result.findings) {
        if (found.outcome == ProbeOutcome::Needs) {
            std::cout << "  " << found.setting << ": " << found.value << '\n';
        }
    }
    for (const auto& seen : result.observations) {
        if (seen.verdict == ProbeVerdict::Deviates) {
            std::cout << "  departs from KMIP: " << seen.subject << " (KMIP "
                      << to_string(seen.version) << "): " << seen.text << '\n';
        }
    }
    for (const auto& made : result.objects) {
        if (made.remains == ProbeRemains::Left) {
            std::cout << "  made " << made.name << ": IT MAY STILL BE USABLE: " << made.remains_text
                      << '\n';
        } else {
            std::cout << "  made " << made.name << " and destroyed it\n";
        }
    }
    for (const auto& problem : result.problems) {
        std::cerr << "problem: " << problem << '\n';
    }
}

void write(const char* path, const std::string& text) {
    std::ofstream file(path, std::ios::binary);
    if (!(file << text).flush()) {
        throw std::runtime_error(std::string("cannot write ") + path);
    }
    std::cout << "wrote " << path << '\n';
}

int example() {
    // Where the server is and who the client is, as for a Client. The ports are the probe's own: it
    // uses both, and it tries every setting itself.
    ProbeOptions options{};
    options.connection = examples::options_from_env();
    options.tls_port = options.connection.port.value_or(5696);
    options.connection.port.reset();
    options.connection.https = false;
    options.connection.encoding = Encoding::Ttlv;
    options.connection.profile_product.reset();
    options.connection.profile_version.reset();
    options.connection.trace = {};
    options.https_port = examples::port(9998, "KMIP_HTTPS_PORT");
    options.vendor = variable("KMIP_PROBE_VENDOR");
    options.product = variable("KMIP_PROBE_PRODUCT");
    options.product_version = variable("KMIP_PROBE_PRODUCT_VERSION");
    options.product_vendor = variable("KMIP_PROBE_PRODUCT_VENDOR");
    options.read_only = variable("KMIP_PROBE_READ_ONLY").has_value();
    options.ledger = kLedger;

    // Ctrl-C: the probe destroys what it has made, and its report says so. A signal can only set a
    // flag; this thread looks at it and tells the probe.
    const ProbeStop stop;
    options.stop = &stop;
    std::signal(SIGINT, [](int) { interrupted = 1; });
    const std::jthread watch([&stop](const std::stop_token& over) {
        while (!over.stop_requested()) {
            if (interrupted != 0) {
                stop.stop();
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });

    const ProbeReport result = Probe::run(options);
    show(result);
    // The profile and the report are texts: the library writes neither. A program can load the first
    // with Profile::load_text.
    if (!result.profile_yaml.empty()) {
        write("profile.yaml", result.profile_yaml);
    }
    write("report.md", result.report_markdown);
    // A run that only reads writes no ledger: one that is there is of an earlier run, and says what
    // that one left on the server.
    if (result.exit != ProbeExit::Failed && !options.read_only) {
        std::filesystem::remove(kLedger);
    }
    return static_cast<int>(result.exit);
}

} // namespace

int main() {
    int code = 0;
    const int failed = examples::guarded([&code] { code = example(); });
    return failed != 0 ? failed : code;
}
