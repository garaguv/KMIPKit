// A central server of policies and a program that listens to it: the server reads the policies
// from its folder and pushes each new version to the program, which puts it in force; the keys are
// still made on the KMS, as the policy says.
//
// The folder is the first argument: the server's own, with the policy payments.yaml and its
// clients.yaml. Besides the variables of every example (KMIP_HOST, KMIP_CA, KMIP_CERT,
// KMIP_KEY...), for the KMS: CENTRAL_CERT and CENTRAL_KEY, the central server's certificate for
// localhost and its key, signed by the authority of KMIP_CA, which also signed the program's
// certificate (KMIP_CERT).

#include "common.hpp"

using namespace kmipkit;

static int example(const std::string& folder) {
    // [server]
    // 1. The central server: its certificate, the authority the programs' certificates are signed
    //    by, and its folder. Port 0 is any free port.
    const auto central = agility::CentralServer::start({
        .folder = folder,
        .certificate_file = examples::required("CENTRAL_CERT"),
        .key_file = examples::required("CENTRAL_KEY"),
        .ca_file = examples::required("KMIP_CA"),
        .address = "127.0.0.1:0",
    });
    std::cout << "the central server listens on " << central.address() << '\n';

    // 2. The program: a store of the central server, which reads each policy from it and listens
    //    to what it pushes, on a connection of its own.
    const agility::Store store(agility::Source::central({
        .host = "localhost",
        .port = central.port(),
        .ca_file = examples::required("KMIP_CA"),
        .certificate_file = examples::required("KMIP_CERT"),
        .key_file = examples::required("KMIP_KEY"),
    }));
    const auto guard = store.guard(agility::Mode::Enforce);
    auto options = examples::options();
    options.request_hook = guard.hook();
    auto client = Client::connect(options);
    // [/server]

    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text) << " as the recipe says\n";
    examples::retire(client, key.unique_identifier);

    // [push]
    // 3. Whoever administers the policies writes a new version, which also refuses ChaCha20, in
    //    the server's folder. The server reads it within a second and pushes it; here it is asked
    //    to now, which counts none if it was first.
    std::string next = examples::read_file(folder + "/payments.yaml");
    next = examples::replaced(next, "serial: 1", "serial: 2");
    next = examples::replaced(next, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    examples::write_policy(folder, next);
    std::cout << "the server pushed " << central.refresh().size() << " new version(s)\n";
    // The program takes it as it arrives; a refresh makes sure it has.
    store.refresh();
    // [/push]

    try {
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::ChaCha20, 256));
        std::cerr << "the new version did not refuse ChaCha20\n";
        examples::retire(client, made.unique_identifier);
        return 1;
    } catch (const RefusedError& refused) {
        std::cout << "refused, as the new version says: " << examples::escaped(refused.what()) << '\n';
    }

    // 4. What the server knows: each program, and the state of each policy there (status.json in
    //    its state folder says the same).
    std::cout << "what the server knows:\n" << central.status();
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <the server's folder>\n";
        return 2;
    }
    return examples::run([&] { return example(argv[1]); });
}
