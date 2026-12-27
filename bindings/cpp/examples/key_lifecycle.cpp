// The life of a key: create it, find it by name, put it in use, rotate it, retire it and destroy it.
//
// A key on a KMIP server has a *state*. It is created Pre-Active (nobody can use it yet), becomes
// Active, and is revoked (Deactivated or Compromised) when it is retired. KMIP destroys an object
// only in the Pre-Active or Deactivated state (KMIP 2.1 section 6.1.15), and a Compromised one
// becomes Destroyed Compromised (the state model, section 4.57), so an Active key is revoked first:
// that works with every server. The library does not check the state; the server does.
//
//     example_key_lifecycle
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <iostream>
#include <string>

namespace {

using namespace kmipkit;
using examples::escaped;
using examples::Made;
using Mask = spec::CryptographicUsageMask;

void print_state(Client& client, const Id& key) {
    // Ask for the attributes wanted, by tag; without any, the server returns all of them.
    const auto read = client.get_attributes(key).attribute(Tag::State).send();
    if (const auto state = read.attributes.state()) {
        std::cout << "state: " << spec::to_string(*state) << '\n';
    }
}

void example(Client& client) {
    const std::string name = examples::unique_name("lifecycle");

    // 1. Create. The server makes the key; it never has to leave it. The usage mask says what the
    //    key may do, and the server refuses the rest. `create_aes_key` puts the algorithm and the
    //    length in the attributes, then the name and the usage mask.
    const auto created =
        client.create_aes_key(256).name(name).usage(Mask::Encrypt | Mask::Decrypt).send();
    // If something fails on the way, `Made` leaves nothing behind all the same.
    Made key(client, created.unique_identifier);
    std::cout << "created " << escaped(key.id().text) << '\n';

    // 2. Find it again. A program usually keeps the name, not the identifier the server chose.
    //    Locate takes the attributes the objects wanted have: here, the name.
    for (const auto& found : client.locate().name(name).send().unique_identifiers) {
        std::cout << "found by name: " << escaped(found.text) << '\n';
    }

    // 3. Activate: from now on the key can be used.
    client.activate(key.id()).send();
    print_state(client, key.id());

    // 4. Rotate: a new key with the same attributes replaces this one. The server links the two, so
    //    the old one can still decrypt old data.
    Made rotated(client, client.re_key(key.id()).send().unique_identifier);
    std::cout << "rotated: " << escaped(key.id().text) << " is replaced by " << escaped(rotated.id().text)
              << '\n';

    // 5. Retire both. KMIP does not let an Active key be destroyed: it is taken out of use first.
    //    The old key is Deactivated by the Re-key and the new one may not be Active yet, so `retire`
    //    reads the state (Get Attributes), revokes the key (in KMIP 3.0, deactivates it) only if it
    //    is Active, and then destroys it.
    for (Made* each : {&key, &rotated}) {
        client.retire(each->id(), examples::revocation_reason("the example is over"));
        std::cout << "destroyed " << escaped(each->id().text) << '\n';
        each->gone();
    }
}

} // namespace

int main() { return examples::run(example); }
