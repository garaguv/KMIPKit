/*
 * Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
 * to a second server (docs/transfer.md). What moves is only what the check made,
 * and its copies are destroyed in both servers.
 *
 * The counterpart of ../rust/src/checks/transfer.rs: the same checks, in the
 * same order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <memory>

#include <kmipkit/byok.hpp>
#include <kmipkit/kmip_key.hpp>
#include <kmipkit/transfer.hpp>
#include <openssl/pem.h>

namespace kmipkit::verify {

namespace {

/// A key identifier as those of Azure. It is only written in the file.
constexpr const char* KEK_ID =
    "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef";

constexpr const char* TO_ANOTHER[] = {"--to-host", "Get", "Register", nullptr};

// ---- For a cloud

std::optional<Bytes> bytes_of_file(const char* path) {
    std::size_t length = 0;
    const std::unique_ptr<std::uint8_t, decltype(&std::free)> read(
        read_file(path, &length), &std::free);
    if (!read) {
        return std::nullopt;
    }
    return Bytes(read.get(), read.get() + length);
}

/// A public key in PEM or in DER.
EVP_PKEY* read_public(Session& s, const Bytes& bytes) {
    const std::unique_ptr<BIO, decltype(&BIO_free)> text(
        BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())), &BIO_free);
    EVP_PKEY* key = local_keep_key(
        s.raw(), text ? PEM_read_bio_PUBKEY(text.get(), nullptr, nullptr, nullptr) : nullptr);
    return made(
        s, key != nullptr ? key : local_public_key_from_der(s.raw(), local_argument(bytes)));
}

/// What the file of Azure has wrapped.
Bytes ciphertext(const Bytes& blob) {
    constexpr std::string_view start = "\"ciphertext\": \"";
    const std::string text(blob.begin(), blob.end());
    const std::size_t at = text.find(start);
    const std::size_t end =
        at == std::string::npos ? at : text.find('"', at + start.size());
    ensure(end != std::string::npos, "the file for Azure has no ciphertext");
    std::string standard = text.substr(at + start.size(), end - at - start.size());
    std::ranges::replace(standard, '-', '+');
    std::ranges::replace(standard, '_', '/');
    const std::size_t padding = (4 - standard.size() % 4) % 4;
    standard.append(padding, '=');
    Bytes out(standard.size());
    const int length = EVP_DecodeBlock(
        out.data(), reinterpret_cast<const unsigned char*>(standard.data()),
        static_cast<int>(standard.size()));
    ensure(length >= static_cast<int>(padding) && padding < 3,
           "the ciphertext of the file for Azure is not base64url");
    out.resize(static_cast<std::size_t>(length) - padding);
    return out;
}

/// Has the server wrap a key for a cloud, and opens it as that cloud does; nothing with the key of
/// a real one (--cloud-key), that nobody here opens.
std::optional<Bytes> for_cloud(Session& s, const std::string& id, Cloud cloud, bool direct) {
    const char* theirs = option("cloud-key");
    EVP_PKEY* key = local_rsa_of_a_cloud();
    if (theirs != nullptr) {
        const auto bytes = bytes_of_file(theirs);
        ensure(bytes.has_value(), [&] { return std::format("{} cannot be read", theirs); });
        key = read_public(s, *bytes);
        if (cloud == Cloud::Google && EVP_PKEY_get_bits(key) < 3072) {
            throw Fail::not_run(
                "Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key has "
                "fewer");
        }
    }
    const Bytes der = local(s, local_public_key_to_der, key);
    Client& client = s.client();
    Bytes wrapped = s.settle("Wrap the key for the cloud", [&] {
        return Byok::wrap(client, id, cloud, der, cloud == Cloud::Azure ? KEK_ID : "");
    });
    HashingAlgorithm hash = HashingAlgorithm::SHA256;
    if (cloud == Cloud::Azure) {
        wrapped = ciphertext(wrapped);
        hash = HashingAlgorithm::SHA1;
    }
    const auto first = static_cast<std::size_t>(EVP_PKEY_get_size(key));
    ensure(direct ? wrapped.size() == first : wrapped.size() > first, [&] {
        return std::format(
            "{} bytes, with a wrapping key of {}: not that form", wrapped.size(), first);
    });
    if (theirs != nullptr) {
        s.note("wrapped with the key of --cloud-key: only its form was looked at");
        return std::nullopt;
    }
    const std::span<const std::uint8_t> all(wrapped);
    auto opened = attempt(s, local_rsa_decrypt, key, hash, all.first(first));
    ensure(opened.has_value(), "the private key of the cloud does not open it");
    if (direct) {
        return opened;
    }
    ensure(opened->size() == 32, [&] {
        return std::format("the key in the middle has {} bytes, not 32", opened->size());
    });
    auto inner = attempt(s, local_aes_unwrap, *opened, all.subspan(first), true);
    ensure(inner.has_value(), "the key in the middle does not open the private key");
    return inner;
}

void expect_same(std::span<const std::uint8_t> got, std::span<const std::uint8_t> expected) {
    ensure(kit::same(got, expected), "it is not the same key");
}

/// A pair of the server that signs.
kit::Pair signing_pair(Session& s, CryptographicAlgorithm algorithm, std::int32_t bits) {
    return kit::key_pair(
        s,
        {.algorithm = algorithm,
         .bits = bits,
         .curve = algorithm == CryptographicAlgorithm::EC ? RecommendedCurve::P256
                                                          : RecommendedCurve{},
         .private_usage = CryptographicUsageMask::Sign,
         .public_usage = CryptographicUsageMask::Verify});
}

void aes_for(Session& s, Cloud cloud) {
    const Bytes bytes = local(s, local_random, std::size_t{32});
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, bytes, kit::cipher_usage);
    if (const auto opened = for_cloud(s, id, cloud, true)) {
        expect_same(*opened, bytes);
    }
}

void private_key_for(
    Session& s, Cloud cloud, CryptographicAlgorithm algorithm, std::int32_t bits) {
    const kit::Pair pair = signing_pair(s, algorithm, bits);
    Client& client = s.client();
    const KmipKey key = s.settle("Read the public key", [&] {
        return KmipKey(client, pair.private_id, pair.public_id);
    });
    EVP_PKEY* public_key =
        made(s, local_public_key_from_der(s.raw(), local_argument(key.public_key())));
    const auto opened = for_cloud(s, pair.private_id, cloud, false);
    if (!opened) {
        return;
    }
    EVP_PKEY* wrapped = local_private_key_from_der(
        s.raw(), to_raw(KeyFormatType::PKCS8), local_argument(*opened));
    ensure(wrapped != nullptr, "what was wrapped is not a key in PKCS#8");
    ensure(EVP_PKEY_eq(wrapped, public_key) == 1,
           "what was wrapped is not the private key of the pair");
}

void clouds(Session& s) {
    static constexpr const char* with_a_key[] = {"Get", "Register", nullptr};
    static constexpr const char* with_a_pair[] = {"Create Key Pair", "Get", "Register", nullptr};
    const std::pair<const char*, Cloud> symmetric[] = {
        {"Cloud: an AES key for AWS", Cloud::Aws}, {"Cloud: an AES key for Google", Cloud::Google}};
    for (const auto& [row, cloud] : symmetric) {
        // [transfer-cloud/aes]
        // The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the cloud,
        // and has the same bytes. No cloud is called.
        // It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
        // It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <PaddingMethod type="Enumeration" value="OAEP"/>
        //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //           <MaskGenerator type="Enumeration" value="MGF1"/>
        //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check_if(
            AREA_CLOUD, row, "AES-256, RSA-OAEP with SHA-256",
            "Register; Activate; Register the key of the cloud; Get (wrapped with it)", with_a_key,
            [cloud](Session& x) { aes_for(x, cloud); });
    }
    struct Private {
        const char* row;
        Cloud cloud;
        const char* how;
    };
    const Private rows[] = {
        {"Cloud: a private key for AWS", Cloud::Aws, "RSA AES key wrap with SHA-256"},
        {"Cloud: a private key for Azure", Cloud::Azure, "RSA AES key wrap with SHA-1"},
        {"Cloud: a private key for Google", Cloud::Google, "RSA AES key wrap with SHA-256"}};
    struct Pair {
        const char* name;
        CryptographicAlgorithm algorithm;
        std::int32_t bits;
    };
    const Pair pairs[] = {{"RSA-2048", CryptographicAlgorithm::RSA, 2048},
                          {"EC P-256", CryptographicAlgorithm::EC, 256}};
    for (const Private& of : rows) {
        for (const Pair& pair : pairs) {
            // [transfer-cloud/private]
            // The private key goes wrapped by an AES key, and that one by the key of the cloud:
            // OpenSSL opens both, and has the key. No cloud is called.
            // It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
            // SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
            // Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
            // private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
            // It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap
            // with SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <PaddingMethod type="Enumeration" value="OAEP"/>
            //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //           <MaskGenerator type="Enumeration" value="MGF1"/>
            //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check_if(
                AREA_CLOUD, of.row, std::format("{}, {}", pair.name, of.how),
                "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get "
                "(the pair's private key wrapped with the AES key, and that one with the cloud's)",
                with_a_pair, [&](Session& x) {
                    private_key_for(x, of.cloud, pair.algorithm, pair.bits);
                });
        }
    }
}

// ---- To another server

/// The outcome by its name in the reports of a transfer.
const char* outcome_name(TransferOutcome outcome) {
    switch (outcome) {
    case TransferOutcome::Moved: return "moved";
    case TransferOutcome::AlreadyThere: return "already_there";
    case TransferOutcome::WouldMove: return "would_move";
    case TransferOutcome::Differs: return "differs";
    case TransferOutcome::NotMoved: return "not_moved";
    }
    return "something else";
}

/// The material by its name in the reports of a transfer.
const char* material_name(std::optional<TransferMaterial> material) {
    if (material) {
        switch (*material) {
        case TransferMaterial::Wrapped: return "wrapped";
        case TransferMaterial::AsStored: return "as_stored";
        case TransferMaterial::Public: return "public";
        case TransferMaterial::Clear: return "clear";
        }
    }
    return "not told";
}

/// Whether the server encrypts and decrypts, for its keys to be used; if it does not say what it
/// does, it is tried.
bool encrypts(Client& client) {
    QueryResponse says;
    try {
        says = client.send(QueryRequest{.query_functions = {QueryFunction::QueryOperations}});
    } catch (const Error&) {
        return true;
    }
    const auto has = [&](Operation needed) {
        return std::ranges::find(says.operations, needed) != says.operations.end();
    };
    return has(Operation::Encrypt) && has(Operation::Decrypt);
}

/// Moves `ids` from the server of the run to the one of `target`, and notes in `made` what that one
/// has of them, whatever happens after.
TransferReport moved(
    Session& s,
    Client& target,
    std::vector<std::string>& made,
    const Folder& journal,
    const std::vector<std::string>& ids,
    TransferOptions options) {
    // As docs/transfer.md says: with a Digest that is not of the key, only its use says that it is
    // the same.
    options.check_use = encrypts(s.client()) && encrypts(target);
    options.only = ids;
    Client& source = s.client();
    // A target may remember what other runs had, by the name of the source.
    const TransferReport report = s.settle("Move the objects", [&] {
        return Transfer::run(source, target, journal.name(), journal.file("journal"), options);
    });
    for (const TransferredObject& object : report.objects) {
        if (object.outcome != TransferOutcome::AlreadyThere && !object.target_id.empty()) {
            made.push_back(object.target_id);
        }
    }
    for (const TransferredObject& object : report.objects) {
        for (const std::string& what : object.not_compared) {
            if (what.starts_with("Digest: it is another")) {
                s.note(what);
            }
        }
    }
    ensure(report.stopped.empty(), [&] { return "the transfer stopped: " + report.stopped; });
    for (const TransferredObject& object : report.objects) {
        ensure(
            object.outcome != TransferOutcome::NotMoved &&
                object.outcome != TransferOutcome::Differs,
            [&] {
                return std::format(
                    "the {} is {}: {}", object.object_type.empty() ? "object" : object.object_type,
                    outcome_name(object.outcome),
                    object.reason.empty() ? "it does not say why" : object.reason);
            });
    }
    ensure(report.objects.size() == ids.size(), [&] {
        return std::format("{} objects, of {}", report.objects.size(), ids.size());
    });
    return report;
}

/// The identifier in the target of what was moved, by that of the source.
std::string in_target(const TransferReport& report, const std::string& id) {
    const auto found = std::ranges::find(report.objects, id, &TransferredObject::source_id);
    ensure(found != report.objects.end() && !found->target_id.empty(),
           "the report does not say where the key is");
    return found->target_id;
}

/// Another connection to the server of the run.
Client another(Session& s) {
    return s.settle("Connect again", [&] {
        return s.another_client(s.flexible() ? WAY_FLEXIBLE : WAY_STANDARD);
    });
}

/// moved(), within the server of the run: what was made is of its clean-up.
TransferReport moved_within(
    Session& s, const Folder& journal, const std::string& id, const TransferOptions& options) {
    Client target = another(s);
    std::vector<std::string> made;
    const auto track_all = [&] {
        for (const std::string& one : made) {
            s.track(one);
        }
    };
    try {
        TransferReport report = moved(s, target, made, journal, {id}, options);
        track_all();
        return report;
    } catch (...) {
        track_all();
        throw;
    }
}

void a_key_within(Session& s) {
    // Without a name: the copy would have it too, and in a server no two objects have the same one.
    const std::string key = create_aes(s, 256, "");
    kit::activate(s, key);
    const Folder folder(s);
    const TransferReport report =
        moved_within(s, folder, key, {.allow_clear_material = true, .register_only = true});
    const std::string copy = in_target(report, key);
    const Bytes bytes = kit::get_bytes(s, key);
    expect_same(kit::get_bytes(s, copy), bytes);
}

void a_rehearsal(Session& s) {
    const std::string name = s.name();
    const std::string key = create_aes(s, 256, name);
    kit::activate(s, key);
    const Folder folder(s);
    const auto named = [&] {
        std::vector<std::string> found;
        for (const auto& id : locate(s, Attributes().name(name)).unique_identifiers) {
            found.push_back(id.text);
        }
        return found;
    };
    const std::vector<std::string> before = named();
    const TransferReport report =
        moved_within(s, folder, key, {.dry_run = true, .allow_clear_material = true});
    ensure(
        report.objects[0].outcome == TransferOutcome::WouldMove &&
            report.objects[0].target_id.empty(),
        [&] {
            return std::format("the key is {}", outcome_name(report.objects[0].outcome));
        });
    ensure(!std::filesystem::exists(folder.file("journal")), "the rehearsal wrote the journal");
    const std::vector<std::string> after = named();
    ensure(before == std::vector<std::string>{key} && after == before, [&] {
        return std::format(
            "{} objects with that name before the rehearsal, and {} after it", before.size(),
            after.size());
    });
}

void within(Session& s) {
    static constexpr const char* moving[] = {"Get", "Register", nullptr};
    static constexpr const char* rehearsing[] = {"Get", "Locate", "Register", nullptr};
    // [transfer-servers/a-key-within-the-server]
    // A key is copied in the same server, and the copy has the same bytes.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        AREA_SERVERS, "Transfer: a key, within the server", "AES-256, in clear, with Register",
        "Create; Activate; Get; Register; Get of the copy", moving, a_key_within);
    // [transfer-servers/a-rehearsal-writes-nothing]
    // A rehearsal says that the key would be moved, and writes nothing in the server or on the
    // disk.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        AREA_SERVERS, "Transfer: a rehearsal writes nothing", "AES-256, within the server",
        "Create; Activate; Locate by its name; the rehearsal; Locate again", rehearsing,
        a_rehearsal);
}

/// The server of --to-host, and what the check made there.
struct Second {
    Client client;
    std::vector<std::string> made{};
};

/// Connects to the second server, in the newest version it speaks.
Client second(bool flexible) {
    ClientOptions options;
    options.host = option("to-host");
    options.port = port_option("to-port", 5696);
    if (option("to-ca") != nullptr) {
        options.ca_file = option("to-ca");
    }
    if (option("to-cert") != nullptr && option("to-key") != nullptr) {
        options.certificate_file = option("to-cert");
        options.key_file = option("to-key");
    }
    const kmip_profile* profile = flexible ? options_to_profile() : nullptr;
    if (profile != nullptr) {
        options.profile_product = kmip_profile_product(profile);
        options.profile_version = kmip_profile_version(profile);
    }
    return Client::connect(options);
}

/// Destroys there what was made, and says what is left.
void clean_second(Session& s, Second& there) {
    strings made{}, left{};
    for (const std::string& id : there.made) {
        strings_add(&made, id.c_str());
    }
    if (!connection_destroy_all(&there.client, &made, &left)) {
        // Its connection was lost: once more, on a new one.
        try {
            Client again = second(s.flexible());
            strings_free(&left);
            left = {};
            connection_destroy_all(&again, &made, &left);
        } catch (const Error&) {
            // They stay in `left`.
        }
    }
    for (std::size_t i = 0; i < left.count; i++) {
        s.left_behind(std::format("{} (in the server of --to-host)", left.items[i]));
    }
    strings_free(&left);
    strings_free(&made);
}

/// Does `body` with the second server, and destroys there what was made, also after a failure.
void with_second(Session& s, const std::function<void(Session&, Second&)>& body) {
    Second there{s.settle("Connect to --to-host", [&] { return second(s.flexible()); })};
    try {
        body(s, there);
    } catch (...) {
        clean_second(s, there);
        throw;
    }
    clean_second(s, there);
}

/// The flexible way, with Register: for an Import that is not that of KMIP.
TransferOptions in_clear(const Session& s) {
    return {.allow_clear_material = true, .register_only = s.flexible()};
}

/// Makes a call to the second server.
template <typename Call>
auto there_go(const std::string& step, const Call& call) {
    try {
        return call();
    } catch (const Error& error) {
        throw Fail(step, error);
    }
}

/// The bytes of a key of the second server.
Bytes bytes_there(Client& client, const std::string& id) {
    const GetResponse got = there_go("Get in --to-host", [&] {
        return client.send(GetRequest{.unique_identifier = Id(id)});
    });
    const Item& block = kit::key_block_of(got.object);
    ensure(!block.empty() && kit::child(block, Tag::KeyWrappingData).empty(), [&] {
        return "Get in --to-host returned " + kit::describe(got.object);
    });
    return kit::block_bytes(block);
}

void several(Session& s, Second& there) {
    const std::string key = kit::active_aes(s, 256, kit::cipher_usage);
    const kit::Pair pair = signing_pair(s, CryptographicAlgorithm::EC, 256);
    const std::string secret = kit::register_object(
        s,
        kit::password_object(KeyFormatType::Raw, kit::text_bytes("a secret that is not a key")),
        Attributes().cryptographic_usage_mask(CryptographicUsageMask::DeriveKey));
    const Folder folder(s);
    const TransferReport report =
        moved(s, there.client, there.made, folder, {key, pair.private_id, pair.public_id, secret},
              in_clear(s));
    for (const auto& [id, type] :
         {std::pair(key, ObjectType::SymmetricKey), std::pair(secret, ObjectType::SecretData)}) {
        const Bytes bytes = kit::get_bytes_of(s, id, type);
        expect_same(bytes_there(there.client, in_target(report, id)), bytes);
    }
}

void a_second_run(Session& s, Second& there) {
    const std::string key = kit::active_aes(s, 256, kit::cipher_usage);
    const Folder folder(s);
    const TransferReport first =
        moved(s, there.client, there.made, folder, {key}, in_clear(s));
    const TransferReport again =
        moved(s, there.client, there.made, folder, {key}, in_clear(s));
    ensure(
        again.objects[0].outcome == TransferOutcome::AlreadyThere &&
            in_target(again, key) == in_target(first, key),
        [&] {
            return std::format(
                "the second time the key is {}", outcome_name(again.objects[0].outcome));
        });
}

void goes_wrapped(Session& s, Second& there) {
    const auto aes = CryptographicAlgorithm::AES;
    const Item object = kit::symmetric_key(local(s, local_random, std::size_t{32}), aes, 256);
    const Attributes attributes =
        kit::key_attributes(aes, 256, kit::wrap_usage)
            .cryptographic_parameters(kit::mode(aes, BlockCipherMode::AESKeyWrapPadding));
    const std::string here = kit::register_object(s, object, attributes);
    kit::activate(s, here);
    const std::string name = s.name();
    const std::string wrapping = there_go("Register in --to-host", [&] {
        return there.client.register_object(object)
            .attributes(Attributes(attributes).name(name))
            .send()
            .unique_identifier.text;
    });
    there.made.push_back(wrapping);
    there_go("Activate in --to-host", [&] {
        return there.client.send(ActivateRequest{.unique_identifier = Id(wrapping)});
    });

    const std::string key = kit::active_aes(s, 256, kit::cipher_usage);
    const Folder folder(s);
    const TransferReport report =
        moved(s, there.client, there.made, folder, {key},
              {.wrapping_key_in_source = here,
               .wrapping_key_in_target = wrapping,
               .register_only = s.flexible()});
    const TransferredObject& object_moved = report.objects[0];
    ensure(object_moved.material == TransferMaterial::Wrapped, [&] {
        return std::format("the key went {}, not wrapped", material_name(object_moved.material));
    });
    // Not with Get: a server may keep it wrapped, and give it so.
    ensure(
        std::ranges::any_of(
            object_moved.compared,
            [](const std::string& what) { return what == "Digest" || what == "Use"; }),
        "nothing says that it is the same key");
}

void to_another(Session& s) {
    static constexpr const char* all_of_them[] = {
        "--to-host", "Create Key Pair", "Get", "Register", nullptr};
    // [transfer-servers/a-key-a-pair-and-a-secret]
    // In the other server the key decrypts what it encrypted here, the pair signs what is verified
    // here, and the secret is the same.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        AREA_SERVERS, "Transfer: a key, a pair and a secret to another server",
        "AES-256, a pair of P-256 and a password, in clear, and used in both",
        "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; "
        "here: Decrypt, Signature Verify",
        all_of_them, [](Session& x) { with_second(x, several); });
    // [transfer-servers/a-second-run-makes-nothing-again]
    // A second run, with the journal of the first, makes no object again.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        AREA_SERVERS, "Transfer: a second run makes nothing again",
        "AES-256, in clear, with the same journal",
        "Create; Activate; Get; in the other: Import or Register; and all of it again", TO_ANOTHER,
        [](Session& x) { with_second(x, a_second_run); });
    // [transfer-servers/a-key-that-goes-wrapped]
    // The key leaves this server wrapped with a key that both have, and never in clear.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check_if(
        AREA_SERVERS, "Transfer: a key that goes wrapped",
        "AES-256, with an AES-256 key that both servers have",
        "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import "
        "or Register (wrapped)",
        TO_ANOTHER, [](Session& x) { with_second(x, goes_wrapped); });
}

} // namespace

} // namespace kmipkit::verify

void checks_transfer(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    clouds(s);
    within(s);
    to_another(s);
}
