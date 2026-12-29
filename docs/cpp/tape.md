# The keys of tapes, in C++

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

`Tape` has three functions. They ask nothing of the KMS: two of them give a list of attributes, to
which the program adds the rest of the request. To make the key:

```cpp
// The KAD is what the program writes on the tape: in LTO-6, at most 32 bytes that the drive does
// not authenticate, and 60 that it does. Here there are none of these.
kmipkit::Id create_for_tape(kmipkit::Client& client, std::span<const std::uint8_t> kad,
                            std::string_view barcode) {
    using Mask = kmipkit::spec::CryptographicUsageMask;
    kmipkit::CreateRequest request{};
    request.object_type = kmipkit::spec::ObjectType::SymmetricKey;
    request.attributes =
        kmipkit::Tape::attributes_to_create(kmipkit::TapeFormat::Lto6, kad, {}, barcode)
            .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
            .cryptographic_length(256)
            .usage(Mask::Encrypt | Mask::Decrypt);
    return client.create(request).unique_identifier;
}
```

When the tape is back in the drive, its KAD finds the key:

```cpp
kmipkit::Id key_of_tape(kmipkit::Client& client, std::span<const std::uint8_t> kad) {
    kmipkit::LocateRequest request{};
    request.attributes = kmipkit::Tape::attributes_to_locate(kmipkit::TapeFormat::Lto6, kad, {});
    const auto keys = client.locate(request).unique_identifiers;
    if (keys.size() != 1) {
        throw std::runtime_error(std::to_string(keys.size()) + " keys for this tape");
    }
    return keys.front();
}
```

| Function | What it gives |
|---|---|
| `Tape::attributes_to_create(format, unauthenticated_kad, authenticated_kad, barcode)` | The *Alternative Name* and the *Application Specific Information* |
| `Tape::attributes_to_locate(format, unauthenticated_kad, authenticated_kad)` | Only the second |
| `Tape::key_identifier(format, unauthenticated_kad, authenticated_kad)` | The text that the second has: for a log, or for the table of tapes of the program |

`TapeFormat` is `Lto`, `Lto4`, `Lto5`, `Lto6` or `Lto7` ([the formats](../tape.md#the-formats)). They
are in `kmipkit/tape.hpp`, which `kmipkit/kmipkit.hpp` includes.

| Error | What happened |
|---|---|
| `InvalidArgumentError` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

[The example](../../bindings/cpp/examples/tape.cpp) makes the key of a tape and finds it.
