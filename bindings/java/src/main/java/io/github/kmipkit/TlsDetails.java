package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.Optional;
import java.util.function.IntFunction;

/**
 * What TLS agreed on for a connection: the version, the cipher suite and the
 * key exchange group ({@link Client#tlsDetails()}, {@link AsyncPool#tlsDetails()}). A program checks with it
 * that a server accepted what was asked of it, such as a post-quantum group
 * ({@link ClientOptions#groups(String)}).
 *
 * @param version the version, as OpenSSL names it: {@code "TLSv1.3"},
 *     {@code "TLSv1.2"}
 * @param cipherSuite the cipher suite, by its OpenSSL name
 *     ({@code "TLS_AES_256_GCM_SHA384"})
 * @param group the key exchange group, by its name in the IANA registry of
 *     TLS Supported Groups ({@code "X25519MLKEM768"}, {@code "x25519"},
 *     {@code "secp256r1"}), the name {@link ClientOptions#groups(String)}
 *     takes; a group without a name there is its number ({@code "0x11ee"}).
 *     Empty when the key exchange used no group (TLS 1.2 with RSA key
 *     transport or finite-field Diffie-Hellman)
 */
public record TlsDetails(String version, Optional<String> cipherSuite, Optional<String> group) {
    /** What {@code copy}, a function of the library, says of each detail; empty without a version. */
    static Optional<TlsDetails> read(IntFunction<MemorySegment> copy) {
        String version = Read.ownedText(copy.apply(Abi.TLS_DETAIL_VERSION));
        return version == null ? Optional.empty() : Optional.of(new TlsDetails(version,
            Optional.ofNullable(Read.ownedText(copy.apply(Abi.TLS_DETAIL_CIPHER_SUITE))),
            Optional.ofNullable(Read.ownedText(copy.apply(Abi.TLS_DETAIL_GROUP)))));
    }

    /** What a transport of the program says, in its C structure. */
    static void write(Optional<TlsDetails> details, Marshal marshal, MemorySegment structure, StructLayout layout) {
        if (details.isPresent()) {
            TlsDetails tls = details.get();
            structure.set(ADDRESS, Layouts.offset(layout, "tls_version"), marshal.cText(tls.version));
            structure.set(ADDRESS, Layouts.offset(layout, "tls_cipher_suite"),
                marshal.cText(tls.cipherSuite.orElse(null)));
            structure.set(ADDRESS, Layouts.offset(layout, "tls_group"), marshal.cText(tls.group.orElse(null)));
        }
    }
}
