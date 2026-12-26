package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;

import java.lang.foreign.MemorySegment;
import java.util.Optional;

/**
 * Whether OpenSSL's FIPS module is in use by the library, and which
 * ({@link Kmip#fipsState()}): facts that OpenSSL gives. It does not say that the
 * program complies with FIPS 140, which no program can know of itself: a
 * certificate is of one version of a module, on the platforms it was tested on
 * (docs/fips.md).
 *
 * @param inUse whether what the library asks of OpenSSL goes to the FIPS
 *     module: both {@code fipsByDefault} and {@code providerLoaded}
 * @param openSslVersion the OpenSSL that this is about
 *     ({@link Kmip#openSslVersion()}); its version is not that of the module
 * @param fipsByDefault whether the default properties of OpenSSL ask for
 *     {@code fips=yes}
 * @param providerLoaded whether a provider with the name {@code fips} is
 *     loaded and active
 * @param providerName the name that provider gives itself
 *     ({@code "OpenSSL FIPS Provider"}); empty if it is not loaded, or does not
 *     say
 * @param providerVersion the version that provider gives itself
 *     ({@code "3.5.9"}), the one to look for in a certificate; empty if it is
 *     not loaded, or does not say
 */
public record FipsState(boolean inUse, String openSslVersion, boolean fipsByDefault, boolean providerLoaded,
        Optional<String> providerName, Optional<String> providerVersion) {
    /** What the library says now. */
    static FipsState read() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment byDefault = marshal.allocate(JAVA_BOOLEAN);
            MemorySegment loaded = marshal.allocate(JAVA_BOOLEAN);
            MemorySegment name = marshal.pointer();
            MemorySegment version = marshal.pointer();
            boolean inUse = Native.kmip_copy_fips_state(byDefault, loaded, name, version);
            return new FipsState(inUse, Kmip.openSslVersion(), byDefault.get(JAVA_BOOLEAN, 0),
                loaded.get(JAVA_BOOLEAN, 0), Optional.ofNullable(Read.ownedText(name.get(ADDRESS, 0))),
                Optional.ofNullable(Read.ownedText(version.get(ADDRESS, 0))));
        }
    }
}
