package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.util.Optional;

/**
 * How a request was written that the server refused
 * ({@link KmipException#sent()}): what tells whether a setting of the
 * connection may be why. From 1.6.0 on.
 *
 * @param operation the operation refused ({@link io.github.kmipkit.spec.Operation}, or the
 *     number of a vendor's); 0 if it is not known
 * @param encoding the encoding of the connection; empty if it is not known
 * @param settings the settings that wrote the request: the call's, then the
 *     connection's, then its profile's. What none says is the standard's
 * @param profile the profile of the connection, if it has one
 */
public record Sent(int operation, Optional<Encoding> encoding, Settings settings, Optional<Profile> profile) {
    private static final long OPERATION = Layouts.offset(Structs.KMIP_SENT, "operation");
    private static final long ENCODING = Layouts.offset(Structs.KMIP_SENT, "encoding");
    private static final long SETTINGS = Layouts.offset(Structs.KMIP_SENT, "settings");
    private static final long PROFILE = Layouts.offset(Structs.KMIP_SENT, "profile");

    /** A copy of what the error says, or null. */
    @SuppressWarnings("restricted") // structures of the error, read while it is there
    static Sent of(MemorySegment error) {
        MemorySegment pointer = Native.kmip_error_sent(error);
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        MemorySegment sent = pointer.reinterpret(Structs.KMIP_SENT.byteSize());
        MemorySegment profile = sent.get(ADDRESS, PROFILE);
        return new Sent(sent.get(JAVA_INT, OPERATION), Encoding.known(sent.get(JAVA_INT, ENCODING)),
            Settings.read(sent.get(ADDRESS, SETTINGS).reinterpret(Structs.KMIP_SETTINGS.byteSize())),
            profile.equals(MemorySegment.NULL) ? Optional.empty() : Optional.of(new Profile(profile)));
    }
}
