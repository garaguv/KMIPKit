package io.github.kmipkit.verify;

import io.github.kmipkit.Client;
import io.github.kmipkit.KmipVersion;

/** One way of talking to the server: every check runs once per configuration. */
public record Config(KmipVersion version, Transport transport) {
    /** "2.1 TTLV/TLS". */
    public String label() {
        return version + " " + transport.label();
    }

    /**
     * Connects in this configuration, changed as {@code reach} says, with the
     * library behaving the way asked.
     */
    public Client connect(Way way, Reach reach) {
        return transport.connect(version, way, reach);
    }
}
