package io.github.kmipkit.agility;

/**
 * The options of {@link Guard#migrate(io.github.kmipkit.Client, String, String, MigrateOptions)}. From
 * 2.0.0 on.
 *
 * @param trial whether the new pair signs something of the library's own, and has it verified, before
 *     the name moves to it: turn it off if this program may not sign. Only pairs of Ed25519, Ed448,
 *     ML-DSA and SLH-DSA are tried
 */
public record MigrateOptions(boolean trial) {
    /** With the trial. */
    public MigrateOptions() {
        this(true);
    }
}
