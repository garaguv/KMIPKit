package io.github.kmipkit;

import java.util.List;

/**
 * What a server keeps of how long and how well an object has to protect
 * ({@link Client#getProtection(String)}). Null is that it does not say it, unless it is in {@code unread}. That it
 * says it is not that it does something with it. From 2.0.0 on.
 *
 * @param period <em>Protection Period</em>, in seconds, from 0 to 2<sup>32</sup>-1; a year of
 *     {@link CreateCall#protectedFor(int, int) protectedFor} has 31,557,600
 * @param level <em>Protection Level</em>: a value of {@link io.github.kmipkit.spec.ProtectionLevel}
 * @param quantumSafe <em>Quantum Safe</em>
 * @param unread the tags of those of the three that the server gave and could not be read, since
 *     they are not of the type that KMIP says; {@link Client#getAttributes(String)} has them as they came
 */
public record Protection(Long period, Integer level, Boolean quantumSafe, List<Integer> unread) {

    /** Makes the list its own: it cannot be changed afterwards. */
    public Protection {
        unread = List.copyOf(unread);
    }
}
