package io.github.kmipkit.agility;

/**
 * A policy that a central server gives ({@link CentralServer#policies}).
 *
 * @param name the name of the policy
 * @param uniqueIdentifier the <i>Unique Identifier</i> of the version it
 *     gives: the {@code object} of a {@link Delivery}
 */
public record PublishedPolicy(String name, String uniqueIdentifier) {}
