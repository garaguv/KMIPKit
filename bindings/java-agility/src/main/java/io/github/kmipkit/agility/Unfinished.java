package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import java.io.Serializable;
import java.util.List;

/**
 * The keys of a migration {@link Guard#migrate} does not go on with
 * ({@link AgilityException#UNFINISHED}).
 *
 * @param named the <em>Active</em> key with the name; null if none has it
 * @param replaced those that <strong>have the data, and are not to be
 *     destroyed</strong>; empty if they are not known
 * @param waiting the new ones, which wait for the name
 */
public record Unfinished(Id named, List<Id> replaced, List<Id> waiting) implements Serializable {}
