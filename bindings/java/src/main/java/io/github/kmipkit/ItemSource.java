package io.github.kmipkit;

/**
 * What can be given where an {@link Item} is asked for: an item, or a structure
 * of KMIP by its fields ({@code io.github.kmipkit.types}), whose item is made
 * when it is given.
 *
 * <pre>{@code
 * client.revoke(id, new RevocationReason().code(RevocationReasonCode.SUPERSEDED)).send();
 * }</pre>
 *
 * <p>From 2.0.0 on.
 */
public sealed interface ItemSource permits Item, KmipStructure {
    /**
     * Its item.
     *
     * @return the item
     * @throws KmipException if it is a structure whose fields cannot be one
     */
    Item item();
}
