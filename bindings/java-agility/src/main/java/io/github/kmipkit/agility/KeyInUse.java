package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import io.github.kmipkit.Left;
import java.util.List;

/**
 * What {@link Guard#keyOrCreate} gives. From 2.0.0 on.
 *
 * @param key the <em>Unique Identifier</em> of the key, <em>Active</em> and compared with the recipe; as the server
 *     wrote it ({@link Id#reference} if as a <em>Reference</em> of KMIP 3.0)
 * @param created whether this call made it
 * @param left what this call may have made besides, when its <em>Create</em> had no answer and the key of
 *     another was found; empty if nothing
 */
public record KeyInUse(Id key, boolean created, List<Left> left) {}
