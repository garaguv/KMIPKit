package io.github.kmipkit;

import java.util.List;

/**
 * What became of an object of the source ({@link TransferReport#objects}). A
 * text that there is not is null; a list is never null. Since 1.3.0.
 *
 * @param sourceId its <em>Unique Identifier</em> in the source; empty if it has
 *     a zero character, and {@code reason} says so
 * @param targetId that in the target, or null if it is not there, or if it has
 *     a zero character, and {@code reason} says so
 * @param objectType its <em>Object Type</em>, by its name in KMIP, or null
 * @param name its first <em>Name</em>, or null
 * @param outcome what happened to it
 * @param reason why it was not moved, or differs, or null
 * @param way how it is made in the target, or null if it did not get there
 * @param material how its material travels, or null if it did not get there
 * @param lost what the target does not have of it, each with its reason
 * @param compared what both servers say the same of; only {@code Digest} and
 *     {@code Use} say that it is the same key
 * @param notCompared what could not be compared, and why
 */
public record TransferredObject(String sourceId, String targetId, String objectType, String name,
                                TransferOutcome outcome, String reason, TransferWay way, TransferMaterial material,
                                List<String> lost, List<String> compared, List<String> notCompared) {}
