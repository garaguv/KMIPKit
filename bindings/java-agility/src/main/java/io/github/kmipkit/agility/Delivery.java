package io.github.kmipkit.agility;

import java.util.Locale;
import java.util.Map;

/**
 * The last version of a policy that a central server sent to a program, and
 * its answer ({@link ClientReport#deliveries}).
 *
 * @param policy the name of the policy
 * @param object the <i>Unique Identifier</i> of the version sent, the
 *     {@code version} of that policy in {@link CentralServer#status}
 * @param answer what the program answered
 * @param why why, unless it is {@link Answer#APPLIED}: then null. The program
 *     may have written it: escape its control characters before a terminal or
 *     a log sees it
 */
public record Delivery(String policy, String object, Answer answer, String why) {
    /** What a program answered when it was sent a version of a policy. */
    public enum Answer {
        /** It is in force there. */
        APPLIED,
        /** It refused it: invalid, not signed, older than the version in force, or below its floor. */
        REFUSED,
        /** It could not be sent, or the answer read: the connection ended. */
        FAILED,
        /** The policy is no longer given to it, and it keeps it: signatures, or another policy needs it. */
        KEPT,
        /** An answer of a newer library that this package does not know. */
        OTHER
    }

    static Delivery of(Map<?, ?> delivery) {
        Answer answer = switch ((String) delivery.get("answer")) {
            case "applied" -> Answer.APPLIED;
            case "refused" -> Answer.REFUSED;
            case "failed" -> Answer.FAILED;
            case "kept" -> Answer.KEPT;
            default -> Answer.OTHER;
        };
        return new Delivery((String) delivery.get("policy"), (String) delivery.get("object"), answer,
            (String) delivery.get("why"));
    }

    /** It as the library's JSON has it. */
    Map<String, Object> written() {
        return Json.object("policy", policy, "object", object,
            "answer", answer.name().toLowerCase(Locale.ROOT), "why", why);
    }
}
