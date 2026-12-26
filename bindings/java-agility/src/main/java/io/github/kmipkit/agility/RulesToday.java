package io.github.kmipkit.agility;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Whether the rules in force would allow a key to be made today.
 *
 * @param answer what they say
 * @param policy with {@link Answer#REFUSED}, the policy; else null
 * @param rule with {@link Answer#REFUSED}, its rule; else null
 * @param why why it is refused, or what is not known; null if it is allowed
 */
public record RulesToday(Answer answer, String policy, String rule, String why) {
    /** What the rules say. */
    public enum Answer {
        /** It could be made today. */
        ALLOWED,
        /** A rule refuses it. */
        REFUSED,
        /**
         * Something is not known; or an answer of a newer library that this
         * package does not know.
         */
        UNKNOWN,
        /** They were not asked, in an inventory without policies ({@link Inventory#read}). From 1.4.0 on. */
        NOT_ASKED
    }

    /** What {@link #of} reads. */
    Map<String, Object> json() {
        Map<String, Object> json = new HashMap<>();
        json.put("rules", answer.name().toLowerCase(Locale.ROOT).replace('_', ' '));
        json.put("policy", policy);
        json.put("rule", rule);
        json.put("why", why);
        return json;
    }

    static RulesToday of(Map<?, ?> json) {
        if (json == null) {
            return new RulesToday(Answer.NOT_ASKED, null, null, null);
        }
        Answer answer = switch ((String) json.get("rules")) {
            case "allowed" -> Answer.ALLOWED;
            case "refused" -> Answer.REFUSED;
            default -> Answer.UNKNOWN;
        };
        return new RulesToday(answer, (String) json.get("policy"), (String) json.get("rule"),
            (String) json.get("why"));
    }
}
