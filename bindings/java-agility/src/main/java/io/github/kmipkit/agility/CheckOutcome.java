package io.github.kmipkit.agility;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What a program answered to a check, or why there is no answer.
 *
 * @param state how it answered
 * @param connections with {@link State#CHECKED}, its KMSs, each apart; else none
 * @param why with {@link State#INVALID} and {@link State#FAILED}, why; else null
 */
public record CheckOutcome(State state, List<KmsCheck> connections, String why) {
    /** How a program answered. */
    public enum State {
        /** It checked its KMSs. */
        CHECKED,
        /** It registered no connection to check. */
        NO_CONNECTIONS,
        /**
         * It cannot read the policy, which is valid for the server (another
         * version of the library).
         */
        INVALID,
        /** It does not know how to check. */
        UNSUPPORTED,
        /** The server knows the program, and it has no connection that listens now. */
        NOT_CONNECTED,
        /** It did not answer in time, or its connection ended. */
        NO_ANSWER,
        /**
         * It refused the question, its answer cannot be read, or it has no
         * line in {@code clients.yaml} any more and was not asked.
         */
        FAILED,
        /** A state of a newer library that this package does not know yet. */
        OTHER;

        static State of(String word) {
            return switch (word) {
                case "checked" -> CHECKED;
                case "no connections" -> NO_CONNECTIONS;
                case "invalid" -> INVALID;
                case "unsupported" -> UNSUPPORTED;
                case "not connected" -> NOT_CONNECTED;
                case "no answer" -> NO_ANSWER;
                case "failed" -> FAILED;
                default -> OTHER;
            };
        }
    }

    static CheckOutcome of(Map<?, ?> json) {
        List<KmsCheck> connections = json.get("connections") instanceof List<?> checked
            ? checked.stream().map(kms -> KmsCheck.of((Map<?, ?>) kms)).toList() : List.of();
        return new CheckOutcome(State.of((String) json.get("state")), connections, (String) json.get("why"));
    }

    /** It as the library's JSON has it. */
    Map<String, Object> written() {
        Map<String, Object> json = Json.object("state", state.name().toLowerCase(Locale.ROOT).replace('_', ' '));
        if (state == State.CHECKED) {
            json.put("connections", connections.stream().map(KmsCheck::written).toList());
        }
        if (why != null) {
            json.put("why", why);
        }
        return json;
    }
}
