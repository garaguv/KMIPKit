package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * Something that is not as it should be after a {@link Guard#rotate},
 * a {@link Guard#migrate} or a {@link Certificates#renew}, although the new
 * key or certificate was made.
 *
 * @param kind what it is, for a program to decide by
 * @param message the same in words, with the identifier of the key; text of
 *     a server: escape its control characters before a terminal sees it
 */
public record RotationProblem(Kind kind, String message) {
    /** The problems the library's JSON says. */
    static List<RotationProblem> all(Map<?, ?> json) {
        return ((List<?>) json.get("problems")).stream()
            .map(problem -> (Map<?, ?>) problem)
            .map(problem -> new RotationProblem(
                Kind.of((String) problem.get("kind")), (String) problem.get("message")))
            .toList();
    }

    /** What a problem is. */
    public enum Kind {
        /**
         * A new key does not have the name: another program rotated the key
         * first, or the server does not move names. A migration that
         * stopped before its end always has it: call it again.
         */
        NAME_NOT_MOVED,
        /** A new key is not <em>Active</em>, and does not wait for an <em>Offset</em>. */
        NOT_ACTIVE,
        /** A date of a new key ends its use, or will before its next rotation. */
        DATES,
        /**
         * With an <em>Offset</em>, a replaced key was not left
         * <em>Active</em>: no key protects data until it passes.
         */
        REPLACED_NOT_ACTIVE,
        /** A new key does not have the mark of the policies in force. */
        NOT_MARKED,
        /** Something could not be read, so it is not known to be right. */
        UNREAD,
        /**
         * The server made a key that is not what the recipe says, or
         * answered with the one to replace. A rotation neither activates nor
         * marks it; a migration does not move the name to it.
         */
        NOT_AS_RECIPE,
        /**
         * Of a migration: the links between the two keys could not be
         * written, or one has another: another program replaces the key too.
         * The name was not moved.
         */
        NOT_LINKED,
        /** Of a migration: the replaced key has other names, which lead to it. */
        OTHER_NAMES,
        /**
         * Of a renewal: the new certificate is not for the subject, the names
         * or the key it had to be, or the server answered with the one to
         * replace. Do not install it. From 1.3.0 on.
         */
        NOT_AS_REPLACED,
        /**
         * Of a migration: the trial of the new pair could not be made, as when the
         * program may not sign ({@link MigrateOptions#trial()}). The name was not
         * moved. From 2.0.0 on.
         */
        NOT_TRIED,
        /**
         * Of a migration: in the trial, the server did not say <em>Valid</em> of what
         * the new pair signed, or said it of another text. The name was not moved.
         * From 2.0.0 on.
         */
        WRONG_ANSWER,
        /** A kind of a newer library that this package does not know. */
        OTHER;

        static Kind of(String word) {
            return switch (word) {
                case "name not moved" -> NAME_NOT_MOVED;
                case "not active" -> NOT_ACTIVE;
                case "dates" -> DATES;
                case "replaced not active" -> REPLACED_NOT_ACTIVE;
                case "not marked" -> NOT_MARKED;
                case "unread" -> UNREAD;
                case "not as recipe" -> NOT_AS_RECIPE;
                case "not linked" -> NOT_LINKED;
                case "other names" -> OTHER_NAMES;
                case "not as replaced" -> NOT_AS_REPLACED;
                case "not tried" -> NOT_TRIED;
                case "wrong answer" -> WRONG_ANSWER;
                default -> OTHER;
            };
        }
    }
}
