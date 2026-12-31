package io.github.kmipkit;

import java.util.List;

/**
 * What {@link Client#findByName(String)} found: nothing ({@code all} is empty), one
 * object ({@code one}), or several, among which the program chooses. From 2.0.0 on.
 *
 * @param one the object, only if exactly one has the name. Null is not that there is
 *     none: that is an empty {@code all}
 * @param all every object that the server gave
 */
public record Found(Id one, List<Id> all) {
    /** The list is a copy. */
    public Found {
        all = List.copyOf(all);
    }
}
