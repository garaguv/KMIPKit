package io.github.kmipkit.verify;

import java.util.List;

/**
 * One check, in one configuration.
 *
 * @param area the table
 * @param row the row of the table: an operation, an algorithm...
 * @param variant what is tried for that row
 * @param sent the requests of the check, for the detail list
 * @param config where it ran
 * @param outcome what it found
 * @param notes facts worth showing next to the outcome
 */
public record Record(Area area, String row, String variant, String sent, Config config, Outcome outcome,
        List<String> notes) {
    public Record {
        notes = List.copyOf(notes);
    }
}
