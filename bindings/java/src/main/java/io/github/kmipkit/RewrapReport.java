package io.github.kmipkit;

import java.nio.file.Path;
import java.util.Map;

/**
 * What {@link Envelope#rewrapFiles} did ({@code kmip_rewrap_report} in C).
 *
 * @param rewrapped how many files this run rewrapped
 * @param already how many were already under the envelope's key
 * @param failed each file that failed, in order, with its error (one given twice is here once, with its
 *     last); it was left as it was, unless the error says that it was replaced
 */
public record RewrapReport(long rewrapped, long already, Map<Path, KmipException> failed) {}
