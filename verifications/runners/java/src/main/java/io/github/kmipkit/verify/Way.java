package io.github.kmipkit.verify;

/**
 * How the library behaves in a check. Every check is tried the standard way
 * first, and the flexible way only if that does not pass.
 */
public enum Way {
    /** The library as it is by default: what KMIP says and nothing else. */
    STANDARD,
    /**
     * With the options it has to adapt to a server turned on: enumerations in
     * hexadecimal in JSON and XML, the attributes of a response that cannot be
     * read kept instead of failing, and the items of the product --vendor
     * names, by name. With --profile, the settings of that profile instead.
     */
    FLEXIBLE
}
