package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.List;
import java.util.Objects;

/**
 * How a {@link Transfer} is done. It has to say what is moved, {@link
 * #everything} or {@link #only}; and secret material is not, by default: say how it may travel with
 * {@link #wrappingKey} or {@link #allowClearMaterial}. Since 1.3.0.
 */
public final class TransferOptions {
    private static final StructLayout LAYOUT = Structs.KMIP_TRANSFER_OPTIONS;
    private static final long DRY_RUN = Layouts.offset(LAYOUT, "dry_run");
    private static final long ALLOW_CLEAR_MATERIAL = Layouts.offset(LAYOUT, "allow_clear_material");
    private static final long REGISTER_ONLY = Layouts.offset(LAYOUT, "register_only");
    private static final long CHECK_USE = Layouts.offset(LAYOUT, "check_use");
    private static final long WRAPPING_KEY_IN_SOURCE = Layouts.offset(LAYOUT, "wrapping_key_in_source");
    private static final long WRAPPING_KEY_IN_TARGET = Layouts.offset(LAYOUT, "wrapping_key_in_target");
    private static final long EVERYTHING = Layouts.offset(LAYOUT, "everything");
    private static final long ONLY = Layouts.offset(LAYOUT, "only");

    private boolean dryRun;
    private boolean everything;
    private boolean allowClearMaterial;
    private boolean registerOnly;
    private boolean checkUse;
    private String wrappingKeyInSource;
    private String wrappingKeyInTarget;
    private List<String> only;

    /** Nothing said yet: a transfer needs {@link #everything} or {@link #only}. */
    public TransferOptions() {}

    /**
     * A rehearsal: asks both servers and says what would happen to each object.
     * Nothing is written in either, nor is the journal written. Default: false.
     *
     * @param dryRun whether it is a rehearsal
     * @return this
     */
    public TransferOptions dryRun(boolean dryRun) {
        this.dryRun = dryRun;
        return this;
    }

    /**
     * All that the client of the source can see. Either this or {@link #only} has
     * to be given, and not both. Default: false. From 2.0.0 on.
     *
     * @param everything whether it moves all
     * @return this
     */
    public TransferOptions everything(boolean everything) {
        this.everything = everything;
        return this;
    }

    /**
     * Only these objects, by their <em>Unique Identifier</em> in the source; an
     * empty list moves none. Default: null, and then {@link #everything} is needed.
     *
     * @param ids the identifiers, or null for none said
     * @return this
     */
    public TransferOptions only(List<String> ids) {
        this.only = ids == null ? null : List.copyOf(ids);
        return this;
    }

    /**
     * The key that wraps the others on the way: the same AES key, Active in both
     * servers. Default: none, and then nothing secret is moved unless {@link
     * #allowClearMaterial} says so.
     *
     * @param inSource its <em>Unique Identifier</em> in the source
     * @param inTarget its <em>Unique Identifier</em> in the target
     * @return this
     */
    public TransferOptions wrappingKey(String inSource, String inTarget) {
        this.wrappingKeyInSource = Objects.requireNonNull(inSource, "inSource");
        this.wrappingKeyInTarget = Objects.requireNonNull(inTarget, "inTarget");
        return this;
    }

    /**
     * Lets secret material pass in clear through the memory of this process,
     * where it cannot go wrapped. Default: false, and such an object is not moved.
     *
     * @param allow whether it may
     * @return this
     */
    public TransferOptions allowClearMaterial(boolean allow) {
        this.allowClearMaterial = allow;
        return this;
    }

    /**
     * Uses <em>Register</em> also if the target has <em>Import</em>. Default: false.
     *
     * @param registerOnly whether it does
     * @return this
     */
    public TransferOptions registerOnly(boolean registerOnly) {
        this.registerOnly = registerOnly;
        return this;
    }

    /**
     * Uses each key: the target encrypts or signs, and the key of the source
     * decrypts or verifies. Default: false.
     *
     * @param checkUse whether it does
     * @return this
     */
    public TransferOptions checkUse(boolean checkUse) {
        this.checkUse = checkUse;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment o = marshal.sized(LAYOUT);
        o.set(JAVA_BOOLEAN, DRY_RUN, dryRun);
        o.set(JAVA_BOOLEAN, EVERYTHING, everything);
        o.set(JAVA_BOOLEAN, ALLOW_CLEAR_MATERIAL, allowClearMaterial);
        o.set(JAVA_BOOLEAN, REGISTER_ONLY, registerOnly);
        o.set(JAVA_BOOLEAN, CHECK_USE, checkUse);
        marshal.text(o, WRAPPING_KEY_IN_SOURCE, wrappingKeyInSource, "TransferOptions.wrappingKey");
        marshal.text(o, WRAPPING_KEY_IN_TARGET, wrappingKeyInTarget, "TransferOptions.wrappingKey");
        marshal.texts(o, ONLY, only, "TransferOptions.only");
        return o;
    }
}
