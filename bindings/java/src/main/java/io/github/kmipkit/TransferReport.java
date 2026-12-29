package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * What {@link Transfer#run} did: a copy, with nothing to close. Since 1.3.0.
 *
 * @param complete whether the run got to its end, every object is in the target
 *     (or would be, in a rehearsal) and the servers say nothing different of any;
 *     what was lost on the way, and what could not be compared, is in each object
 * @param stopped why the run stopped before its end, or null if it did not: a
 *     connection that was lost or a journal that could not be written, and then
 *     run it again; a source that gave in clear a key it was asked for wrapped,
 *     or that does not list all of its objects
 * @param dryRun whether it was a rehearsal
 * @param source the name the source was given
 * @param notes what there is to say of the run as a whole
 * @param objects each object, in the order they were moved
 * @param text the report for people
 * @param json the report as one JSON document
 * @param csv the table of identifiers, {@code
 *     source_id,target_id,object_type,name,outcome}, with a line for each object
 *     that is in the target, but for one with a zero character in an
 *     identifier; what a spreadsheet would run as a formula has a {@code '}
 *     before it
 */
public record TransferReport(boolean complete, String stopped, boolean dryRun, String source, List<String> notes,
                             List<TransferredObject> objects, String text, String json, String csv) {
    private static final StructLayout OBJECT = Structs.KMIP_TRANSFERRED_OBJECT;
    private static final long SOURCE_ID = Layouts.offset(OBJECT, "source_id");
    private static final long TARGET_ID = Layouts.offset(OBJECT, "target_id");
    private static final long OBJECT_TYPE = Layouts.offset(OBJECT, "object_type");
    private static final long NAME = Layouts.offset(OBJECT, "name");
    private static final long OUTCOME = Layouts.offset(OBJECT, "outcome");
    private static final long WAY = Layouts.offset(OBJECT, "way");
    private static final long MATERIAL = Layouts.offset(OBJECT, "material");
    private static final long REASON = Layouts.offset(OBJECT, "reason");
    private static final long LOST = Layouts.offset(OBJECT, "lost");
    private static final long COMPARED = Layouts.offset(OBJECT, "compared");
    private static final long NOT_COMPARED = Layouts.offset(OBJECT, "not_compared");

    /** Copies a report of the library, which the caller frees. */
    static TransferReport read(MemorySegment r) {
        List<String> notes = new ArrayList<>();
        for (long index = 0; index < Native.kmip_transfer_report_note_count(r); index++) {
            notes.add(Read.cText(Native.kmip_transfer_report_note(r, index)));
        }
        List<TransferredObject> objects = new ArrayList<>();
        for (long index = 0; index < Native.kmip_transfer_report_object_count(r); index++) {
            objects.add(object(Native.kmip_transfer_report_object(r, index)));
        }
        return new TransferReport(
            Native.kmip_transfer_report_complete(r),
            Read.cText(Native.kmip_transfer_report_stopped(r)),
            Native.kmip_transfer_report_dry_run(r),
            Read.cText(Native.kmip_transfer_report_source(r)),
            Collections.unmodifiableList(notes),
            Collections.unmodifiableList(objects),
            Read.cText(Native.kmip_transfer_report_text(r)),
            Read.cText(Native.kmip_transfer_report_json(r)),
            Read.cText(Native.kmip_transfer_report_csv(r)));
    }

    @SuppressWarnings("restricted")
    private static TransferredObject object(MemorySegment pointer) {
        MemorySegment o = pointer.reinterpret(OBJECT.byteSize());
        int way = o.get(JAVA_INT, WAY);
        int material = o.get(JAVA_INT, MATERIAL);
        String sourceId = Read.text(o, SOURCE_ID);
        return new TransferredObject(sourceId == null ? "" : sourceId, Read.text(o, TARGET_ID),
            Read.text(o, OBJECT_TYPE), Read.text(o, NAME), TransferOutcome.of(o.get(JAVA_INT, OUTCOME)),
            Read.text(o, REASON),
            way == 0 ? null : TransferWay.of(way), material == 0 ? null : TransferMaterial.of(material),
            Read.texts(o, LOST), Read.texts(o, COMPARED), Read.texts(o, NOT_COMPARED));
    }
}
