package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import io.github.kmipkit.types.MessageExtension;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.List;
import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.Function;

/** What sending a request is, for a client, a pool and a batch alike. */
final class Sending {
    private Sending() {}

    /** A call of the library that fills an error: its status. */
    interface Checked {
        int call(Marshal marshal, MemorySegment error);
    }

    /** A call of the library that gives text: its status. */
    interface Texted {
        int call(Marshal marshal, MemorySegment text, MemorySegment error);
    }

    /** A call of the library that makes something: its status. */
    interface Making {
        int call(Marshal marshal, MemorySegment error, MemorySegment out);
    }

    /** What {@code making} made. */
    static MemorySegment checked(Making making) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(making.call(marshal, error, out), error);
            return out.get(java.lang.foreign.ValueLayout.ADDRESS, 0);
        }
    }

    /** Sends {@code request} on the client {@code client} and reads the response. */
    static <R extends Response> R send(MemorySegment client, Request<R> request, Call call) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment structure = request.write(marshal);
            MemorySegment response = marshal.sized(request.responseLayout());
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_send_with(
                client, request.operation(), structure, Call.write(marshal, call), response, error);
            try {
                KmipException.check(status, error);
                return request.read(response);
            } finally {
                // Accepts a structure the call did not fill.
                Native.kmip_response_free(response);
            }
        }
    }

    /**
     * Reads the answer of a <em>Poll</em> as the response of {@code operation}, in {@code version}.
     */
    static <R extends Response> R fromPoll(
            PollResponse polled, int operation, KmipVersion version, StructLayout layout,
            Function<MemorySegment, R> read) {
        Objects.requireNonNull(polled, "polled");
        try (Marshal marshal = new Marshal()) {
            StructLayout poll = PollResponse.LAYOUT;
            MemorySegment given = marshal.sized(poll);
            polled.write(marshal, given);
            marshal.items(given, Layouts.offset(poll, "unread_attributes"), polled.unreadAttributes());
            marshal.items(given, Layouts.offset(poll, "message_extensions"), items(polled.messageExtensions()));
            marshal.bytes(given, Layouts.offset(poll, "raw_ttlv"), polled.rawTtlv());
            marshal.bytes(given, Layouts.offset(poll, "raw_json"), polled.rawJson());
            marshal.bytes(given, Layouts.offset(poll, "raw_xml"), polled.rawXml());
            MemorySegment response = marshal.sized(layout);
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_from_poll(given, operation, version.number(), response, error);
            try {
                KmipException.check(status, error);
                return read.apply(response);
            } finally {
                Native.kmip_response_free(response);
            }
        }
    }

    /** Reads the payload of a request, an item, as that of {@code operation} in {@code version}. */
    static <R> R requestOf(
            Item payload, int operation, KmipVersion version, StructLayout layout, Function<MemorySegment, R> read) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment request = marshal.sized(layout);
            MemorySegment owner = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_request_from_item(
                operation, marshal.cItem(payload), version.number(), request, owner, error), error);
            try {
                return read.apply(request);
            } finally {
                Native.kmip_owner_free(owner.get(ADDRESS, 0));
            }
        }
    }

    /** Reads the payload of a response, an item, as that of {@code operation} in {@code version}. */
    static <R> R responseOf(
            Item payload, int operation, KmipVersion version, StructLayout layout, Function<MemorySegment, R> read) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment response = marshal.sized(layout);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_response_from_item(
                operation, marshal.cItem(payload), version.number(), response, error), error);
            try {
                return read.apply(response);
            } finally {
                Native.kmip_response_free(response);
            }
        }
    }

    /** The payload of a response of {@code operation}, which {@code write} writes, as an item. */
    static Item item(
            int operation, KmipVersion version, StructLayout layout, BiConsumer<Marshal, MemorySegment> write) {
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment response = marshal.sized(layout);
            write.accept(marshal, response);
            MemorySegment item = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_response_to_item(operation, response, version.number(), item, error), error);
            return Item.owned(item.get(ADDRESS, 0), "the response");
        }
    }

    static void validate(Checked check) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(check.call(marshal, error), error);
        }
    }

    static String preview(Texted preview) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment text = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(preview.call(marshal, text, error), error);
            return Read.ownedText(text.get(ADDRESS, 0));
        }
    }

    /** The items of the <em>Message Extensions</em> a program gives. */
    static List<Item> items(List<MessageExtension> extensions) {
        return extensions.stream().map(MessageExtension::item).toList();
    }
}
