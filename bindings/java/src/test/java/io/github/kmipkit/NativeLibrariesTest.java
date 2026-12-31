package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** Which library the jar's own is, and where it is copied: without a jar that has them. */
class NativeLibrariesTest {
    @Test
    void thePlatformIsNamedAsTheRelease() {
        assertEquals("linux-x86_64", InternalNativeLibraries.platform("Linux", "amd64"));
        assertEquals("linux-aarch64", InternalNativeLibraries.platform("Linux", "aarch64"));
        assertEquals("macos-arm64", InternalNativeLibraries.platform("Mac OS X", "aarch64"));
        assertEquals("macos-x86_64", InternalNativeLibraries.platform("Mac OS X", "x86_64"));
        assertEquals("windows-x86_64", InternalNativeLibraries.platform("Windows 11", "amd64"));
        assertNull(InternalNativeLibraries.platform("Windows 11", "aarch64"));
        assertNull(InternalNativeLibraries.platform("FreeBSD", "amd64"));
    }

    @Test
    void onWindowsTheDirectoriesOfPathAreNotSearched() {
        // What the JVM puts in java.library.path when it is not given: its
        // own, System32, those of PATH and ".".
        List<String> before = List.of("C:\\jdk\\bin", "C:\\Windows\\Sun\\Java\\bin", "C:\\Windows\\system32",
            "C:\\Windows");
        List<String> property = new ArrayList<>(before);
        property.addAll(List.of("C:\\WINDOWS\\system32", "C:\\Tools\\", "c:/apps/bin", "C:\\jdk\\bin", "."));
        String path = "C:\\WINDOWS\\system32;\"c:\\tools\";C:\\Apps\\Bin\\;C:\\jdk\\bin;.";
        assertEquals(before, InternalNativeLibraries.withoutPath(path, property));
        assertEquals(property, InternalNativeLibraries.withoutPath(null, property));
        // One that the program gives is searched, also if PATH has it.
        assertEquals(List.of("C:\\tools"), InternalNativeLibraries.withoutPath(path, List.of("C:\\tools")));
    }

    @Test
    void theFileOfTheAbiIsLookedForFirst() {
        assertEquals(List.of("libkmipkit_c.so.7", "libkmipkit_c.so"), InternalNativeLibraries.fileNames("libkmipkit_c.so", 7));
        assertEquals(List.of("libkmipkit_c.7.dylib", "libkmipkit_c.dylib"),
            InternalNativeLibraries.fileNames("libkmipkit_c.dylib", 7));
        assertEquals(List.of("kmipkit_c.dll"), InternalNativeLibraries.fileNames("kmipkit_c.dll", 7));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void onMacosAProgramWithMoreRightsLoadsOnlyFromADirectoryOfRoot(@TempDir Path directory) throws IOException {
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertFalse(InternalNativeLibraries.trusted(directory));
        assertFalse(InternalNativeLibraries.trusted(directory.resolve("nothing")));
        assertTrue(InternalNativeLibraries.trusted(Path.of("/usr")));
        List<String> given = List.of("/usr", directory.toString());
        assertEquals(List.of("/usr", directory.toString(), "/usr/local/lib"),
            InternalNativeLibraries.directories("mac os x", given, null, false));
        List<String> privileged = new ArrayList<>(List.of("/usr"));
        if (InternalNativeLibraries.trusted(Path.of("/usr/local/lib"))) {
            privileged.add("/usr/local/lib");
        }
        assertEquals(privileged, InternalNativeLibraries.directories("mac os x", given, null, true));
    }

    @Test
    void linuxTriesTheSystemsOpenSslFirst() {
        assertEquals(List.of("system", "bundled"), InternalNativeLibraries.flavours("linux-x86_64", null));
        assertEquals(List.of("bundled"), InternalNativeLibraries.flavours("linux-x86_64", "bundled"));
        assertEquals(List.of("system"), InternalNativeLibraries.flavours("linux-aarch64", "system"));
        assertEquals(List.of("bundled"), InternalNativeLibraries.flavours("macos-arm64", null));
        UnsatisfiedLinkError error = assertThrows(UnsatisfiedLinkError.class,
            () -> InternalNativeLibraries.flavours("windows-x86_64", "system"));
        assertTrue(error.getMessage().contains("KMIPKIT_LIBRARY"), error.getMessage());
    }

    @Test
    void theFlavourIsSystemOrBundled() {
        assertNull(InternalNativeLibraries.forced(null, ""));
        assertEquals("bundled", InternalNativeLibraries.forced(null, "bundled"));
        assertEquals("system", InternalNativeLibraries.forced("system", "bundled"));
        UnsatisfiedLinkError error = assertThrows(UnsatisfiedLinkError.class,
            () -> InternalNativeLibraries.forced(null, "vendored"));
        assertEquals("the environment variable KMIPKIT_OPENSSL is \"vendored\": it must be system "
            + "or bundled (docs/configuration.md)", error.getMessage());
    }

    @Test
    void theEnvironmentDoesNotChooseTheLibraryOfAProgramWithMoreRights() {
        assertNotNull(InternalNativeLibraries.variable("PATH"));
        assertNotNull(InternalNativeLibraries.variable("PATH", false));
        assertNull(InternalNativeLibraries.variable("PATH", true));
    }

    @Test
    void theDirectoryOfTheCopiesIsOfItsUserOnly(@TempDir Path parent) throws Exception {
        Path own = InternalNativeLibraries.privateDirectory(parent);
        try (Stream<Path> all = Files.list(parent)) {
            assertEquals(List.of(own), all.toList());
        }
        Path file = Files.writeString(own.resolve("kmipkit_c-bundled.dll"), "x");
        PosixFileAttributeView posix = Files.getFileAttributeView(own, PosixFileAttributeView.class);
        if (posix != null) {
            assertEquals("rwx------", PosixFilePermissions.toString(posix.readAttributes().permissions()));
            return;
        }
        for (Path each : List.of(own, file)) {
            List<AclEntry> access = Files.getFileAttributeView(each, AclFileAttributeView.class).getAcl();
            assertEquals(List.of(Files.getOwner(each)),
                access.stream().map(AclEntry::principal).distinct().toList(), access.toString());
        }
    }

    @Test
    void onlyOldCopiesOfOurOwnAreRemoved(@TempDir Path parent) throws Exception {
        Path old = Files.createDirectory(parent.resolve(InternalNativeLibraries.PREFIX + "1"));
        Files.writeString(old.resolve("kmipkit_c-bundled.dll"), "x");
        Path kept = Files.createDirectory(parent.resolve(InternalNativeLibraries.PREFIX + "2"));
        Files.writeString(kept.resolve("kmipkit_c-bundled.dll"), "x");
        Files.writeString(kept.resolve("notes.txt"), "the user's");
        Path recent = Files.createDirectory(parent.resolve(InternalNativeLibraries.PREFIX + "3"));
        Path other = Files.createDirectory(parent.resolve("kmipkit-build"));
        FileTime hoursAgo = FileTime.from(Instant.now().minusSeconds(7200));
        for (Path each : List.of(old, kept, other)) {
            Files.setLastModifiedTime(each, hoursAgo);
        }
        // Those of other users, which cannot be read, do not stop it.
        List<Path> closed = new ArrayList<>();
        for (int n = 4; n < 12 && Files.getFileAttributeView(parent, PosixFileAttributeView.class) != null; n++) {
            Path each = Files.createDirectory(parent.resolve(InternalNativeLibraries.PREFIX + n));
            Files.setLastModifiedTime(each, hoursAgo);
            Files.setPosixFilePermissions(each, Set.of());
            closed.add(each);
        }
        InternalNativeLibraries.removeLeftovers(parent);
        for (Path each : closed) {
            Files.deleteIfExists(each);
        }
        assertFalse(Files.exists(old));
        assertTrue(Files.exists(kept.resolve("notes.txt")));
        assertFalse(Files.exists(kept.resolve("kmipkit_c-bundled.dll")));
        assertTrue(Files.exists(recent));
        assertTrue(Files.exists(other));
    }
}
