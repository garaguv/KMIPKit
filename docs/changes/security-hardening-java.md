Security: java

- On Windows, a library installed on the system is no longer looked for in the
  directories of `java.library.path` that are directories of `PATH`, which the
  JVM copies there and some of which a user may write in; name the file with
  `kmipkit.library.path` instead ([how the library is found](../../docs/java/install.md)).
