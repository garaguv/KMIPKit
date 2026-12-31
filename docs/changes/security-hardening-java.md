Changed: java, java-agility

- Breaking: on Windows, a library installed on the system is looked for in the directories of the
  program and of the system, and in those that `java.library.path` is given; those that the JVM adds to it from
  `PATH` are not searched. Name a library that is there with `kmipkit.library.path`, or
  `kmipkit.agility.library.path` ([how the library is found](../../docs/java/install.md)).
