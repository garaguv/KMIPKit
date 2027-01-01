Changed: csharp-agility

- Breaking: `Guard.Migrate` and `Guard.MigrateSteps` have one parameter more, the options, which a call may leave out. A
  delegate of three parameters does not take them: write `(client, recipe, name) => guard.Migrate(client, recipe, name)`.
  And a program that was built with 1.6 has to be built again.
