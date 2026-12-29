Added: java, csharp, cpp, python, go, node

- A pool, asynchronous or not, is closed without waiting for the calls under way too:
  `closeNow`, as the language writes it. They end as they would, and those that wait
  for a connection are not sent
  ([what each language has](../../docs/languages.md#notes)).
