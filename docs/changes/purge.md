Added: rust, c, java, csharp, cpp, python, go, node

- Destroying an object and all trace of it, over KMIP 3.0, in two calls (`plan_purge` and `purge`, `planPurge`,
  `PlanPurge`, `kmip_plan_purge`...; also over an asynchronous pool): a plan that only reads and says what would be
  done, and a purge that does it if the server and the object are still those of the plan (not its links, its algorithm
  nor its length, which are only shown). It sends each step once and
  stops at the first doubt, and its error says what was done. **What it destroys is lost for ever**, and KMIP cannot
  close the moment between the last look and *Destroy*: read
  [what it cannot promise](../../docs/shortcuts.md#destroying-an-object-and-all-trace-of-it) first.
- A kind of error more, number 16, for what is not as in the plan: `PlanChanged` in Rust, C#, Python and Node.js,
  `KMIP_STATUS_PLAN_CHANGED`, `PLAN_CHANGED`, `ErrorKind::PlanChanged` and `StatusPlanChanged`.
