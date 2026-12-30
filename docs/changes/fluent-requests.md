Added: java, csharp, cpp, python, go, node

- A structure of KMIP by its fields can be given where an item is asked for, without making its item
  first ([note 33](../../docs/languages.md#notes)). In Java, C#, C++ and Python: in a request, in a
  shortcut (*Revoke*, *Register*, *Add Attribute*, *Retire*...), in a list of attributes and as a
  credential of the client. In Go: in the methods of a request (`WithRevocationReason`), and
  `CryptographicParameters` and `KeyWrappingSpecification` as options of the shortcuts; what else takes
  an `*Item` still does. In Node.js: the fields of a request and of its shortcut, and the reason of
  `revoke` and `retire`; not a managed object, an attribute or a credential.
  A few programs of before have to change a line, or do something else: "What to look at" of the page of
  [Java](../../docs/java/requests.md), [C#](../../docs/csharp/requests.md),
  [C++](../../docs/cpp/requests.md) and [Python](../../docs/python/requests.md).
