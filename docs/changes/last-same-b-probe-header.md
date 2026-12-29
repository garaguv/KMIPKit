Fixed: c, java, csharp, cpp, python, go, node

- The probe refuses fields for the header (`header_fields`) in its connection, as it does every other
  setting that is not for it. They were ignored.
