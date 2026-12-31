Changed: rust, c, java, csharp, cpp, python, go, node

- Breaking: the error of wrapping a key for a cloud that stopped half way is not a failure of the connection
  any more (`is_connection_failure`, `kmip_error_is_connection_failure`, `isConnectionFailure`...), though it
  was one: to connect and call again could leave two objects in the KMS. Look at its kind, which is as it
  was, and at `may_repeat`.
- Breaking: its `step` begins with "while" and says what was left in the KMS. Do not compare the text: what
  failed is in `during`, and what was left in `left`.
