Fixed: cli

- `kmipkit send` tells the answer of a connection in JSON or XML as it does in TTLV
  ([any operation](../../docs/cli/send.md)). Before, with a *Request Payload*, a *Batch Item* or a message
  without header, the server did what was asked and the command ended with an error, without the answer.
