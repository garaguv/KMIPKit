Fixed: node, node-agility

- In Node.js 22, a listener (of a store, of a guard, of the logs) that is asynchronous can close what it listens to
  after its first `await`. It failed with `ERR_KMIP_REENTRANT` if the call that told it had not ended.
- A listener of the warnings of the process, and one of the signal that the `exchange` of a transport is given, can close the
  client too. They failed with the same error if the call that told them had not ended.
