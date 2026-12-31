Changed: node-agility

- Silent: Breaking: `store.onChange` fails with `ERR_KMIP_REENTRANT` in the function that gives the store its connection, as
  every other call of the store there: set the listener before, or after.
