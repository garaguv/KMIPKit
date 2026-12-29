Changed: terraform

- Breaking: a name is not used if the server may have more objects with it than it gives: asked for the next ones, it
  gives the same ones again, and does not say how many there are. It was taken for all of them. The error says to give
  the Unique Identifier ([docs/terraform.md](../../docs/terraform.md#adopt-keys-that-exist)).
