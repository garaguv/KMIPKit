Fixed: python

- `Item.big_integer` makes the fewest bytes of -128, -32768 and the other numbers where a negative one
  begins to need a byte more, as Node.js does: `80`, and not `ff80`. In a message they are the same.
