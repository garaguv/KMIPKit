Fixed: cpp

- `Profile::identify` looks only at the *Vendor Identification* and the *Server Information* of the
  answer, as the other languages do: a zero character in another field made it fail.
- `Envelope::clear_data_keys` is `const`, as the other functions of an envelope that several threads share.
