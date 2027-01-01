Fixed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- With a client, what changes a key (*Re-key*, *Activate*, its links and its names) goes only on the connection where
  the key was looked at, which may lead to one of several servers. If the connection was lost in between, the request
  went on another one, where nobody had looked. Now the key is looked at again there, a few times. With a server that
  closes the connection after each answer, use a connection for each request (`Connection::PerRequest` in Rust): with
  the one that is kept, nothing is changed there.
