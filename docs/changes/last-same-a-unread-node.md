Fixed: node

- The settings of a client that was told to keep nothing of an answer that cannot be read say
  `keepUnreadAnswer: 0`, and are taken when they are given back. They said -1, which was refused.
- A `Retry` of no attempts is taken with the defaults of its other fields said, as in the other languages.
- An empty list of extensions for a request of a batch that was sent is refused, as one that is not empty.
