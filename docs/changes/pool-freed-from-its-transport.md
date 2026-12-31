Changed: java, python

- Closing an asynchronous pool, waiting, from the `tlsDetails` or the `close` of its own transport (`tls_details` in
  Python) is an error, also on a thread of the program: it would wait for itself for ever.
