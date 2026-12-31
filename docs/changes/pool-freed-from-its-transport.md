Changed: java, python

- Closing an asynchronous pool, waiting, from the `tlsDetails` or the `close` of a transport (`tls_details` in
  Python), its own or that of another pool, is an error, also on a thread of the program: it would wait for itself for ever.
