Added: java, cpp

- An asynchronous pool is opened without holding the thread, and its opening can be
  ended: `AsyncPool.openAsync` in Java and `AsyncPool::open_async` in C++.
