Changed: python, python-agility

- Silent: Breaking: every time is in seconds, a number or a `timedelta`, and its name no longer says it:
  `Options(timeout_ms=5000)` is `Options(timeout=5)`, and so `connect_timeout`, `exchange_timeout`, `pool_wait`, the
  `delay` and `max_delay` of a `Retry`, the four times of `ListenerOptions` and `error.values.waited`. **Divide the number
  by 1000, and not only change the name**: `timeout=5000` is 83 minutes. An old name is an error,
  as any other that there is not: `Options`, `ListenerOptions`, `Retry`, `Call` and a batch take no attribute that they do
  not have. In a transport of the program, `limit_next_exchange(milliseconds)` is `limit_exchange(seconds)`, and
  `exchange_timeout_ms` is `exchange_timeout`. Those of crypto-agility, which took a `timedelta`, take a number too.
