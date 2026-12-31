Changed: c-agility

- Breaking: `kmip_agility_steps_answer` takes a `kmip_agility_failure` in place of the text of the failure
  and of whether the connection was lost; null: there is an answer. From an error of the core,
  `kmip_agility_failure_of(error)` makes it: `kmip_agility_steps_answer(steps, NULL, 0, &failure)`. It says
  the status, the *Result Status*, the *Result Reason*, the correlation value and whether the server may
  have received the request.
- Breaking: the ABI is number 3 (`KMIP_AGILITY_ABI_VERSION`): a program is built again with this header.
  `kmip_agility_step` has `send_once` at its end, which a program that sends the requests itself gives to
  `kmip_call.send_once`.
