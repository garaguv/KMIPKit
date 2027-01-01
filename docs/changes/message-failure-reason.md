Changed: rust

- Breaking: `ResponseMessage::encode` refuses a result that is *Operation Failed* and has no *Result Reason*: KMIP says that
  it SHALL be there. Put `result_reason`, `ResultReason::GeneralFailure` if nothing else fits. One that arrives without it is
  read as before.
