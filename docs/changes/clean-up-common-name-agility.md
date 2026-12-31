Changed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- Silent: Breaking: a central server that is told the names of its clients (`server_names`, `--client-name`) looks for them only
  in the *Subject Alternative Name* of their certificates; `allow_common_name`, and `--allow-common-name`, look in the
  *Common Name* too, if there is no host name there. In Python it is `True` or `False`: a text
  is refused, since any would be a yes.
