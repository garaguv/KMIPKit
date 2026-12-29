Fixed: kubernetes

- Over KMIP 3.0, a `KmipObject` that goes with `deletionPolicy: Destroy` asks for its object as a text and as a
  *Reference* before it takes it for gone: a status written by 1.5.1 does not say which one it is.
