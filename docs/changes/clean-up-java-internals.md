Changed: java

- Breaking: `Abi` and `NativeLibraries`, which were for the jars of KMIPKit alone, are not of the interface: the first
  is not public and the second is `InternalNativeLibraries`. The number of the binary interface is `Kmip.abiVersion()`,
  and each of the other constants is in its enumeration: `Encoding.TTLV.number()`, `Origin.LIBRARY.number()`.
