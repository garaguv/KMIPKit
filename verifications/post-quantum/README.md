# A key pair of ML-DSA-65 and one of ML-KEM-768

For the checks that register a post-quantum key in a server: everybody has these keys, so they
are for tests only. The seeds are the bytes 0 to 31 (ML-DSA) and 0 to 63 (ML-KEM).

| File | What it is |
|---|---|
| `ml-dsa-65.key.der`, `ml-kem-768.key.der` | The private key in PKCS#8, with the seed and the key (RFC 9881 and RFC 9935, the choice `both`) |
| `ml-dsa-65.pub.der`, `ml-kem-768.pub.der` | Its public key, a SubjectPublicKeyInfo |

In the two private keys the seed starts at the byte 30, and the key 4 bytes after the seed ends
and goes on to the end of the file. Those are the *Seed* and the *Key* of a *Seed Private Key*.

Made with OpenSSL 3.5.5:

```sh
openssl genpkey -algorithm ML-DSA-65 -outform DER -out ml-dsa-65.key.der \
    -pkeyopt hexseed:$(printf '%02x' $(seq 0 31))
openssl genpkey -algorithm ML-KEM-768 -outform DER -out ml-kem-768.key.der \
    -pkeyopt hexseed:$(printf '%02x' $(seq 0 63))
for key in ml-dsa-65 ml-kem-768; do
    openssl pkey -inform DER -in $key.key.der -pubout -outform DER -out $key.pub.der
done
```
