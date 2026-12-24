// A TLS server whose key is in the KMS: docs/node/platform-keys.md. Its arguments are the
// port, the certificate and the PEM file with the address of the key.
import { readFileSync } from "node:fs";
import { createServer } from "node:https";

const [port, certificate, key] = process.argv.slice(2);
const options = { cert: readFileSync(certificate), key: readFileSync(key) };
createServer(options, (_, response) => response.end("from node")).listen(Number(port), "127.0.0.1");
