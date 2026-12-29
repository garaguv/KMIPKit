// Be the end a KMIP server sends requests to: accept the connections it opens
// and answer its *Put*, *Notify*, *Query* and *Discover Versions*.
//
// A server pushes objects (*Put*) and tells that attributes changed (*Notify*)
// to clients that listen for it. The program says what to do with those two;
// the library answers the rest and writes the responses.
//
//     KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
//         node listener.ts
//
//     KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
//     KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
//                            end presents and its key.
//     KMIP_CA                PEM file with the authority that        required
//                            signed the certificates of the servers
//                            to accept.
//     KMIP_SERVER_NAME       The name their certificate must be for. any of that
//                                                                    authority
//
// It runs until it is stopped (Ctrl-C). Like quickstart.ts, it uses nothing of
// the other examples.

import type { AcceptedConnection, Handler } from 'kmipkit';
import {
  KmipError,
  Listener,
  ListenerClosed,
  ServeEnd,
  Tag,
  tagName,
  TimeoutFailure,
  TlsError,
  valueName,
} from 'kmipkit';

/** What this program does with what a server sends: it prints it. A real one would store the object, or
 * drop its copy of what changed. A function that returns accepts the request; one that throws a
 * `Refusal` refuses it. There is no `onQuery`: the library answers *Query* itself. */
const print: Handler = {
  onPut({ uniqueIdentifier, putFunction, object }) {
    // `object` holds the key material. It is a copy that belongs to the
    // program: it can be kept after this function returns.
    const size = object?.find(Tag.KEY_MATERIAL)?.getBytes()?.length ?? 0;
    const how = valueName(Tag.PUT_FUNCTION, putFunction ?? 0) ?? '?';
    const kind = tagName(object?.tag ?? 0) ?? '?';
    console.log(`put: ${String(uniqueIdentifier)} (${how}, ${kind}, ${String(size)} bytes of key)`);
  },
  onNotify({ uniqueIdentifier, attributes, deletedAttributes }) {
    const [changed, deleted] = [attributes?.length ?? 0, deletedAttributes?.length ?? 0];
    console.log(
      `notify: ${String(uniqueIdentifier)} ` +
        `(${String(changed)} attributes changed, ${String(deleted)} deleted)`,
    );
  },
};

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

/** Answers every request until the server closes the connection. */
async function serve(connection: AcceptedConnection): Promise<void> {
  console.log(`connection from ${connection.peer ?? '?'}`);
  try {
    const end = await connection.serve(print);
    console.log(`the connection ended: ${end === ServeEnd.CLOSED ? 'CLOSED' : 'ROLES_RETURNED'}`);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    console.error(`the connection failed: ${error.message}`);
  } finally {
    await connection.close();
  }
}

// Like any TLS server, the listener presents a certificate. It accepts only
// servers whose own certificate is signed by the authority given and, if that
// authority signs others too, is for the name of the server: what arrives here is
// key material to trust.
const address = process.env['KMIP_LISTEN'] ?? '127.0.0.1:5696';
const serverName = process.env['KMIP_SERVER_NAME'];
const listener = await Listener.bind({
  address,
  certificateFile: required('KMIP_CERT'),
  keyFile: required('KMIP_KEY'),
  caFile: required('KMIP_CA'),
  serverNames: serverName === undefined ? [] : [serverName],
});
process.once('SIGINT', () => void listener.close());
// The port is the one asked for, or the one the system chose for port 0.
console.log(`listening on ${address} (port ${String(listener.port)})`);
for (;;) {
  try {
    // Each server is served while the next one is waited for.
    void serve(await listener.accept());
  } catch (error) {
    // It was closed: the end of accepting.
    if (error instanceof ListenerClosed) break;
    // A peer that was not accepted: the listener is still usable.
    if (error instanceof TlsError) console.error(`not accepted: ${error.message}`);
    // Nobody connected in the accept timeout (5 minutes unless told
    // otherwise): accept again.
    else if (!(error instanceof TimeoutFailure)) throw error;
  }
}
