// What a server sends to the client: *Put*, *Notify* and *Query*.

import type {
  Encoding,
  EndpointRole,
  Operation,
  ServeEnd,
  TlsVersion,
  Version,
} from './constants.ts';
import { ResultReason, Status } from './constants.ts';
import type { ResponseValues, Specification } from './core.ts';
import { Request, Response } from './core.ts';
import type { Keep } from './convert.ts';
import {
  keeping,
  keepingNow,
  Keep as Kept,
  loose,
  responseFromC,
  responseToC,
  valuesFromC,
} from './convert.ts';
import { attempt, attemptOff, ListenerClosed, StateError } from './errors.ts';
import * as ffi from './ffi.ts';
import type { Naming } from './item.ts';
import { Item, namingToC, takeBuffer, takeText, withBuffer } from './item.ts';
import { Life, Owned, reasonOf, tell, Turns } from './life.ts';
import type { Layout, Pointer } from './native.ts';
import { callbacks, lib, off, readBytes, readSized, Struct, writeBytes } from './native.ts';
import {
  DiscoverVersionsRequest,
  DiscoverVersionsResponse,
  NotifyRequest,
  PutRequest,
  QueryRequest,
  QueryResponse,
  SetEndpointRoleRequest,
  SetEndpointRoleResponse,
} from './operations.ts';
import { scalarsToC, textsToC } from './options.ts';
import { messageExtension, type MessageExtension } from './types.ts';
import { bytes, callable, fields, kindOf, long, number, present } from './values.ts';

/** Thrown by a function of a `Handler` to refuse the request, with the *Result Reason* and *Result
 * Message* to answer with. */
export class Refusal extends Error {
  override readonly name = 'Refusal';
  readonly reason: ResultReason;

  constructor(reason: ResultReason = ResultReason.GENERAL_FAILURE, message = '') {
    super(message);
    this.reason = reason;
  }
}

/**
 * What to do with what a server sends: a function for each operation, which returns to accept the
 * request, or throws a `Refusal`, and may be asynchronous:
 *
 *     await server.serve({
 *       onPut(request) {
 *         if (request.object?.tag !== Tag.SYMMETRIC_KEY) {
 *           throw new Refusal(ResultReason.INVALID_FIELD, 'only symmetric keys');
 *         }
 *         console.log('received', request.uniqueIdentifier);
 *       },
 *     });
 *
 * What it receives is a copy: it may be kept. An operation without a function is refused as not
 * supported (*Put* and *Notify*) or answered by the library (*Query*). Any other error refuses the
 * request with *General Failure* and a fixed message: its text is not sent to the server, and is a
 * warning of the process.
 */
export interface Handler {
  /** A *Put*: the server gives an object. */
  onPut?(request: PutRequest): void | Promise<void>;
  /** A *Notify*: the server tells of a change. */
  onNotify?(request: NotifyRequest): void | Promise<void>;
  /** A *Query*: the server asks what the client supports, in the KMIP `version` of the connection.
   * `response` is the library's answer; return another (`new QueryResponse({ ...response, ... })`) to
   * change it, or nothing to give it as it is. */
  onQuery?(
    request: QueryRequest,
    version: Version,
    response: QueryResponse,
  ): QueryResponse | null | undefined | void | Promise<QueryResponse | null | undefined | void>;
  /** A *Discover Versions*: the server asks which KMIP versions the client supports. */
  onDiscoverVersions?(
    request: DiscoverVersionsRequest,
    version: Version,
    response: DiscoverVersionsResponse,
  ):
    | DiscoverVersionsResponse
    | null
    | undefined
    | void
    | Promise<DiscoverVersionsResponse | null | undefined | void>;
  /** A *Set Endpoint Role*: the server asks to change the endpoint role. */
  onSetEndpointRole?(
    request: SetEndpointRoleRequest,
    version: Version,
    response: SetEndpointRoleResponse,
  ):
    | SetEndpointRoleResponse
    | null
    | undefined
    | void
    | Promise<SetEndpointRoleResponse | null | undefined | void>;
  /** Told the KMIP `version` of each message the server sends, before the functions above are called
   * for its requests: what they receive is written in that version. Nothing waits for it. */
  onMessage?(version: Version): unknown;
  /** The *Message Extensions* of a request, what vendors add to it: called once for each request that
   * has any, with all of them, before any request of the message is performed. `operation` is that
   * of the request. Return the *Message Extensions* to put in the response, or nothing. If it does
   * not understand one that is critical, or any of them, throw a `Refusal` with
   * `ResultReason.UNKNOWN_MESSAGE_EXTENSION`: they are ignored if none is critical, and the whole
   * message is refused if one is, as KMIP asks. Any other refusal refuses the whole message, of which
   * nothing is performed. From 1.5.0 on. */
  onMessageExtensions?(
    operation: Operation,
    extensions: MessageExtension[],
    version: Version,
  ):
    | readonly MessageExtension[]
    | null
    | undefined
    | void
    | Promise<readonly MessageExtension[] | null | undefined | void>;
}

// What the server is told when a handler fails with something other than a
// `Refusal`: the error's text may say what the server should not know.
const FAILED = 'the client failed to handle the request';

/** A request that C received, copied. */
function requestFromC<R extends Request<Response>>(
  Class: new (values: never) => R,
  at: Pointer,
): R {
  const { SPECIFICATION } = Class as unknown as { SPECIFICATION: Specification };
  return new Class(valuesFromC(SPECIFICATION, readSized(SPECIFICATION.struct, at)) as never);
}

/** Runs `serve` with the C handler of `handler`. */
export async function serveWith<T extends number>(
  handler: Handler,
  serve: (handler: Pointer, how: Pointer, error: Pointer) => Promise<number>,
): Promise<T> {
  if (typeof handler !== 'object' || handler === null) {
    throw new TypeError(`a handler is an object, not ${kindOf(handler)}`);
  }
  const defined = {
    on_put: handler.onPut && callable(handler.onPut, 'Handler.onPut'),
    on_notify: handler.onNotify && callable(handler.onNotify, 'Handler.onNotify'),
    on_query: handler.onQuery && callable(handler.onQuery, 'Handler.onQuery'),
    on_discover_versions:
      handler.onDiscoverVersions &&
      callable(handler.onDiscoverVersions, 'Handler.onDiscoverVersions'),
    on_set_endpoint_role:
      handler.onSetEndpointRole &&
      callable(handler.onSetEndpointRole, 'Handler.onSetEndpointRole'),
    on_message: handler.onMessage && callable(handler.onMessage, 'Handler.onMessage'),
    on_message_extensions:
      handler.onMessageExtensions &&
      callable(handler.onMessageExtensions, 'Handler.onMessageExtensions'),
  };
  // The last answer to Query and what it points to: the library reads it after
  // the function returns. Kept until the next answer, or the end of serving.
  // Memory of the addon's: the library reads it on its thread, which may outlive this one.
  let answered = new Kept(true);

  const answer = async (refusal: Pointer | null, handle: () => unknown): Promise<number> => {
    try {
      await handle();
      return 0;
    } catch (error) {
      let reason: number = ResultReason.GENERAL_FAILURE;
      let message = FAILED;
      if (error instanceof Refusal) {
        if (Number.isInteger(error.reason) && error.reason > 0 && error.reason < 2 ** 32) {
          reason = error.reason;
        }
        message = reasonOf(error.message);
      } else {
        tell('a function of a handler, and the request is refused,', () => {
          throw error;
        });
      }
      if (refusal !== null && message !== '') {
        keepingNow((keep) => {
          lib().kmip_refusal_set_message(refusal, keep.text(message));
        });
      }
      return reason;
    }
  };

  const called = callbacks({
    'kmip_handler.on_put': (request: Pointer, refusal: Pointer | null) =>
      answer(refusal, () => handler.onPut?.(requestFromC(PutRequest, request))),
    'kmip_handler.on_notify': (request: Pointer, refusal: Pointer | null) =>
      answer(refusal, () => handler.onNotify?.(requestFromC(NotifyRequest, request))),
    'kmip_handler.on_message': (version: number) => {
      tell('Handler.onMessage', () => handler.onMessage?.(version));
    },
    'kmip_handler.on_message_extensions': (
      operation: number,
      extensions: Pointer,
      version: number,
      answers: Pointer,
      refusal: Pointer | null,
    ) =>
      answer(refusal, async () => {
        // Freed here, and not when the collector gets to it: it does not see how much it is.
        const given = Item.own(lib().kmip_item_clone(extensions));
        const asked: MessageExtension[] = [];
        try {
          for (const each of given) {
            try {
              asked.push(messageExtension.fromItem(each));
            } finally {
              each.dispose();
            }
          }
        } finally {
          given.dispose();
        }
        const said = await handler.onMessageExtensions?.(operation, asked, version);
        for (const each of said ?? []) {
          const answered = messageExtension.toItem(each);
          try {
            lib().kmip_item_add(answers, answered.copied());
          } finally {
            answered.dispose();
          }
        }
      }),
    'kmip_handler.on_query': (
      request: Pointer,
      version: number,
      response: Pointer,
      refusal: Pointer | null,
    ) =>
      answer(refusal, async () => {
        const c = readSized(ffi.kmip_query_response, response);
        const proposed = responseFromC(
          QueryResponse as unknown as new (values: ResponseValues) => QueryResponse,
          c,
        );
        const said = await handler.onQuery?.(
          requestFromC(QueryRequest, request),
          version,
          proposed,
        );
        if (said === undefined || said === null) return;
        if (!(said instanceof QueryResponse)) {
          throw new TypeError(`onQuery returns a QueryResponse, not ${kindOf(said)}`);
        }
        const keep = new Kept(true);
        try {
          // Nothing of what the library proposed stays: what the answer
          // leaves out is not sent.
          const written = Buffer.alloc(ffi.kmip_query_response.size);
          const made: Struct<Layout> = new Struct(ffi.kmip_query_response, written, 0, response);
          made.set('size', c.get('size')).set('owner', c.get('owner'));
          responseToC(said, made, keep);
          writeBytes(response, written.subarray(0, Math.min(c.get('size'), written.length)));
        } catch (error) {
          keep.wipe();
          throw error;
        }
        // The previous answer has been read: this one takes its place.
        answered.wipe();
        answered = keep;
      }),
    'kmip_handler.on_discover_versions': (
      request: Pointer,
      version: number,
      response: Pointer,
      refusal: Pointer | null,
    ) =>
      answer(refusal, async () => {
        const c = readSized(ffi.kmip_discover_versions_response, response);
        const proposed = responseFromC(
          DiscoverVersionsResponse as unknown as new (
            values: ResponseValues,
          ) => DiscoverVersionsResponse,
          c,
        );
        const said = await handler.onDiscoverVersions?.(
          requestFromC(DiscoverVersionsRequest, request),
          version,
          proposed,
        );
        if (said === undefined || said === null) return;
        if (!(said instanceof DiscoverVersionsResponse)) {
          throw new TypeError(
            `onDiscoverVersions returns a DiscoverVersionsResponse, not ${kindOf(said)}`,
          );
        }
        const keep = new Kept(true);
        try {
          const written = Buffer.alloc(ffi.kmip_discover_versions_response.size);
          const made: Struct<Layout> = new Struct(
            ffi.kmip_discover_versions_response,
            written,
            0,
            response,
          );
          made.set('size', c.get('size')).set('owner', c.get('owner'));
          responseToC(said, made, keep);
          writeBytes(response, written.subarray(0, Math.min(c.get('size'), written.length)));
        } catch (error) {
          keep.wipe();
          throw error;
        }
        answered.wipe();
        answered = keep;
      }),
    'kmip_handler.on_set_endpoint_role': (
      request: Pointer,
      version: number,
      response: Pointer,
      refusal: Pointer | null,
    ) =>
      answer(refusal, async () => {
        const c = readSized(ffi.kmip_set_endpoint_role_response, response);
        const proposed = responseFromC(
          SetEndpointRoleResponse as unknown as new (
            values: ResponseValues,
          ) => SetEndpointRoleResponse,
          c,
        );
        const said = await handler.onSetEndpointRole?.(
          requestFromC(SetEndpointRoleRequest, request),
          version,
          proposed,
        );
        if (said === undefined || said === null) return;
        if (!(said instanceof SetEndpointRoleResponse)) {
          throw new TypeError(
            `onSetEndpointRole returns a SetEndpointRoleResponse, not ${kindOf(said)}`,
          );
        }
        const keep = new Kept(true);
        try {
          const written = Buffer.alloc(ffi.kmip_set_endpoint_role_response.size);
          const made: Struct<Layout> = new Struct(
            ffi.kmip_set_endpoint_role_response,
            written,
            0,
            response,
          );
          made.set('size', c.get('size')).set('owner', c.get('owner'));
          responseToC(said, made, keep);
          writeBytes(response, written.subarray(0, Math.min(c.get('size'), written.length)));
        } catch (error) {
          keep.wipe();
          throw error;
        }
        answered.wipe();
        answered = keep;
      }),
  });
  try {
    return await keeping(async (keep) => {
      const c = keep.struct(ffi.kmip_handler).set('user', called.user);
      for (const name of [
        'on_put',
        'on_notify',
        'on_query',
        'on_discover_versions',
        'on_set_endpoint_role',
        'on_message',
        'on_message_extensions',
      ] as const) {
        if (defined[name]) c.set(name, called.function(`kmip_handler.${name}`));
      }
      const how = keep.cell('u');
      await attemptOff(keep, (error) => serve(c.address, how.address, error));
      return how.get('value') as T;
    });
  } finally {
    called.release();
    answered.wipe();
  }
}

/** What `respond` is told besides the request. From 1.5.0 on. */
export interface RespondOptions {
  /** The *Time Stamp* of the response, in seconds since the Unix epoch. Not given: now. */
  timeStamp?: number | bigint | null | undefined;
  /** The largest request read, in bytes: one over a limit is answered with *Invalid Message*. Not
   * given, or 0: 16 MiB. */
  maxMessageSize?: number | undefined;
  /** The deepest nesting read. Not given, or 0: 64 levels. */
  maxDepth?: number | undefined;
  /** The most items read, counting each structure and each field. Not given, or 0: 262,144, or one
   * for each 64 bytes of `maxMessageSize` if that is more. From 1.6.0 on. */
  maxMessageItems?: number | undefined;
}

/** The answer to one request message of a server (TTLV), for who carries the messages on its own: the
 * response message, and the role the client has after it. */
export async function respond(
  handler: Handler,
  request: Uint8Array,
  options: RespondOptions = {},
): Promise<{ response: Buffer; role: EndpointRole }> {
  const given = bytes(request, 'request');
  const { timeStamp } = options;
  const largest = number(options.maxMessageSize ?? 0, 'size_t', 'maxMessageSize');
  const deepest = number(options.maxDepth ?? 0, 'size_t', 'maxDepth');
  const items = number(options.maxMessageItems ?? 0, 'size_t', 'maxMessageItems');
  return await keeping(async (keep) => {
    const at = keep.struct(ffi.kmip_bytes).set('data', keep.bytes(given)).set('len', given.length);
    const reply = keep.struct(ffi.kmip_buffer);
    const time = present(timeStamp)
      ? keep.cell('l').set('value', long(timeStamp, 'int64_t', 'timeStamp')).address
      : null;
    const role = await serveWith<EndpointRole>(handler, (c, how, error) =>
      off().kmip_respond_within(
        c,
        at.address,
        time,
        largest,
        deepest,
        items,
        reply.address,
        how,
        error,
      ),
    );
    return { response: takeBuffer(reply), role };
  });
}

/** The size in bytes, header included, of the TTLV message that starts with `header`, its first 8 bytes
 * or more: for a transport that reads its messages from a stream. A `KmipError` if they do not start a
 * KMIP message, or it is larger than `maxMessageSize` (0: 16 MiB). From 1.4.0 on. */
export function messageLength(header: Uint8Array, maxMessageSize = 0): number {
  const given = bytes(header, 'header');
  const limit = number(maxMessageSize, 'size_t', 'maxMessageSize');
  return keepingNow((keep) => {
    const length = keep.cell('z');
    attempt(keep, (error) =>
      lib().kmip_message_length(keep.bytes(given), given.length, limit, length.address, error),
    );
    return length.get('value');
  });
}

/** Where servers connect to. */
export interface ListenerOptions {
  /** The address to listen at: `'0.0.0.0:5697'`, `'127.0.0.1:0'`... */
  address: string;
  /** The listener's certificate (and its chain), a PEM file. */
  certificateFile?: string | null | undefined;
  /** Its private key, a PEM file. */
  keyFile?: string | null | undefined;
  /** The certificate, in memory. */
  certificatePem?: Uint8Array | null | undefined;
  /** The private key, in memory. */
  keyPem?: Uint8Array | null | undefined;
  /** Certificate and key as a PKCS #12 archive. */
  pkcs12?: Uint8Array | null | undefined;
  /** The password of the archive. */
  pkcs12Password?: string | null | undefined;
  /** The passphrase of the private key of `keyFile` or `keyPem`, if it is encrypted. Without it, an
   * encrypted key is a `ConfigurationError` of `Listener.bind`; nothing asks for it on the
   * terminal. */
  keyPassphrase?: string | null | undefined;
  /** A file with the CAs whose servers are accepted, in PEM. EVERY certificate of those CAs is
   * accepted, also the one of another client of the KMS, unless `serverNames` says which. A revocation
   * list in it is refused: it goes in `crlFile`. */
  caFile?: string | null | undefined;
  /** More files like it: those of all of them are accepted. From 1.5.0 on. */
  caFiles?: readonly string[] | null | undefined;
  /** The same as `caFile`, in memory. */
  caPem?: Uint8Array | null | undefined;
  /** The names of the servers accepted, host names or IP addresses: only one whose certificate is for
   * any of them is, as a client looks for the name of its server (in the *Subject Alternative Name*, or
   * in the *Common Name* of a certificate that has no host name there). The rest fail the handshake,
   * although a CA of these options signed their certificate. Not given: every certificate of those CAs
   * is accepted, which is enough only if they sign nothing but the certificates of the servers. From
   * 1.6.0 on. */
  serverNames?: readonly string[] | null | undefined;
  /** A PEM file with the certificate revocation lists (CRL) that the certificate of whoever connects,
   * and every one of its chain, is looked for in, as `ConnectOptions.crlFile` says for a client. It is
   * read again for each connection, and the CAs with it. WHILE IT CANNOT BE USED, OR ITS *Next Update*
   * HAS PASSED, NOBODY IS ACCEPTED: each handshake fails, and says why. Not given: nothing is checked.
   * From 1.6.0 on. */
  crlFile?: string | null | undefined;
  /** More files like it, each read again as it is: the lists of all of them count. From 1.6.0 on. */
  crlFiles?: readonly string[] | null | undefined;
  /** The same lists as those of `crlFile`, in memory: they are those of the listener while it lives.
   * With both, every list counts. From 1.6.0 on. */
  crlPem?: Uint8Array | null | undefined;
  /** How many servers may be between connecting and the end of their TLS handshake at once: those of
   * `Listener.accept`, and each `Incoming` until its handshake ends or it is closed. Who connects past
   * it is closed at once. 0: the default, 64. From 1.6.0 on. */
  maxHandshakes?: number | undefined;
  /** How many of them may come from one address, or from one network of 64 bits of IPv6. Behind a
   * balancer or a NAT every server may come from the same: raise it there. 0: the default, 16. From
   * 1.6.0 on. */
  maxHandshakesPerAddress?: number | undefined;
  /** Accept whoever connects, with or without a certificate. For tests. */
  insecureAcceptAnyone?: boolean | undefined;
  /** 0: TTLV. */
  encoding?: Encoding | undefined;
  /** Expect the messages in HTTPS POST requests. */
  https?: boolean | undefined;
  /** The path of those requests. Not given: `/kmip`. It turns `https` on by itself. */
  httpsPath?: string | null | undefined;
  /** How long to wait for a server to speak, in milliseconds. Not given: 30 seconds; negative: for
   * ever. 0 is refused, as in `handshakeTimeoutMs`, the limit of its TLS handshake, and
   * `messageTimeoutMs`. */
  timeoutMs?: number | bigint | undefined;
  /** How long `Listener.accept` waits for a server to connect, in milliseconds, before it fails with
   * a `TimeoutFailure` (no other failure of `accept` is one); the listener is still usable: a loop
   * that serves accepts again. Not given: 5 minutes; 0: it does not wait, and takes a server that
   * has already connected; negative: for as long as it takes. `Listener.close` interrupts the wait
   * either way. */
  acceptTimeoutMs?: number | bigint | undefined;
  /** How long the whole TLS handshake with a server that connected may take, in milliseconds, however
   * its reads and writes are spread: past it, the handshake fails and the connection is closed. Not
   * given: `timeoutMs`, and 30 seconds at most; negative: no bound beyond `timeoutMs` for each read and
   * write, and then `Listener.accept` makes one handshake after another: a server that says nothing
   * holds the rest. */
  handshakeTimeoutMs?: number | bigint | undefined;
  /** How long a whole message may take on a connection, from its first byte to its last, in
   * milliseconds, however its bytes are spread: what is received, and the answer sent. Past it,
   * `AcceptedConnection.serve` fails with a `TimeoutFailure` and the connection is closed. The wait for the
   * next message is not in it: that is `timeoutMs`, which is also the longest between two bytes. Not
   * given: 120 seconds, or `timeoutMs` if that is longer or for ever; negative: no bound beyond
   * `timeoutMs` for each read and write. */
  messageTimeoutMs?: number | bigint | undefined;
  /** The oldest TLS accepted from whoever connects, `TlsVersion.TLS_1_2` or `TLS_1_3`: one that offers
   * only older versions fails the handshake. 0, the default: TLS 1.2. */
  minimumTlsVersion?: TlsVersion | undefined;
  /** The TLS 1.2 ciphers accepted, in OpenSSL's syntax
   * (`'ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256'`). Whoever connects and shares none fails the
   * handshake; a list OpenSSL does not accept is a `ConfigurationError` of `Listener.bind`. Not given:
   * those of Mozilla's "intermediate" configuration for servers (ECDHE and DHE with AES-GCM or
   * ChaCha20-Poly1305). The suites of TLS 1.3 are another setting, `cipherSuites`. */
  cipherList?: string | null | undefined;
  /** The TLS 1.3 cipher suites accepted, in OpenSSL's syntax (`'TLS_AES_256_GCM_SHA384'`). Not given:
   * `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`. */
  cipherSuites?: string | null | undefined;
  /** The largest message accepted, in bytes. 0: the default, 16 MiB. */
  maxMessageSize?: number | undefined;
  /** The deepest nesting accepted. 0: the default, 64 levels. At most 128: more is taken as 128. */
  maxDepth?: number | undefined;
  /** The most items a request may have, counting each structure and each field. 0: the default,
   * 262,144, or one for each 64 bytes of `maxMessageSize` if that is more. From 1.6.0 on. */
  maxMessageItems?: number | undefined;
  /** How the responses are written in JSON and XML, how strictly the requests are read, and which
   * products' names are understood. Not given: the forms of the standard, KMIP's names only. */
  naming?: Naming | null | undefined;
  /** Whether the program is told of a request over HTTPS whose JSON or XML cannot be read. False, the
   * default: it is not, and whoever sent it is answered `400 Bad Request`. True:
   * `AcceptedConnection.receive` fails with an `InvalidResponse`, as it does without HTTPS, and the
   * connection goes on: the program answers with `reply`, which writes in the encoding of the request
   * (`encoding`), and receives again. From 1.5.0 on. */
  handOverUnreadable?: boolean | undefined;
}

const LISTENER = {
  texts: [
    'address',
    'certificateFile',
    'keyFile',
    'caFile',
    'pkcs12Password',
    'keyPassphrase',
    'httpsPath',
    'cipherList',
    'cipherSuites',
    'crlFile',
  ],
  bytes: ['certificatePem', 'keyPem', 'pkcs12', 'caPem', 'crlPem'],
  flags: ['insecureAcceptAnyone', 'https', 'handOverUnreadable'],
  numbers: {
    encoding: 'uint32_t',
    timeoutMs: 'limit',
    acceptTimeoutMs: 'int64_t',
    handshakeTimeoutMs: 'limit',
    messageTimeoutMs: 'limit',
    minimumTlsVersion: 'uint32_t',
    maxMessageSize: 'size_t',
    maxDepth: 'size_t',
    maxHandshakes: 'size_t',
    maxHandshakesPerAddress: 'size_t',
    maxMessageItems: 'size_t',
  },
} as const;
const LISTENER_FIELDS: ReadonlySet<string> = new Set([
  ...LISTENER.texts,
  ...LISTENER.bytes,
  ...LISTENER.flags,
  ...Object.keys(LISTENER.numbers),
  'caFiles',
  'crlFiles',
  'serverNames',
  'naming',
]);

function listenerToC(options: ListenerOptions, keep: Keep): Pointer {
  const given = fields(options, LISTENER_FIELDS, 'ListenerOptions');
  const c = keep.struct(ffi.kmip_listener_options);
  scalarsToC(loose(c), given, LISTENER, keep, 'ListenerOptions');
  if (present(given.caFiles)) {
    textsToC(c.get('ca_files'), given.caFiles, 'ListenerOptions.caFiles', keep);
  }
  if (present(given.crlFiles)) {
    textsToC(c.get('crl_files'), given.crlFiles, 'ListenerOptions.crlFiles', keep);
  }
  if (present(given.serverNames)) {
    textsToC(c.get('server_names'), given.serverNames, 'ListenerOptions.serverNames', keep);
  }
  if (given.acceptTimeoutMs === 0 || given.acceptTimeoutMs === 0n) {
    c.set('accept_timeout_ms', -(2n ** 63n)); // KMIP_NO_WAIT
  }
  if (present(given.naming)) c.set('naming', namingToC(given.naming, keep));
  return c.address;
}

/** A server that connected to a `Listener`, made with `Listener.accept`. */
export class AcceptedConnection {
  readonly #life: Life;
  readonly #turns = new Turns();
  /** The address of the server (`'192.0.2.1:40312'`), if it can be known. */
  readonly peer: string | null;
  /** The certificate the server presented, in DER, or null. */
  readonly peerCertificate: Buffer | null;

  /** @internal */
  constructor(handle: Pointer) {
    this.#life = new Life(this, handle, (freed) => off().kmip_connection_free(freed), 'connection');
    // Read now: the library cannot be asked while `serve` has the connection.
    this.peer = takeText(lib().kmip_connection_peer(handle));
    const found = withBuffer((out) => {
      lib().kmip_connection_peer_certificate(handle, out);
    });
    this.peerCertificate = found.length === 0 ? null : found;
  }

  /** The encoding of the last request that was received, or that could not be read: the one its response
   * goes in. Over HTTPS each request chooses it, and it is TTLV before the first; without HTTPS it is
   * that of the listener's options. It answers in a function of the handler too, until the connection is
   * closed. From 1.5.0 on. */
  get encoding(): Encoding {
    return lib().kmip_connection_encoding(this.#life.handle);
  }

  /** Answers what the server sends until it closes the connection or gives the roles back: which, is
   * what this gives. With `ListenerOptions.handOverUnreadable`, a request over HTTPS that cannot be read
   * ends it with an `InvalidResponse`, unanswered: the connection goes on, `reply` answers it, and this
   * can be called again. A `ConnectionFailure` with `closedHere` if this program closes it (`close`), and a
   * `TimeoutFailure` if a message takes longer than `ListenerOptions.messageTimeoutMs`. */
  serve(handler: Handler): Promise<ServeEnd> {
    return this.#life.use((handle) =>
      this.#turns.take(() =>
        serveWith(handler, (c, how, error) => off().kmip_connection_serve(handle, c, how, error)),
      ),
    );
  }

  /** Waits for the next request message of the server, for a program that answers them one by one
   * instead of with `serve`: with `respond` and `reply`. In TTLV whatever the encoding of the
   * connection; null if the server closed the connection. The times and the limits are those of the
   * listener's options. After an error the connection is of no more use, but for a request that cannot
   * be read with `ListenerOptions.handOverUnreadable`: `reply` answers that one. Over HTTPS, one whose
   * head cannot be read, or that is too large, is answered `400 Bad Request` or `413 Content Too Large`
   * before this fails with an `HttpError`, and the next call gives null. From 1.5.0 on. */
  receive(): Promise<Buffer | null> {
    return this.#life.use((handle) =>
      this.#turns.take(() =>
        keeping(async (keep) => {
          const request = keep.struct(ffi.kmip_buffer);
          await attemptOff(keep, (error) =>
            off().kmip_connection_receive(handle, request.address, error),
          );
          return request.get('data') === null ? null : takeBuffer(request);
        }),
      ),
    );
  }

  /** Sends the response to the request `receive` gave, in TTLV: it is written in the encoding of the
   * connection. What `respond` says of the roles is for the program to follow. From 1.5.0 on. */
  reply(response: Uint8Array): Promise<void> {
    const given = bytes(response, 'response');
    // Copied now, and not when its turn comes.
    return keeping((keep) => {
      const at = keep
        .struct(ffi.kmip_bytes)
        .set('data', keep.bytes(given))
        .set('len', given.length);
      return this.#life.use((handle) =>
        this.#turns.take(async () => {
          await attemptOff(keep, (error) => off().kmip_connection_reply(handle, at.address, error));
        }),
      );
    });
  }

  /** Closes the connection. A `serve` in progress, whatever it waits for, fails with a
   * `ConnectionFailure` at once, or as soon as the function of the handler it is in ends, and this
   * waits for that. A function of the handler may call it for its own connection: it does not wait,
   * and `serve` fails when that function has ended. */
  async close(): Promise<void> {
    if (!this.#life.closed) lib().kmip_connection_close(this.#life.handle);
    if (this.#life.inside) this.#life.closeInside();
    else await this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called. */
  get closed(): boolean {
    return this.#life.closed;
  }
}

/** Whether a listener with these options asks whoever connects for a certificate that its
 * authorities sign: true unless `insecureAcceptAnyone` is set. For a program that takes its options
 * from elsewhere and must not start open to anyone. From 1.4.0 on. */
export function verifiesClients(options: ListenerOptions): boolean {
  return options.insecureAcceptAnyone !== true;
}

/**
 * A port servers connect to, made with `Listener.bind`.
 *
 * `accept` waits for `ListenerOptions.acceptTimeoutMs` (5 minutes unless told otherwise) and then
 * fails with a `TimeoutFailure`: nothing is wrong, and a loop that serves accepts again. So it does
 * after a `TlsError`: who connected is not accepted, or did not finish its handshake in time, which
 * anybody who reaches the port can cause, and the listener is still usable. `close`
 * interrupts an `accept` that waits within a few milliseconds: it fails with `ListenerClosed`, and so
 * does every `accept` after it, which is where such a loop ends. What fails in `serve` is that
 * connection, not the listener; it is not awaited here, so that one server does not hold the next:
 *
 *     for (;;) {
 *       let connection;
 *       try {
 *         connection = await listener.accept();
 *       } catch (error) {
 *         if (error instanceof TimeoutFailure) continue; // nobody connected: accept again
 *         if (error instanceof ListenerClosed) break; // it was closed: the end
 *         if (error instanceof TlsError) continue; // of that connection: accept again
 *         throw error;
 *       }
 *       void connection
 *         .serve(handler)
 *         .catch((error) => console.error('a connection failed:', error))
 *         .finally(() => connection.close());
 *     }
 */
export class Listener {
  readonly #life: Life;
  readonly #port: number;
  readonly #address: string | null;

  /** @internal */
  constructor(handle: Pointer) {
    this.#port = lib().kmip_listener_port(handle);
    this.#address = takeText(lib().kmip_listener_address(handle));
    this.#life = new Life(this, handle, (freed) => off().kmip_listener_free(freed), 'listener');
  }

  /** Listens at an address. */
  static async bind(options: ListenerOptions): Promise<Listener> {
    return await keeping(async (keep) => {
      const c = listenerToC(options, keep);
      const out = keep.cell('p');
      await attemptOff(keep, (error) => off().kmip_listener_bind(c, out.address, error));
      return new Listener(out.get('value')!);
    });
  }

  /** The port it listens at (useful when the address asked for port 0). Also after it is closed. */
  get port(): number {
    return this.#port;
  }

  /** The whole address it listens at (`'127.0.0.1:5697'`), with the port the system chose if the
   * options asked for port 0. Also after it is closed. */
  get address(): string | null {
    return this.#address;
  }

  /** Waits for a server to connect and does the TLS handshake with it. A `TlsError` if a server is not
   * accepted, or does not finish its handshake in time: the listener is still usable, and a loop that
   * serves accepts again. The handshakes of several go on beside each other, and the first that ends is
   * the one given: a server that connects and says nothing holds no other (from 1.6.0 on). */
  accept(): Promise<AcceptedConnection> {
    return this.#next(
      (handle, out, error) => off().kmip_listener_accept(handle, out, error),
      (made) => new AcceptedConnection(made),
    );
  }

  /** Waits for a server to connect, as `accept` does, and gives it before the TLS handshake: look at
   * who connected (`peer`) and make the handshake (`handshake()`) without waiting for it to accept
   * the next one. */
  incoming(): Promise<Incoming> {
    return this.#next(
      (handle, out, error) => off().kmip_listener_incoming(handle, out, error),
      (made) => new Incoming(made),
    );
  }

  async #next<T>(
    accept: (handle: Pointer, out: Pointer, error: Pointer) => Promise<number>,
    made: (handle: Pointer) => T,
  ): Promise<T> {
    try {
      return await this.#life.use((handle) =>
        keeping(async (keep) => {
          const out = keep.cell('p');
          await attemptOff(keep, (error) => accept(handle, out.address, error));
          return made(out.get('value')!);
        }),
      );
    } catch (error) {
      if (error instanceof StateError && error.code === 'ERR_KMIP_CLOSED') throw closedListener();
      throw error;
    }
  }

  /** Stops listening: the `accept` that waits is interrupted (it fails with `ListenerClosed`), this
   * waits for it to end, and the port is released. The connections already accepted are not touched.
   * Closing twice does nothing more. */
  async close(): Promise<void> {
    this.#life.outside();
    // Interrupts the accepts in progress, so that closing, which waits for
    // them, does not wait long.
    if (!this.#life.closed) lib().kmip_listener_close(this.#life.handle);
    await this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called. */
  get closed(): boolean {
    return this.#life.closed;
  }
}

/** A server that connected to a `Listener`, before the TLS handshake (`Listener.incoming`). From
 * 1.4.0 on. */
export class Incoming {
  readonly #owned: Owned;
  /** The reads, and the handshake after them. */
  readonly #turns = new Turns();
  #reading = 0;
  #closed = false;
  /** The address of the server (`'192.0.2.1:40312'`), if it can be known. */
  readonly peer: string | null;

  /** @internal */
  constructor(handle: Pointer) {
    this.#owned = new Owned(
      this,
      handle,
      (freed) => {
        lib().kmip_incoming_free(freed);
      },
      'incoming connection',
    );
    this.peer = takeText(lib().kmip_incoming_peer(handle));
  }

  /** The socket of the connection, for an option of it that the listener has no setting for: a file
   * descriptor or, on Windows, a `SOCKET`. It is a number for a native module: Node.js has no
   * function that sets an option of a socket it did not open. It stays the library's: do not close,
   * read nor write it, nor use it once this is closed or has made the handshake. From 1.6.0 on. */
  get socket(): number {
    return Number(lib().kmip_incoming_socket(this.#open()));
  }

  /** The next `length` bytes of what comes before the TLS handshake: the header by which a balancer
   * tells who connected (the PROXY protocol). It takes that many from the connection, and none
   * beyond. Call it as many times as the header needs, and ask for no byte that is not of it: ONE
   * BYTE TOO MANY AND THE HANDSHAKE FAILS. A length that comes in the header is of whoever sent it:
   * put a bound on it first.
   *
   * The first of these reads starts the time of the handshake
   * (`ListenerOptions.handshakeTimeoutMs`), which is for all of them and the handshake together:
   * past it, this fails with a `TimeoutFailure`. If the other end closes the connection before, it
   * is a `ConnectionFailure`. After either the connection is of no use: close it. From 1.5.0 on. */
  async readExactly(length: number): Promise<Buffer> {
    const size = number(length, 'size_t', 'length');
    this.#reading += 1;
    try {
      return await this.#turns.take(() =>
        keeping(async (keep) => {
          const handle = this.#open();
          const data = keep.bytes(Buffer.alloc(size));
          await attemptOff(keep, (error) =>
            off().kmip_incoming_read_exactly(handle, data, size, error),
          );
          return readBytes(data, size)!;
        }),
      );
    } finally {
      this.#reading -= 1;
      if (this.#closed && this.#reading === 0) this.#owned.dispose();
    }
  }

  /** The handle, if this is not closed, not even during a read. */
  #open(): Pointer {
    if (this.#closed) throw new StateError('the incoming connection is closed');
    return this.#owned.handle;
  }

  /** Makes the TLS handshake, within `ListenerOptions.handshakeTimeoutMs`; the listener may be
   * closed meanwhile. It can be made once, whether it fails or not. A server that is not accepted,
   * or not in time, is a `TlsError`. */
  handshake(): Promise<AcceptedConnection> {
    if (this.#reading === 0) return this.#handshake();
    return this.#turns.take(() => this.#handshake());
  }

  async #handshake(): Promise<AcceptedConnection> {
    return await keeping(async (keep) => {
      const out = keep.cell('p');
      await attemptOff(keep, async (error) => {
        this.#open();
        const handle = this.#owned.take();
        try {
          return await off().kmip_incoming_handshake(handle, out.address, error);
        } catch (failed) {
          // The call did not start (no more threads): the library has not the handle.
          lib().kmip_incoming_free(handle);
          throw failed;
        }
      });
      return new AcceptedConnection(out.get('value')!);
    });
  }

  /** Closes the connection if its handshake was not made; nothing otherwise. During a read, it is
   * closed when that ends. */
  close(): void {
    this.#closed = true;
    if (this.#reading === 0) this.#owned.dispose();
  }

  /** Whether its handshake can no longer be made: it was made, or `close` was called. */
  get closed(): boolean {
    return this.#closed || this.#owned.gone;
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

/** What an accept on a closed listener fails with, as the library says it. */
function closedListener(): ListenerClosed {
  return new ListenerClosed('KMIPKit: the listener was closed', {
    kind: Status.LISTENER_CLOSED,
    hint:
      'the listener was closed (`Listener.close`): stop accepting. To accept again, bind a new ' +
      'listener.',
    nothingWasSent: true,
  });
}
