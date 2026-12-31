// A task of crypto-agility a request at a time, which the program sends (docs/agility.md, "A task a
// request at a time").

import type { Client, Request, Response, Version } from 'kmipkit';
import { DecryptResponse, EncryptResponse, Item, Tag } from 'kmipkit';
import { CancelledError } from 'kmipkit/internal';

/** What may hold a plaintext: erased when its request was answered. */
export type Secret = Buffer | Item;

/** The answer of a *Decrypt* or an *Encrypt* of a batch as a payload: what the library reads of it,
 * which is all but the identifier it asked with. */
export function payloadOf(response: Response, secrets: Secret[]): Buffer {
  const { data, ivCounterNonce, authenticatedEncryptionTag } = response as {
    data?: Buffer | null;
    ivCounterNonce?: Buffer | null;
    authenticatedEncryptionTag?: Buffer | null;
  };
  const payload = Item.structure(Tag.RESPONSE_PAYLOAD);
  secrets.push(payload);
  for (const [tag, value] of [
    [Tag.DATA, data],
    [Tag.IV_COUNTER_NONCE, ivCounterNonce],
    [Tag.AUTHENTICATED_ENCRYPTION_TAG, authenticatedEncryptionTag],
  ] as const) {
    if (!value) continue;
    const item = Item.bytes(tag, value);
    secrets.push(value, item);
    payload.add(item);
  }
  return payload.encode();
}

/** A request to send. */
export interface Step {
  /** It may have a plaintext: do not log it. */
  readonly request: Request<Response>;
  /** Whether its batch item says *Ephemeral* (`Batch.ephemeral`), so that the server does not return
   * the data. */
  readonly ephemeral: boolean;
  /** Whether not to send it again if its answer is lost: every one that is not a read. From 2.0.0 on. */
  readonly sendOnce: boolean;
}

/** The answer of a request, or why it has none. */
export interface Answer {
  payload: Buffer | null;
  failure: unknown;
}

/** The client of a task whose requests the program sends. */
export class ByHand {
  readonly version: Version;
  /** Gives the program the requests; their answers come later. */
  readonly ask: (steps: readonly Step[]) => Promise<Answer[]>;

  constructor(version: Version, ask: (steps: readonly Step[]) => Promise<Answer[]>) {
    this.version = version;
    this.ask = ask;
  }
}

/**
 * A task that asks for its requests, and sends none: the library says each one and what the answers
 * mean, and the program sends it as it wants, with a client, in a queue of its own, or the next one
 * tomorrow. `Guard.rotateSteps` and the other functions with that ending begin one. From 1.6.0 on.
 *
 * Until `next` gives none: send what it gave, and give its answer (`answer`), or why there is none
 * (`fail`). Then `result` is what the task gives.
 *
 * **Give it every failure**: once the server made a key it does not end the task, and the new key is
 * told. One that is not run to its end has to be closed.
 */
export class Steps<T> {
  readonly #stop = new AbortController();
  readonly #task: Promise<T>;
  #ended = false;
  #asked: readonly Step[] = [];
  #given: Answer[] = [];
  /** Whether the program has the requests, and owes their answers. */
  #handed = false;
  #tell: ((answers: Answer[]) => void) | null = null;
  /** Ends when the task asks, or is over. */
  #turn = Promise.withResolvers<void>();

  /** @internal */
  constructor(version: Version, begin: (by: Client, signal: AbortSignal) => Promise<T>) {
    const by = new ByHand(
      version,
      (steps) =>
        new Promise((tell) => {
          this.#asked = steps;
          this.#tell = tell;
          this.#turn.resolve();
        }),
    );
    // A task takes a client, and asks for its version alone before it finds what it is.
    this.#task = begin(by as unknown as Client, this.#stop.signal);
    const over = () => {
      this.#ended = true;
      this.#turn.resolve();
    };
    this.#task.then(over, over);
  }

  /** What to send now, once the last was answered. One step: send its request alone (`sendRaw`), and
   * give its answer. Several: send them in one message, a batch, since one names the output of
   * another, and give the answer of each in order, or one failure for all. None if the task ended.
   *
   * It fails with an `Error` if there are not as many answers as requests: those given are dropped,
   * and nothing else changes. */
  async next(): Promise<readonly Step[]> {
    if (this.#handed) {
      const given = this.#given;
      const [first] = given;
      const oneForAll = given.length === 1 && first!.payload === null;
      if (given.length !== this.#asked.length && !oneForAll) {
        this.#drop();
        throw new Error('as many answers have to be given as requests were to be sent');
      }
      this.#answered(given);
    }
    await this.#turn.promise;
    this.#handed = this.#tell !== null;
    return this.#asked;
  }

  /** Gives the answer of a request: of one sent alone its *Response Payload*, as `sendRaw` gives it,
   * and of one of a batch, a *Decrypt* or an *Encrypt*, what `BatchResults.get` gives. */
  answer(answer: Item | Response): void {
    if (
      !(answer instanceof Item) &&
      !(answer instanceof DecryptResponse) &&
      !(answer instanceof EncryptResponse)
    ) {
      throw new TypeError('an answer is an Item, a DecryptResponse or an EncryptResponse');
    }
    const secrets: Secret[] = [];
    const payload = answer instanceof Item ? answer.encode() : payloadOf(answer, secrets);
    for (const secret of secrets) if (secret instanceof Item) secret.dispose();
    this.#give({ payload, failure: undefined });
  }

  /** Says why a request has no answer or, given alone, why none of the message has: what was thrown.
   * The task may end with it. */
  fail(why: unknown): void {
    this.#give({ payload: null, failure: why ?? new Error('there is no answer') });
  }

  #give(answer: Answer): void {
    if (!this.#handed) throw new Error('there is no request to answer: next() gives it');
    this.#given.push(answer);
  }

  #drop(): void {
    for (const { payload } of this.#given) payload?.fill(0);
    this.#given = [];
  }

  #answered(answers: Answer[]): void {
    const tell = this.#tell!;
    this.#turn = Promise.withResolvers();
    [this.#asked, this.#given, this.#tell, this.#handed] = [[], [], null, false];
    tell(answers);
  }

  /** What the task gave, once `next` gave none: what the function of the same name without `Steps`
   * gives, or fails with. An `Error` if the task has not ended. */
  async result(): Promise<T> {
    if (!this.#ended) throw new Error('the task has not ended: next() gives its next request');
    return await this.#task;
  }

  /** Ends the task, which asks for nothing more; nothing if it ended. If the server had made a key or
   * a certificate `result` gives it, with what was left to do in its `problems`; otherwise it fails
   * with a `CancelledError`. */
  async close(): Promise<void> {
    this.#stop.abort(new CancelledError('KMIPKit: the task was closed', { nothingWasSent: false }));
    if (this.#tell !== null) {
      this.#drop();
      this.#answered([{ payload: null, failure: this.#stop.signal.reason }]);
    }
    await this.#task.then(
      () => undefined,
      () => undefined,
    );
  }

  /** `close`, for `await using`. */
  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
