// What a message can ask for beyond one operation: batches, the ID
// Placeholder, what to do when a request of a batch fails, and the
// Asynchronous Indicator.
//
// The counterpart of verifications/c/checks_messages.c and
// verifications/rust/src/checks/messages.rs.
//
// These checks talk to batches themselves, so they do not use `Session.go()`:
// each request of a batch has its own answer, and a check often wants to look
// at an answer that is a failure without failing.

import {
  ActivateRequest,
  AsynchronousIndicator,
  Attributes,
  type Batch,
  BatchErrorContinuationOption,
  BatchResults,
  CreateRequest,
  CreateResponse,
  CryptographicAlgorithm,
  GetRequest,
  GetResponse,
  Id,
  Item,
  KmipError,
  LocateRequest,
  ObjectType,
  QueryFunction,
  QueryRequest,
  Receipt,
  type Response,
  ResultReason,
  ResultStatus,
  State,
  Status,
  Tag,
  Version,
} from 'kmipkit';
import * as kit from '../kit.ts';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { finish } from './versions.ts';

const AREA = Area.MESSAGE;

// An identifier no object has.
const NO_SUCH_OBJECT = 'kmipkit-interop-no-such-object';

// ---- The answer to one request of a batch -------------------------------------
// How one request of a batch ended: the response, or the error it had.
type Answer<R extends Response = Response> = R | KmipError;

function answer<R extends Response>(results: BatchResults, receipt: Receipt<R>): Answer<R> {
  return results.error(receipt) ?? results.get(receipt);
}

function answered<R extends Response>(answer: Answer<R>): answer is R {
  return !(answer instanceof KmipError);
}

/**
 * Fails the check with what the answer to `step` means, classified as
 * the harness does. Always returns false.
 */
function failAnswer(s: Session, step: string, answer: Answer): boolean {
  return answered(answer) ? s.failWrong(`${step} was answered`) : s.failStep(step, answer);
}

/** An answer in a few words, for notes and messages. */
function describe(s: Session, answer: Answer): string {
  if (!(answer instanceof KmipError)) {
    return 'Success';
  }
  if (answer.kind === Status.SERVER) {
    let line = s.enumName(Tag.RESULT_STATUS, answer.resultStatus);
    if (answer.resultReason !== 0) {
      line += `, ${s.enumName(Tag.RESULT_REASON, answer.resultReason)}`;
    }
    if (answer.resultMessage !== null) {
      line += `: ${answer.resultMessage}`;
    }
    return line;
  }
  if (answer.kind === Status.NOT_PERFORMED) {
    return 'no answer (not performed)';
  }
  if (answer.kind === Status.PENDING) {
    return 'Operation Pending';
  }
  return answer.message || 'no details';
}

/** Whether the server answered the request with a failure of its own. */
function refused(answer: Answer): boolean {
  return answer instanceof KmipError && answer.kind === Status.SERVER;
}

// ---- Building and sending a batch ----------------------------------------------
/**
 * Adds Create of an AES key with a Name and, if `usage` is not 0, a
 * Cryptographic Usage Mask.
 */
function addCreate(
  batch: Batch,
  bits: number,
  name: string,
  usage: number,
): Receipt<CreateResponse> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    .addName(name, 0);
  if (usage !== 0) {
    attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
  }
  return batch.add(new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }));
}

/**
 * Sends the batch. `step` names the exchange if it fails (a request the
 * library cannot add fails as "Batch", as in C).
 */
async function sendBatch(s: Session, step: string, batch: Batch): Promise<BatchResults | null> {
  const client = await s.client();
  if (client === null) {
    return null;
  }
  try {
    return await client.sendBatch(batch);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.isConnectionFailure) {
      await s.reconnect();
    }
    s.failStep(step, error);
    return null;
  }
}

/** Whether the object exists, by asking for its attributes. */
async function exists(s: Session, identifier: string): Promise<boolean> {
  if ((await kit.attributes(s, identifier)) !== null) {
    return true;
  }
  // The library may not be able to read them: by hand, then. Neither
  // failure is the check's.
  s.forgive();
  if ((await kit.allAttributes(s, identifier)) !== null) {
    return true;
  }
  s.forgive();
  return false;
}

// ---- Batches ---------------------------------------------------------------------
async function severalOperations(s: Session): Promise<boolean> {
  const firstName = s.newName();
  const secondName = s.newName();
  const client = await s.client();
  if (client === null) {
    return false;
  }
  const batch = client.batch();
  const firstReceipt = addCreate(batch, 256, firstName, kit.CIPHER_USAGE);
  const secondReceipt = addCreate(batch, 128, secondName, kit.CIPHER_USAGE);
  const queryReceipt = batch.add(
    new QueryRequest({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] }),
  );
  const results = await sendBatch(s, 'Batch', batch);
  if (results === null) {
    return false;
  }
  const count = results.length;
  if (!s.ensure(count === 3, `${count} answers for 3 requests`)) {
    return false;
  }
  const first = answer(results, firstReceipt);
  const second = answer(results, secondReceipt);
  for (const created of [first, second]) {
    if (answered(created)) {
      s.track(created.uniqueIdentifier);
    }
  }
  if (!answered(first)) {
    return failAnswer(s, 'Create (1st)', first);
  }
  if (!answered(second)) {
    return failAnswer(s, 'Create (2nd)', second);
  }
  const queried = answer(results, queryReceipt);
  if (!answered(queried)) {
    return s.failStep('Query', queried);
  }
  if (!s.ensure((queried.operations ?? []).length > 0, 'Query returned no operations')) {
    return false;
  }
  let key = await kit.getBytes(s, String(first.uniqueIdentifier));
  if (key === null || !s.ensure(key.length === 32, `the first key has ${key.length} bytes`)) {
    return false;
  }
  key = await kit.getBytes(s, String(second.uniqueIdentifier));
  return key !== null && s.ensure(key.length === 16, `the second key has ${key.length} bytes`);
}

/** The whole response message of a batch as JSON; null if it cannot be had. */
function responseAsJson(results: BatchResults): string | null {
  if (results.rawJson !== null) {
    return results.rawJson.toString();
  }
  if (results.rawTtlv === null) {
    return null;
  }
  try {
    const message = Item.toString();
    return Buffer.from(message).toString();
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    return null;
  }
}

/**
 * `argument`: whether the ID Placeholder is meant by leaving the Unique
 * Identifier out, or written as the enumeration value.
 */
async function idPlaceholder(s: Session, argument: unknown): Promise<boolean> {
  const omitted = Boolean(argument);
  // 2.x reads a request without it as the ID Placeholder; in 3.0 the
  // placeholder is always written.
  if (omitted && s.version >= Version.V3_0) {
    return s.failNotInVersion('KMIP 3.0 requires the Unique Identifier');
  }
  const name = s.newName();
  const client = await s.client();
  if (client === null) {
    return false;
  }
  const placeholder: Id | null = omitted ? null : Id.placeholder();
  const batch = client.batch();
  const createdReceipt = addCreate(batch, 256, name, kit.CIPHER_USAGE);
  const activatedReceipt = batch.add(new ActivateRequest({ uniqueIdentifier: placeholder }));
  const gotReceipt = batch.add(new GetRequest({ uniqueIdentifier: placeholder }));
  const results = await sendBatch(s, 'Batch', batch);
  if (results === null) {
    return false;
  }
  const created = answer(results, createdReceipt);
  if (!answered(created)) {
    return failAnswer(s, 'Create', created);
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);

  const activated = results.error(activatedReceipt);
  if (activated !== null) {
    const message = responseAsJson(results);
    if (message !== null) {
      s.note(`the response message: \`${message}\``);
    }
    return s.failStep('Activate', activated);
  }

  const key: GetResponse | KmipError = answer(results, gotReceipt);
  if (key instanceof KmipError) {
    return failAnswer(s, 'Get', key);
  }
  const returned = typeof key.uniqueIdentifier === 'string' ? key.uniqueIdentifier : '';
  if (!s.ensure(returned === identifier, `Get returned ${returned} after creating ${identifier}`)) {
    return false;
  }
  const found = kit.keyBytes(s, key.object);
  return (
    s.ensure(
      found !== null && found.length === 32,
      `Get returned ${kit.describe(s, key.object)}`,
    ) && (await kit.expectState(s, identifier, State.ACTIVE))
  );
}

/**
 * The three answers of the checks of the Batch Error Continuation
 * Option: Create, Get of an object that does not exist, and Create; and the
 * Name of the last key.
 */
interface WithAFailure {
  readonly first: Answer<CreateResponse>;
  readonly failed: Answer;
  readonly last: Answer<CreateResponse>;
  readonly lastName: string;
}

/** Sends them, with `option` (0: none) in the header. */
async function sendWithAFailure(s: Session, option: number): Promise<WithAFailure | null> {
  const firstName = s.newName();
  const secondName = s.newName();
  const client = await s.client();
  if (client === null) {
    return null;
  }
  const batch = client.batch({ errorContinuation: option });
  const firstReceipt = addCreate(batch, 256, firstName, 0);
  const missingReceipt = batch.add(new GetRequest({ uniqueIdentifier: NO_SUCH_OBJECT }));
  const lastReceipt = addCreate(batch, 256, secondName, 0);
  const results = await sendBatch(s, 'Batch', batch);
  if (results === null) {
    return null;
  }
  return {
    first: answer(results, firstReceipt),
    failed: answer(results, missingReceipt),
    last: answer(results, lastReceipt),
    lastName: secondName,
  };
}

/**
 * `option`: the Batch Error Continuation Option (0 for none, which
 * means Stop too).
 */
async function stop(s: Session, option: number): Promise<boolean> {
  const sent = await sendWithAFailure(s, option);
  if (sent === null) {
    return false;
  }
  if (!answered(sent.first)) {
    return failAnswer(s, 'Create (1st)', sent.first);
  }
  s.track(sent.first.uniqueIdentifier);
  if (answered(sent.last)) {
    s.track(sent.last.uniqueIdentifier);
  }
  if (
    !s.ensure(
      refused(sent.failed),
      `Get of an object that does not exist: ${describe(s, sent.failed)}`,
    )
  ) {
    return false;
  }
  s.note(`the request after the failure: ${describe(s, sent.last)}`);
  if (
    !s.ensure(
      refused(sent.last) ||
        (sent.last instanceof KmipError && sent.last.kind === Status.NOT_PERFORMED),
      'the server did not stop at the request that failed',
    )
  ) {
    return false;
  }
  const found = await s.go(
    'Locate',
    new LocateRequest({ attributes: new Attributes().addName(sent.lastName, 0) }),
  );
  if (found === null) {
    return false;
  }
  for (const identifier of found.uniqueIdentifiers || []) {
    s.track(identifier);
  }
  if (
    !s.ensure(
      (found.uniqueIdentifiers ?? []).length === 0,
      'the server performed the request after the one that failed',
    )
  ) {
    return false;
  }
  return s.ensure(
    await exists(s, String(sent.first.uniqueIdentifier)),
    'the object created before the failure does not exist',
  );
}

async function continueAfterAFailure(s: Session): Promise<boolean> {
  const sent = await sendWithAFailure(s, BatchErrorContinuationOption.CONTINUE);
  if (sent === null) {
    return false;
  }
  if (answered(sent.first)) {
    s.track(sent.first.uniqueIdentifier);
  }
  if (answered(sent.last)) {
    s.track(sent.last.uniqueIdentifier);
  }
  if (
    !s.ensure(
      refused(sent.failed),
      `Get of an object that does not exist: ${describe(s, sent.failed)}`,
    )
  ) {
    return false;
  }
  if (!answered(sent.first)) {
    return failAnswer(s, 'Create (1st)', sent.first);
  }
  if (!answered(sent.last)) {
    return failAnswer(s, 'Create (after the failure)', sent.last);
  }
  const [first, last] = [String(sent.first.uniqueIdentifier), String(sent.last.uniqueIdentifier)];
  return (
    s.ensure(first !== last, 'both Create answer with the same Unique Identifier') &&
    s.ensure(await exists(s, first), `${first} was created and does not exist`) &&
    s.ensure(await exists(s, last), `${last} was created and does not exist`)
  );
}

async function undo(s: Session): Promise<boolean> {
  const name = s.newName();
  const client = await s.client();
  if (client === null) {
    return false;
  }
  const batch = client.batch({ errorContinuation: BatchErrorContinuationOption.UNDO });
  const createdReceipt = addCreate(batch, 256, name, 0);
  const missingReceipt = batch.add(new GetRequest({ uniqueIdentifier: NO_SUCH_OBJECT }));
  const results = await sendBatch(s, 'Batch', batch);
  if (results === null) {
    return false;
  }
  const created = answer(results, createdReceipt);
  if (answered(created)) {
    s.track(created.uniqueIdentifier);
  }
  s.note(`the Create that was undone: ${describe(s, created)}`);
  const failed = answer(results, missingReceipt);
  if (!s.ensure(refused(failed), `Get of an object that does not exist: ${describe(s, failed)}`)) {
    return false;
  }
  const undone =
    created instanceof KmipError &&
    refused(created) &&
    created.resultStatus === ResultStatus.OPERATION_UNDONE;
  if (!s.ensure(undone, `the Create before the failure is answered with ${describe(s, created)}`)) {
    return false;
  }
  const found = await s.go(
    'Locate',
    new LocateRequest({ attributes: new Attributes().addName(name, 0) }),
  );
  if (found === null) {
    return false;
  }
  return s.ensure(
    (found.uniqueIdentifiers ?? []).length === 0,
    'the object of the undone Create still exists',
  );
}

async function batches(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Batch: several operations in one message',
    'Create, Create and Query',
    'One message with Create (AES-256), Create (AES-128) and Query (Query ' +
      'Operations); then Get of each key',
    severalOperations,
  );

  await s.check(
    AREA,
    'Batch: ID Placeholder',
    'written as the Unique Identifier Enumeration value ID Placeholder',
    'One message with Create (AES-256), Activate and Get, the last two on the ID ' +
      'Placeholder; then Get Attributes (State)',
    idPlaceholder,
    false,
  );
  await s.check(
    AREA,
    'Batch: ID Placeholder',
    'by leaving the Unique Identifier out',
    'One message with Create (AES-256), Activate and Get, the last two on the ID ' +
      'Placeholder; then Get Attributes (State)',
    idPlaceholder,
    true,
  );

  await s.check(
    AREA,
    'Batch Error Continuation Option: Stop (and the default)',
    'no Batch Error Continuation Option',
    'One message with Create, Get of an object that does not exist, and Create; ' +
      'then Get Attributes of the first key and Locate (the Name of the second, ' +
      'which must find nothing)',
    stop,
    0,
  );
  await s.check(
    AREA,
    'Batch Error Continuation Option: Stop (and the default)',
    'Stop',
    'One message with Create, Get of an object that does not exist, and Create; ' +
      'then Get Attributes of the first key and Locate (the Name of the second, ' +
      'which must find nothing)',
    stop,
    BatchErrorContinuationOption.STOP,
  );

  await s.check(
    AREA,
    'Batch Error Continuation Option: Continue',
    'a failure in the middle',
    'One message (Continue) with Create, Get of an object that does not exist, and ' +
      'Create; then Get Attributes of both keys',
    continueAfterAFailure,
  );

  await s.check(
    AREA,
    'Batch Error Continuation Option: Undo',
    'a failure after a Create',
    'One message (Undo) with Create and Get of an object that does not exist; then ' +
      'Locate (the Name of the key)',
    undo,
  );
}

// ---- The size of the answer ------------------------------------------------------
async function maximumResponseSize(s: Session): Promise<boolean> {
  const client = await s.client();
  if (client === null) return false;
  const request = new QueryRequest({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] });
  try {
    await client.send(request, { headerFields: { maximumResponseSize: 64 } });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.resultReason === ResultReason.RESPONSE_TOO_LARGE) return true;
    if (error.isConnectionFailure) await s.reconnect();
    return failAnswer(s, 'Query', error);
  }
  return s.failWrong(
    'the server answered with more bytes than the Maximum Response Size of the request',
  );
}

/** The server logs it, which nobody sees from here: what is tried is that it is no obstacle. */
async function clientCorrelationValue(s: Session): Promise<boolean> {
  const answer = await s.go(
    'Query',
    new QueryRequest({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] }),
    { clientCorrelationValue: 'kmipkit-interop' },
  );
  return (
    answer !== null &&
    s.ensure((answer.operations ?? []).length > 0, 'the answer has no operations')
  );
}

/**
 * A Message Extension of a vendor that no server knows. If it is critical the server has to
 * reject the whole message; if it is not, KMIP says that it may go on as if it were not there,
 * and does not oblige it (2.1, 9.13).
 */
async function messageExtension(s: Session, critical: boolean): Promise<boolean> {
  const client = await s.client();
  if (client === null) return false;
  const extension = {
    vendorIdentification: 'kmipkit.interop',
    criticalityIndicator: critical,
    vendorExtension: [Item.text(0x54f001, 'kmipkit-interop')],
  };
  const request = new QueryRequest({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] });
  try {
    await client.send(request, { messageExtensions: [extension] });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (refused(error)) {
      const reason = error.resultReason
        ? s.enumName(Tag.RESULT_REASON, error.resultReason)
        : 'no Result Reason';
      s.note(`the server refused the message: ${reason}`);
      return true;
    }
    if (error.isConnectionFailure) await s.reconnect();
    return failAnswer(s, 'Query', error);
  }
  if (critical) {
    return s.failWrong(
      'the server did what was asked, and did not refuse a critical extension that it does not know',
    );
  }
  s.note('the server passed over the extension');
  return true;
}

// ---- The Asynchronous Indicator --------------------------------------------------
async function asynchronousCreate(s: Session, indicator: AsynchronousIndicator): Promise<boolean> {
  const client = await s.client();
  if (client === null) {
    return false;
  }
  const name = s.newName();
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addName(name, 0)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, kit.CIPHER_USAGE);
  const request = new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });

  // Whatever goes wrong here is the answer to the Create, which the check
  // looks at itself: it does not go through Session.go().
  let answer: Answer<CreateResponse>;
  try {
    answer = await client.send(request, { asynchronous: indicator });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.isConnectionFailure) {
      await s.reconnect();
    }
    answer = error;
  }
  if (answered(answer)) {
    s.track(answer.uniqueIdentifier);
  }
  s.note(`the server's answer: ${describe(s, answer)}`);
  if (answered(answer)) {
    if (indicator === AsynchronousIndicator.MANDATORY) {
      return s.failWrong(
        'the server performed the request synchronously, with no Asynchronous ' +
          'Correlation Value',
      );
    }
    return true;
  }
  if (answer.kind === Status.PENDING) {
    if (indicator === AsynchronousIndicator.PROHIBITED) {
      s.failWrong('the server answered Operation Pending to a request that prohibits it');
    }
    // The key must not be left behind; the first failure counts.
    const finished = (await finish(s, name, answer.correlationValue)) !== null;
    return finished && indicator !== AsynchronousIndicator.PROHIBITED;
  }
  return failAnswer(s, 'Create', answer);
}

async function asynchronous(s: Session): Promise<void> {
  const indicators = [
    ['Asynchronous Indicator: Prohibited', AsynchronousIndicator.PROHIBITED],
    ['Asynchronous Indicator: Optional', AsynchronousIndicator.OPTIONAL],
    ['Asynchronous Indicator: Mandatory', AsynchronousIndicator.MANDATORY],
  ] as const;
  for (const [row, indicator] of indicators) {
    await s.check(
      AREA,
      row,
      'on a Create',
      'Create (AES-256) with the Asynchronous Indicator in the header; if the answer ' +
        'is Operation Pending, Poll, whose answer must be that of the Create, and ' +
        'Locate (the Name)',
      asynchronousCreate,
      indicator,
    );
  }
}

export async function run(s: Session): Promise<void> {
  await batches(s);
  await asynchronous(s);
  await s.check(
    AREA,
    'Maximum Response Size',
    'on a Query',
    'Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: ' +
      'it must be refused with Response Too Large',
    maximumResponseSize,
  );
  await s.check(
    AREA,
    'Client Correlation Value',
    'on a Query',
    'Query (Query Operations) with a Client Correlation Value',
    clientCorrelationValue,
  );
  await s.check(
    AREA,
    'Message Extension',
    'not critical',
    'Query (Query Operations) with a Message Extension of an unknown vendor, which is ' +
      'not critical: the server may pass over it',
    messageExtension,
    false,
  );
  await s.check(
    AREA,
    'Message Extension',
    'critical',
    'Query (Query Operations) with a Message Extension of an unknown vendor, which is ' +
      'critical: the server must refuse the message',
    messageExtension,
    true,
  );
}
