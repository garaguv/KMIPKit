// The answer of *Poll*, read as the response of the operation polled.

import assert from 'node:assert/strict';
import { test } from 'node:test';

// It names the C library.
import './server.ts';
import {
  CreateResponse,
  DestroyResponse,
  InvalidArgument,
  Item,
  ObjectType,
  PollResponse,
  Tag,
} from '../src/index.ts';

test('the answer of Poll is the response of the operation polled', () => {
  const vendor = 0x540001;
  const polled = new PollResponse({
    fields: [
      Item.text(Tag.UNIQUE_IDENTIFIER, 'made-1'),
      Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
    ],
    rawTtlv: Buffer.from([1, 2]),
    extensions: [Item.integer(vendor, 7)],
    unreadAttributes: [Item.integer(Tag.STATE, 1)],
  });
  const created = CreateResponse.fromPoll(polled);
  assert.ok(created instanceof CreateResponse);
  assert.equal(created.uniqueIdentifier, 'made-1');
  assert.deepEqual(
    created.extensions.map((item) => item.tag),
    [vendor],
  );
  assert.deepEqual(
    created.unreadAttributes.map((item) => item.tag),
    [Tag.STATE],
  );
  assert.deepEqual(created.rawTtlv, Buffer.from([1, 2]));
  assert.equal(created.rawJson, null);
  assert.throws(
    () => DestroyResponse.fromPoll(polled),
    (error: unknown) => error instanceof InvalidArgument && /Object Type/.test(error.message),
  );
  assert.throws(() => CreateResponse.fromPoll(created as unknown as PollResponse), TypeError);
});
