// The little of DER the battery writes and reads: keys from their numbers,
// certificates, certificate requests and PKCS#12 archives, which `node:crypto`
// does not make.

/** One value: its tag, what is inside, and the bytes it was read from. */
export interface Value {
  readonly tag: number;
  readonly content: Buffer;
  readonly encoded: Buffer;
}

/** The values one after the other in `data`; a RangeError if they are not whole. */
export function values(data: Buffer): Value[] {
  const found: Value[] = [];
  for (let at = 0; at < data.length;) {
    const first = data.readUInt8(at + 1);
    const more = first < 0x80 ? 0 : first - 0x80;
    const length = more === 0 ? first : data.readUIntBE(at + 2, more);
    const start = at + 2 + more;
    if (start + length > data.length) throw new RangeError('a DER value that does not end');
    found.push({
      tag: data[at]!,
      content: data.subarray(start, start + length),
      encoded: data.subarray(at, start + length),
    });
    at = start + length;
  }
  return found;
}

/** The value found by going into `data`: the index inside each structure. */
export function inside(data: Buffer, ...path: number[]): Value {
  let found: Value | undefined;
  for (const index of path) {
    found = values(found === undefined ? data : found.content)[index];
    if (found === undefined) throw new RangeError('a DER structure without a field');
  }
  return found!;
}

export function der(tag: number, ...contents: Uint8Array[]): Buffer {
  const content = Buffer.concat(contents);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const digits = Math.ceil(content.length.toString(16).length / 2);
  const head = Buffer.alloc(2 + digits, tag);
  head[1] = 0x80 + digits;
  head.writeUIntBE(content.length, 2, digits);
  return Buffer.concat([head, content]);
}

export const sequence = (...contents: Uint8Array[]) => der(0x30, ...contents);
export const set = (...contents: Uint8Array[]) => der(0x31, ...contents);
export const octets = (content: Uint8Array) => der(0x04, content);
export const bits = (content: Uint8Array) => der(0x03, Buffer.from([0]), content);
export const utf8 = (text: string) => der(0x0c, Buffer.from(text));
export const nothing = () => der(0x05);
/** [number] around what is inside. */
export const tagged = (number: number, ...contents: Uint8Array[]) =>
  der(0xa0 + number, ...contents);

/** An INTEGER from its magnitude, big endian. */
export function integer(magnitude: Uint8Array | number): Buffer {
  const given = typeof magnitude === 'number' ? Buffer.from([magnitude]) : magnitude;
  const start = given.findIndex((byte) => byte !== 0);
  const short = start < 0 ? Buffer.from([0]) : given.subarray(start);
  return der(0x02, Buffer.alloc(short[0]! & 0x80 ? 1 : 0), short);
}

/** The magnitude of an INTEGER, without a zero byte in front. */
export function magnitude({ content }: Value): Buffer {
  return content[0] === 0 ? content.subarray(1) : content;
}

/** An OBJECT IDENTIFIER from its dotted form. */
export function oid(dotted: string): Buffer {
  const [first, second, ...rest] = dotted.split('.').map(Number);
  const bytes = [40 * first! + second!, ...rest].flatMap((arc) => {
    const digits = [arc & 0x7f];
    for (let left = arc >>> 7; left > 0; left >>>= 7) digits.unshift(0x80 | (left & 0x7f));
    return digits;
  });
  return der(0x06, Buffer.from(bytes));
}
