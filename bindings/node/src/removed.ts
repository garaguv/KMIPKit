/** Gives the prototype of a class the names that a version took away: JavaScript finds an old one only
 * when it is used, so its error says what to write now. The types do not have them. */
export function removed(prototype: object, names: Readonly<Record<string, string>>): void {
  for (const [name, now] of Object.entries(names)) {
    Object.defineProperty(prototype, name, {
      configurable: true,
      get(): never {
        throw new TypeError(`${name} is gone from 2.0.0 on: write ${now}`);
      },
    });
  }
}
