/**
 * **BufferLike** - A type that represents any object that can be used as a buffer.
 *
 * This type encompasses various structures that can hold binary data, including `Buffer`, `string`, `ArrayBuffer`, `Uint8Array`, `Uint16Array`, `Uint32Array`, `SharedArrayBuffer`, `ArrayBufferView`, and `DataView`.
 *
 * ### Example Usage:
 *
 * ```typescript
 * const buffer: BufferLike = Buffer.from('Hello, world');
 * const array: BufferLike = new Uint8Array([1, 2, 3, 4]);
 * ```
 *
 * ### Behavior:
 * - Accepts a variety of data types that can represent raw binary data.
 * - Useful for scenarios like file handling, networking, or other binary data processing.
 */
export type BufferLike = 
  | Buffer
  | string
  | ArrayBuffer
  | Uint8Array
  | Uint16Array
  | Uint32Array
  | SharedArrayBuffer
  | ArrayBufferView
  | DataView;


/**
 * **BitFlags** - A utility type for representing bit flags as a set of key-value pairs where each value is either `1` or `0`.
 *
 * @template T - A tuple of string literals representing the keys of the bit flags.
 *
 * This type is useful for defining flags that can be used for bitwise operations, where each flag is represented by a key with a value of either `1` (on) or `0` (off).
 *
 * ### Example Usage:
 *
 * ```typescript
 * type Flags = BitFlags<['flagA', 'flagB', 'flagC']>;
 * const flags: Flags = { flagA: 1, flagB: 0, flagC: 1 }; // Valid
 * ```
 *
 * ### Behavior:
 * - Maps each string in the tuple `T` to either `1` or `0` as values.
 * - Ideal for scenarios like flags or feature toggles.
 */
export type BitFlags<T extends string[]> = {
  [K in T[number]]: 1 | 0;
};
