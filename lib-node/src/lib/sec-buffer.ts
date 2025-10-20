import {
  chunkToBuffer,
  generateRandomBytes,
  isEntropyDevice,
  type EntropyBufferRequest,
  type EntropyDevice,
} from "ndforge";

import { ICancellationToken } from "@rapid-d-kit/async";
import { type BinaryToTextEncoding } from "node:crypto";

import { AuthError } from "../errors";
import type { BufferLike } from "../types";


export type EntropyArgument = EntropyBufferRequest | EntropyDevice;


export async function randomBytes(
  len: number = 96,
  e?: EntropyArgument | null,
  t?: ICancellationToken,
): Promise<Buffer> {
  if(len <= 0) {
    throw new AuthError("Length of random bytes must be a positive integer");
  }

  if(typeof e === "function" || isEntropyDevice(e))
    return generateRandomBytes(len | 0, e, t);

  return generateRandomBytes(len | 0, t);
}

export function withEncoding(s: BufferLike, e?: BufferEncoding | null): Buffer | string {
  const b = chunkToBuffer(s);
    
  if(!!e && Buffer.isEncoding(e))
    return b.toString(e);

  return b;
}

export function snaLength(a?: "ctr" | "cbc" | "gcm"): readonly [number, number] {
  const al = {
    ctr: [32, 16],
    cbc: [32, 16],
    gcm: [32, 12],
  } as const;

  const lA = al[a ?? "gcm"];

  if(!lA) {
    throw new AuthError(
      `Unknown algorithm for standard crypt length (D-${Buffer.from(String(al)).toString("hex")})`,
      "ERR_INVALID_ARGUMENT" // eslint-disable-line comma-dangle
    );
  }

  return Object.freeze(lA);
}

  
    
/**
 * Mask configuration:
 * - Environment variables expected: "T_MASK_BYTE" and "C_MASK_BYTE"
 * - Acceptable formats:
 *    - "raw,encoding:payload" e.g. "raw,hex:deadbeef" or "raw,base64:..." or "raw:plain"
 *    - "0xdeadbeef" (hex integer) -> converted to repeated byte(s)
 *    - "123" (decimal integer) -> converted to repeated byte(s)
 *
 * Returns either:
 * - Uint8Array mask (byte array) - recommended
 * - number (single byte repeated) - allowed for backward compatibility
 *
 * Throws on invalid mask formats rather than silently returning default.
 */
export function mask(t?: "c" | "t"): Uint8Array | number {
  const keyName = t === "t" ? "T_MASK_BYTE" : "C_MASK_BYTE";
  const value = process.env[keyName];

  if(!value)
    return getDefaultMask();

  if(value.startsWith("raw:") || value.startsWith("raw,")) {
    let remainder = value.slice(4);

    if(value.startsWith("raw:")) {
      remainder = value.slice(4);
    }

    let payload: string | null = null;
    let encoding: BufferEncoding | null = null;
    const colonIndex = remainder.indexOf(":");

    if(colonIndex >= 0) {
      encoding = remainder.slice(0, colonIndex) as BinaryToTextEncoding;
      payload = remainder.slice(colonIndex + 1);
    } else {
      payload = remainder;
    }

    try {
      if(encoding != null) {
        if(!Buffer.isEncoding(encoding)) {
          throw new AuthError("Invalid encoding for raw mask");
        }

        return Buffer.from(payload!, encoding);
      }

      return Buffer.from(payload);
    } catch (err: any) {
      throw new AuthError(`Invalid \`${t ?? "c"}\` mask: ${err.message || String(err)}`); 
    }
  }

  if(/^0x[0-9a-fA-F]+/i.test(value)) {
    const hex = value.replace(/^0x/, "");
    const padded = hex.length % 2 === 0 ? hex : `0${hex}`;

    return Buffer.from(padded, "hex");
  }

  if(/^[0-9]+$/.test(value)) {
    const n = parseInt(value, 10);

    if(Number.isNaN(n)) {
      throw new AuthError(`Invalid \`${t ?? "c"}\` numeric mask`);
    }

    if(n >= 0 && n <= 0xFF)
      return n;

    const hex = n.toString(16);
    const padded = hex.length % 2 === 0 ? hex : `0${hex}`;

    return Buffer.from(padded, "hex");
  }

  throw new AuthError(`Unrecognized \`${t ?? "c"}\` mask input`);
}

/**
 * Apply XOR mask. If mask is number -> XOR each byte with that byte.
 * If mask is Uint8Array -> XOR repeating over mask length.
 */
export function applyMask<T extends Uint8Array>(arg: T, t?: "c" | "t"): T {
  const m = mask(t);

  if(typeof m === "number") {
    const b = Buffer.isBuffer(arg) ? Buffer.alloc(arg.length) : new Uint8Array(arg.length);
    const byte = m & 0xFF;

    for(let i = 0; i < arg.length; i++) {
      b[i] = arg[i] ^ byte;
    }

    return b as T;
  }

  const out = Buffer.isBuffer(arg) ? Buffer.alloc(arg.length) : new Uint8Array(arg.length);

  for(let i = 0; i < arg.length; i++) {
    out[i] = arg[i] ^ m[i % m.length];
  }

  return out as T;
}


export function getDefaultMask(): number {
  return 0x35A4D6;
}
