import {
  type BinaryToTextEncoding,
  timingSafeEqual,
  scrypt,
} from "node:crypto";

import * as agm from "argon2";
import { cpus } from "node:os";
import { chunkToBuffer, deriveKey } from "ndforge";

import Entity from "./entity";
import { AuthError } from "../errors";
import type { BufferLike } from "../types";
import { randomBytes, withEncoding } from "./sec-buffer";
import { type Either, left, right } from "../@internals/either";


export const MIN_SALT_LENGTH: number = 0x40;

export const DIGEST_SCRYPT = -8 as const;
export const DIGEST_ARGON2ID = -2 as const;
export const DIGEST_KD_PBKDF_2S = -1 as const;


export interface ExtendedPasswordValidationRules {
  maxLength?: number;
  minLength?: number;
  maxRepeats?: number;
  stringMode?: "strict-ascii" | "open";
  whitespace?: "error" | { maxInSequence: number };
  uppercase?: boolean | { min?: number; max?: number; exclude?: string[] };
  lowercase?: boolean | { min?: number; max?: number; exclude?: string[] };
  numeric?: boolean | { min?: number; max?: number; exclude?: string[] };
  symbols?: boolean | { min?: number; max?: number; exclude?: string[] };
}


export type DigestAlgorithm = 
  | typeof DIGEST_SCRYPT
  | typeof DIGEST_ARGON2ID
  | typeof DIGEST_KD_PBKDF_2S;


class Password extends Entity<DigestAlgorithm> {
  static readonly #StandardPropsSnapshot_ = {
    iterC: 1000000 + 1024,
    memC: 262144,
    timeCost: 4,
    N: 2 ** 17,
    r: 14,
  } as const;

  static readonly #Props_ = {
    iterC: 2_000_000,
    memC: 1024 ** 2,
    timeCost: 8,
    N: 2 ** 14,
    r: 12,
  } as const;

  readonly #Protected_: {
    disposed: boolean;
    passwd: BufferLike;
    pepper: Buffer | null;
    hashed: boolean;
    salt: Buffer;
  };

  public get digestAlgorithm(): DigestAlgorithm {
    this.#EnsureNotDisposed();
    return this._props;
  }

  public get salt(): Buffer {
    this.#EnsureNotDisposed();
    return this.#Protected_.salt.subarray(0);
  }

  public getHashedValue(): Promise<Buffer>;
  public getHashedValue(enc: BinaryToTextEncoding): Promise<string>;
  public async getHashedValue(enc?: BinaryToTextEncoding): Promise<Buffer | string> {
    this.#EnsureNotDisposed();

    if(this.#Protected_.hashed) {
      const buf = chunkToBuffer(this.#Protected_.passwd);
      return withEncoding(buf, enc);
    }

    const hashed = await this.#DoHash(this.#Protected_.passwd);

    this.#Protected_.passwd = hashed;
    this.#Protected_.hashed = true;

    return withEncoding(hashed.subarray(0), enc);
  }

  public async compare(plainTextPassword: BufferLike): Promise<boolean> {
    this.#EnsureNotDisposed();
    plainTextPassword = Password.normalize(plainTextPassword);

    if(!this.#Protected_.hashed) {
      const plainBuf = chunkToBuffer(plainTextPassword);
      const passwdBuf = chunkToBuffer(this.#Protected_.passwd);

      return timingSafeEqual(passwdBuf, plainBuf);
    }
    
    const calcSign = await this.#DoHash(plainTextPassword);
    const passwdBuf = chunkToBuffer(this.#Protected_.passwd);

    return timingSafeEqual(passwdBuf, calcSign);
  }

  public dispose(): void {
    if(!this.#Protected_.disposed) {
      this.#Protected_.disposed = true;
      this.#Protected_.passwd = null!;
      this.#Protected_.salt = null!;
    }
  }

  #DoHash(source: BufferLike): Promise<Buffer> {
    this.#EnsureNotDisposed();
    
    switch(this._props) {
      case DIGEST_KD_PBKDF_2S: {
        return deriveKey(
          "pbkdf2",
          this.#Protected_.salt,
          chunkToBuffer(source),
          { iterations: Password.#Props_.iterC } // eslint-disable-line comma-dangle
        );
      } break;
      case DIGEST_ARGON2ID: {
        return agm.hash(typeof source === "string" ? source : chunkToBuffer(source), {
          raw: true,
          salt: this.#Protected_.salt,
          type: agm.argon2id,
          parallelism: cpus().length - 1,
          memoryCost: Password.#Props_.memC,
          timeCost: Password.#Props_.timeCost,
          secret: this.#Protected_.pepper ?? void 0,
        });
      } break;
      case DIGEST_SCRYPT: {
        return new Promise((resolve, reject) => {
          scrypt(chunkToBuffer(source), this.#Protected_.salt, 64, {
            N: Password.#Props_.N,
            r: Password.#Props_.r,
            p: 0.5 * cpus().length,
          }, (err, buf) => {
            if(!err) return void resolve(buf);
            reject(err);
          });
        });
      } break;
      default:
        throw new AuthError(`Unknown digest algorithm for Password instance (0x${Number(this._props).toString(16)})`);
    }
  }

  #EnsureNotDisposed(): void {
    if(this.#Protected_.disposed) {
      throw new AuthError("This Password instance is already disposed", "ERR_RESOURCE_DISPOSED");
    }
  }

  private constructor(
    passwd: BufferLike,
    salt: Buffer,
    da: DigestAlgorithm,
    hashed: boolean,
    pepper: Buffer | null,
    id?: string // eslint-disable-line comma-dangle
  ) {
    if(!(typeof da === "number" && !Number.isNaN(da))) {
      throw new AuthError("Password DA is not a number", "ERR_INVALID_ARGUMENT");
    }

    super(da, id);
    void Password.#StandardPropsSnapshot_;

    this.#Protected_ = {
      hashed,
      salt,
      pepper,
      disposed: false,
      passwd: Password.normalize(passwd),
    };
  }

  public static normalize<T extends BufferLike>(p: T): T extends string ? string : Buffer {
    if(typeof p === "string")
      return p.normalize("NFKC") as any;

    const buf = chunkToBuffer(p)
      .toString("utf8")
      .normalize("NFKC");
    
    return Buffer.from(buf, "utf8") as any;
  }

  public static validate(source: string, rules?: ExtendedPasswordValidationRules | null): boolean {
    source = Password.normalize(source);

    if(typeof source !== "string")
      return false;

    const {
      minLength = 12,
      maxLength = 128,
      maxRepeats = 2,
      stringMode = "strict-ascii",
      whitespace,
      uppercase,
      lowercase,
      numeric,
      symbols,
    } = rules ?? {};

    if(source.length < minLength || source.length > maxLength)
      return false;

    // eslint-disable-next-line no-control-regex
    if(stringMode === "strict-ascii" && /[^\x00-\x7F]/.test(source))
      return false;

    const repeatRe = new RegExp(`(.)\\1{${maxRepeats},}`);

    if(repeatRe.test(source))
      return false;

    if(whitespace === "error" && /\s/.test(source))
      return false;

    if(typeof whitespace === "object" && whitespace.maxInSequence) {
      const wsRe = new RegExp(`(\\s)\\1{${whitespace.maxInSequence},}`);

      if(wsRe.test(source))
        return false;
    }

    const countMatches = (re: RegExp) => (source.match(re) ?? []).length;

    const classes = {
      lower: countMatches(/[a-z]/g),
      upper: countMatches(/[A-Z]/g),
      digit: countMatches(/[\d]/g),
      sym: countMatches(/[^a-zA-Z0-9]/g),
    };

    if(uppercase) {
      if(uppercase === true && classes.upper === 0)
        return false;

      if(typeof uppercase === "object") {
        if(uppercase.min && classes.upper < uppercase.min)
          return false;

        if(uppercase.max && classes.upper > uppercase.max)
          return false;

        if(uppercase.exclude?.some(c => source.includes(c)))
          return false;
      }
    }

    if(lowercase) {
      if(lowercase === true && classes.lower === 0)
        return false;

      if(typeof lowercase === "object") {
        if(lowercase.min && classes.lower < lowercase.min)
          return false;

        if(lowercase.max && classes.lower > lowercase.max)
          return false;

        if(lowercase.exclude?.some(c => source.includes(c)))
          return false;
      }
    }

    if(numeric) {
      if(numeric === true && classes.digit === 0)
        return false;

      if(typeof numeric === "object") {
        if(numeric.min && classes.digit < numeric.min)
          return false;

        if(numeric.max && classes.digit > numeric.max)
          return false;

        if(numeric.exclude?.some(c => source.includes(c)))
          return false;
      }
    }

    if(symbols) {
      if(symbols === true && classes.sym === 0)
        return false;

      if(typeof symbols === "object") {
        if(symbols.min && classes.sym < symbols.min)
          return false;

        if(symbols.max && classes.sym > symbols.max)
          return false;

        if(symbols.exclude?.some(c => source.includes(c)))
          return false;
      }
    }

    return true;
  }

  public static async create(
    password: BufferLike,
    hashed: boolean,
    salt?: BufferLike | null,
    da?: DigestAlgorithm | null,
    pepper?: BufferLike | null,
    validationRules?: ExtendedPasswordValidationRules | null,
    id?: string // eslint-disable-line comma-dangle
  ): Promise<Either<AuthError, Password>> {
    if(typeof password === "string" && !Password.validate(password, validationRules))
      return left(new AuthError("The password is not valid", "ERR_INVALID_ARGUMENT"));

    try {
      if(!salt) {
        salt = await randomBytes(64);
      } else {
        const saltBuf = chunkToBuffer(salt);

        if(saltBuf.length < MIN_SALT_LENGTH) {
          throw new Error("Salt for Password is too short");
        }
      }

      if(!da) {
        da = DIGEST_ARGON2ID;
      }

      const ins = new Password(
        password,
        chunkToBuffer(salt),
        da, hashed,
        pepper ? chunkToBuffer(pepper) : null,
        id // eslint-disable-line comma-dangle
      );

      if(!hashed) {
        await ins.getHashedValue();
      }

      return right(ins);
    } catch (err: any) {
      let e = err;

      if(!(err instanceof AuthError)) {
        e = new AuthError(err.message || String(err));
      }

      return left(e);
    }
  }
}

export default Password;
