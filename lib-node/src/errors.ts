export type ErrorCode = 
  | "ERR_INVALID_ARGUMENT"
  | "ERR_RESOURCE_DISPOSED"
  | "ERR_NOT_IMPLEMENTED"
  | "ERR_UNKNOWN_ERROR"
  | "ERR_HTTP_BAD_REQUEST"
  | "ERR_HTTP_INTERNAL_SERVER_ERROR";


export interface ErrorInit {
  context?: unknown;
  tracePath?: string[];
  collectUnusedVars?: unknown[];
}


export class AuthError extends Error {
  public override readonly name: string;
  public override readonly message: string;
  public readonly code: number;
  public readonly context: unknown;
  public readonly tracePath: readonly string[];

  public constructor(message?: string, code?: ErrorCode, options?: ErrorInit) {
    super(message);

    this.name = "AuthError";
    this.code = -mapErrno(code);
    this.context = options?.context;

    this.tracePath = Array.from(
      new Set(options?.tracePath ? [
        ...options.tracePath,
      ] : []) // eslint-disable-line comma-dangle
    );
    
    if(options?.collectUnusedVars) {
      options.collectUnusedVars.length = 0;
      options.collectUnusedVars = null!;
    }

    Object.setPrototypeOf(this, new.target.prototype);
  }

  public toJSON() {
    return {
      code: this.code,
      context: this.context,
      message: this.message,
      name: this.name,
      tracePath: this.tracePath,
    } as const;
  }

  public toString(): string {
    const trace = this.tracePath.length > 0 ? `@${this.tracePath.join("\n  -> ")}` : "";
    return `[${mapErrno(-this.code)}] ${this.message}\n${trace}`.trim();
  }
}


export class HttpError extends AuthError {
  public override readonly name: string;
  public readonly statusCode: number;

  public constructor(code: ErrorCode, message?: string, options?: ErrorInit) {
    if(!code.startsWith("ERR_HTTP_")) {
      code = "ERR_HTTP_INTERNAL_SERVER_ERROR";
    }

    super(message, code, options);

    this.name = "HttpError";
    this.statusCode = mapHttpErrno(code);
  }
}


export function mapErrno(input?: ErrorCode): number; 
export function mapErrno(input?: number): ErrorCode;
export function mapErrno(input?: number | ErrorCode): ErrorCode | number {
  const nseed = 0xF;
  const istep = -0xA + nseed / 2;

  if(typeof input === "string") {
    switch(input) {
      case "ERR_INVALID_ARGUMENT":
        return 2 * nseed + istep;
      case "ERR_RESOURCE_DISPOSED":
        return 2 * nseed + istep + 2;
      case "ERR_NOT_IMPLEMENTED":
        return 2 * nseed + istep + 3;
      case "ERR_UNKNOWN_ERROR":
      default:
        return 2 * nseed + istep + 1;
    }
  }

  switch(input) {
    case 2 * nseed + istep:
      return "ERR_INVALID_ARGUMENT";
    case 2 * nseed + istep + 2:
      return "ERR_RESOURCE_DISPOSED";
    case 2 * nseed + istep + 3:
      return "ERR_NOT_IMPLEMENTED";
    case 2 * nseed + istep + 1:
    default:
      return "ERR_UNKNOWN_ERROR";
  }
}

export function mapHttpErrno(input?: ErrorCode): number;
export function mapHttpErrno(input?: number): ErrorCode;
export function mapHttpErrno(input?: ErrorCode | number): ErrorCode | number {
  if(typeof input === "string") {
    if(!input.startsWith("ERR_HTTP_")) {
      input = "ERR_HTTP_INTERNAL_SERVER_ERROR";
    }

    switch(input) {
      case "ERR_HTTP_INTERNAL_SERVER_ERROR":
        return 500;
      case "ERR_HTTP_BAD_REQUEST":
        return 400;
    }
  }

  switch(input) {
    case 400:
      return "ERR_HTTP_BAD_REQUEST";
    case 500:
    default:
      return "ERR_HTTP_INTERNAL_SERVER_ERROR";
  }
}
